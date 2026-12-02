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
 * Interaction core for SVG-engine pictures [IV1.1, IV1.2, IV2.1-IV2.3, IV3.1, IV3.3, IV5.1, IV6.4, IV6.5, IV7.3, IV7.4].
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

// Path search limits, the library's defaults (AttackGraphs.find_attack_paths)
const MAX_PATHS = 10
const MAX_PATH_NODES = 20

// Model views shown as overlays (attack_paths has the path picker, metrics is numbers)
const OVERLAY_TITLES = {
  stride: 'STRIDE',
  coverage: 'Coverage',
  impact: 'Impact',
  critical: 'Critical nodes',
  inversions: 'Inversions',
  cycles: 'Cycles',
  chains: 'Cross-layer chains',
  state: 'States',
  band: 'Entropy bands',
  loops: 'Loops',
  sinks: 'Sinks',
  sources: 'Inputs',
  unreachable: 'Unreachable',
  complexity: 'Complexity',
  exposure: 'Exposure'
}
const NOT_OVERLAYS = new Set([
  'attack_paths',
  'paths',
  'path_search',
  'paths_kind',
  'metrics',
  'implied',
  'entries',
  'requires',
  'threats',
  'facet_labels',
  'worst_state'
])

// What-if actions per module: on node kinds, and on any edge
const WHAT_IF_ACTIONS = {
  attackgraph: { node: { vulnerability: 'Mark patched', exploit: 'Mark patched' }, edge: 'Block' },
  privilegegradient: { edge: 'Remove influence' },
  // Control flow: a block that never runs (a check that always fails), a branch never taken
  controlflow: { node: { normal: 'Remove block', exit: 'Remove block', function: 'Remove function' }, edge: 'Block edge' }
}

/**
 * The precomputed source / target path pairs of a model: attack graphs'
 * views.attack_paths, or the generic views.paths (control flow).
 */
export function pathPairs(views) {
  if (!views) return []
  if (Array.isArray(views.attack_paths)) return views.attack_paths
  return Array.isArray(views.paths) ? views.paths : []
}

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
 * @param {boolean} [options.keyboard=true] - arrow-key navigation and accessible names
 * @returns {object} controller
 */
export function attach(svg, model, options = {}) {
  if (!svg || svg.getAttribute('data-usv-engine') !== 'svg') {
    throw new Error('usv_interactive: not an SVG-engine picture')
  }
  const { hitAreas = true, keyboard = true } = options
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

  const listeners = { select: new Set(), hover: new Set(), view: new Set(), focus: new Set() }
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

  // ---------------------------------------------------------------- views
  // Search, filters, neighbour focus and paths dim what is out of view and
  // highlight what is in it. One mode at a time: path, else reachability,
  // else neighbours, else overlay, else search/filters.

  const view = { query: '', filters: {}, focus: null, depth: 1, path: null, overlay: null, reach: null }
  const collapsed = new Set() // node ids whose subtree is folded
  const ends = new Map() // edge id -> [from, to]
  const adjacency = new Map() // node id -> Set of [neighbour id, edge id]
  const edgesByPair = new Map() // "from>to" -> edge ids
  for (const [id, el] of edges) {
    const from = el.getAttribute('data-from')
    const to = el.getAttribute('data-to')
    ends.set(id, [from, to])
    const pair = `${from}>${to}`
    edgesByPair.set(pair, [...(edgesByPair.get(pair) || []), id])
    for (const [a, b] of [[from, to], [to, from]]) {
      if (!adjacency.has(a)) adjacency.set(a, new Set())
      adjacency.get(a).add([b, id])
    }
  }
  // Directed structure for collapsing (attack trees: parent -> child)
  const children = new Map()
  const parents = new Map()
  for (const [from, to] of ends.values()) {
    if (!children.has(from)) children.set(from, new Set())
    if (!parents.has(to)) parents.set(to, new Set())
    children.get(from).add(to)
    parents.get(to).add(from)
  }
  // Directed links for reachability: drawn edges, plus links the module's
  // analysis follows without drawing them (views.implied: [from, to])
  const forward = new Map() // node id -> Map(next id -> edge ids)
  const backward = new Map()
  function link(from, to, edgeId) {
    for (const [index, a, b] of [[forward, from, to], [backward, to, from]]) {
      if (!index.has(a)) index.set(a, new Map())
      if (!index.get(a).has(b)) index.get(a).set(b, [])
      if (edgeId) index.get(a).get(b).push(edgeId)
    }
  }
  for (const [id, [from, to]] of ends) link(from, to, id)
  const implied = usable && usable.views && Array.isArray(usable.views.implied) ? usable.views.implied : []
  for (const pair of implied) {
    if (Array.isArray(pair) && nodes.has(pair[0]) && nodes.has(pair[1])) link(pair[0], pair[1], null)
  }

  // What-if scenario: removed nodes, blocked edges and mitigated ids (module
  // items such as threats). It outlives the view modes, like folding.
  const scenario = { nodes: new Set(), edges: new Set(), mitigated: new Set() }
  let scenarioSummary = null
  // Nodes out of the picture: those removed, and those that need one (views.requires:
  // an exploit needs its vulnerability, so patching the vulnerability removes it)
  let removed = new Set()
  const requires = usable && usable.views && usable.views.requires && typeof usable.views.requires === 'object' ? usable.views.requires : {}
  function withDependents(ids) {
    const out = new Set(ids)
    let changed = true
    while (changed) {
      changed = false
      for (const [id, needs] of Object.entries(requires)) {
        if (!out.has(id) && nodes.has(id) && [].concat(needs).some((n) => out.has(n))) {
          out.add(id)
          changed = true
        }
      }
    }
    return out
  }

  function scenarioActive() {
    return scenario.nodes.size > 0 || scenario.edges.size > 0 || scenario.mitigated.size > 0
  }

  /** The links out of (or into) a node: [other, edge ids], without what the scenario removes. */
  function* links(id, direction, applyScenario = true) {
    const index = direction === 'in' ? backward : forward
    if (applyScenario && removed.has(id)) return
    for (const [other, edgeIds] of index.get(id) || []) {
      if (applyScenario) {
        if (removed.has(other)) continue
        // Blocking every drawn edge between the two cuts the link; implied links go with their nodes
        if (edgeIds.length && edgeIds.every((e) => scenario.edges.has(e))) continue
        yield [other, edgeIds.filter((e) => !scenario.edges.has(e))]
      } else yield [other, edgeIds]
    }
  }

  /** Breadth-first search along (out) or against (in) the links: hops per node, edges walked. */
  function reachFrom(start, direction, depth, applyScenario = true) {
    const hops = new Map([[start, 0]])
    const walked = new Set()
    let frontier = [start]
    for (let d = 1; frontier.length && d <= depth; d++) {
      const next = []
      for (const id of frontier) {
        for (const [other, edgeIds] of links(id, direction, applyScenario)) {
          edgeIds.forEach((e) => walked.add(e))
          if (!hops.has(other)) {
            hops.set(other, d)
            next.push(other)
          }
        }
      }
      frontier = next
    }
    return { hops, walked }
  }

  /**
   * Simple paths from source to target along the links, as the library
   * searches them (depth-first, no node twice, at most maxPaths paths of at
   * most maxDepth nodes).
   */
  function pathsBetween(source, target, { maxPaths = MAX_PATHS, maxDepth = MAX_PATH_NODES } = {}, applyScenario = true) {
    const found = []
    if (!nodes.has(source) || !nodes.has(target)) return found
    if (applyScenario && (removed.has(source) || removed.has(target))) return found
    const stack = [[source, [source]]]
    while (stack.length && found.length < maxPaths) {
      const [current, path] = stack.pop()
      if (path.length > maxDepth) continue
      if (current === target) {
        found.push(path)
        continue
      }
      // Sorted like the library, so the same paths are found when maxPaths cuts the search short
      const next = [...links(current, 'out', applyScenario)].map(([other]) => other).sort()
      for (const other of next.reverse()) if (!path.includes(other)) stack.push([other, [...path, other]])
    }
    return found
  }

  // Threat models: every threat with its STRIDE letter and target (views.threats);
  // a mitigated one leaves the STRIDE overlay, badges and counts
  const threatItems = (usable && usable.views && Array.isArray(usable.views.threats) ? usable.views.threats : []).filter(
    (t) => t && t.id != null && (nodes.has(t.ref) || edges.has(t.ref))
  )
  function openThreats(applyScenario = true) {
    return threatItems.filter((t) => !applyScenario || !scenario.mitigated.has(String(t.id)))
  }
  /** views.stride as the open threats leave it (letters kept, so overlay keys stay). */
  function strideNow() {
    const out = {}
    const original = (usable && usable.views && usable.views.stride) || {}
    const open = openThreats()
    for (const letter of Object.keys(original)) {
      out[letter] = original[letter].filter((ref) => open.some((t) => t.category === letter && t.ref === ref))
    }
    return out
  }

  function edgeOut(id) {
    const [from, to] = ends.get(id)
    return scenario.edges.has(id) || removed.has(from) || removed.has(to)
  }

  /**
   * Without / with the scenario: attack paths and source / target pairs
   * still connected, nodes and zones reachable from the entry points, and
   * inversions left.
   */
  function summarize() {
    const views = (usable && usable.views) || {}
    const pairs = pathPairs(views)
      .filter((p) => p && nodes.has(p.source) && nodes.has(p.target))
      .map((p) => [p.source, p.target])
    const entries = [...new Set([...pairs.map(([source]) => source), ...(Array.isArray(views.entries) ? views.entries : [])])].filter((id) => nodes.has(id))
    const side = (applyScenario) => {
      let paths = 0
      const open = []
      for (const [source, target] of pairs) {
        const n = pathsBetween(source, target, {}, applyScenario).length
        paths += n
        if (n) open.push(`${source}>${target}`)
      }
      const reached = new Set()
      for (const id of entries) {
        for (const other of reachFrom(id, 'out', Infinity, applyScenario).hops.keys()) if (!entries.includes(other)) reached.add(other)
      }
      // Zones (top-level groups) of the nodes reached
      const zones = new Set()
      for (const id of reached) {
        const entry = usable && usable.nodes[id]
        const chain = entry && entry.group ? ancestors(entry.group) : []
        if (chain.length) zones.add(chain[chain.length - 1])
      }
      // Inversions left: their edge neither blocked nor gone with a removed node
      const left = inversions.filter((id) => !applyScenario || !edgeOut(id))
      return { paths, open, reached, zones: [...zones].sort(), inversions: left }
    }
    const threatCounts = (applyScenario) => {
      const counts = {}
      for (const t of openThreats(applyScenario)) counts[t.category] = (counts[t.category] || 0) + 1
      return counts
    }
    const inversions = (Array.isArray(views.inversions) ? views.inversions : []).map((i) => i && i.id).filter((id) => edges.has(id))
    const before = side(false)
    const after = side(true)
    const [byBefore, byAfter] = [threatCounts(false), threatCounts(true)]
    return {
      threats: {
        before: openThreats(false).length,
        after: openThreats(true).length,
        byCategory: Object.fromEntries(Object.keys(byBefore).map((letter) => [letter, { before: byBefore[letter], after: byAfter[letter] || 0 }]))
      },
      inversions: { before: before.inversions.length, after: after.inversions.length },
      zones: { before: before.zones, after: after.zones },
      paths: { before: before.paths, after: after.paths },
      pairs: { total: pairs.length, before: before.open.length, after: after.open.length },
      // Source / target pairs the scenario cuts off completely
      closed: before.open.filter((pair) => !after.open.includes(pair)).map((pair) => pair.split('>')),
      reachable: { before: before.reached.size, after: after.reached.size },
      entries
    }
  }

  // Decorations painted in their own layers name their element
  const badges = [...svg.querySelectorAll('g.usv-badge[data-ref]')]
  const edgeLabels = [...svg.querySelectorAll('g.usv-edge-label[data-from][data-to]')]
  const hitPaths = [...svg.querySelectorAll('.usv-hit')]
  // Shared attack-tree rails list the edges they carry ("a>b c>d")
  const rails = [...svg.querySelectorAll('g.usv-rail[data-edges]')].map((el) => ({
    el,
    ids: el
      .getAttribute('data-edges')
      .split(/\s+/)
      .flatMap((pair) => edgesByPair.get(pair) || [])
  }))

  function ancestors(groupId) {
    const out = []
    const seen = new Set()
    let g = groupId
    while (g && !seen.has(g) && usable && usable.groups[g]) {
      seen.add(g)
      out.push(g)
      g = usable.groups[g].parent
    }
    return out
  }

  /** A node's values for one filter dimension (strings). */
  function valuesOf(id, name) {
    const entry = usable ? usable.nodes[id] : null
    const el = nodes.get(id)
    if (name === 'kind') return [(entry && entry.kind) || el.getAttribute('data-kind') || '']
    if (name === 'severity') return [(entry && entry.severity) || el.getAttribute('data-severity') || '']
    if (name === 'group') return entry && entry.group ? ancestors(entry.group) : []
    const value = entry && entry.facets ? entry.facets[name] : undefined
    return value == null ? [] : [].concat(value).map(String)
  }

  function labelOf(id) {
    const entry = usable ? usable.nodes[id] : null
    return (entry && entry.label) || nodes.get(id).getAttribute('data-label') || id
  }

  function filtering() {
    return view.query !== '' || Object.keys(view.filters).length > 0
  }

  /** Node ids matching the search text and every filter, in drawing order. */
  function matching() {
    const q = view.query.toLowerCase()
    const out = []
    for (const id of nodes.keys()) {
      if (q && !labelOf(id).toLowerCase().includes(q) && !id.toLowerCase().includes(q)) continue
      let ok = true
      for (const [name, wanted] of Object.entries(view.filters)) {
        if (!valuesOf(id, name).some((v) => wanted.has(v))) {
          ok = false
          break
        }
      }
      if (ok) out.push(id)
    }
    return out
  }

  function neighbourhood(start, depth) {
    const shown = new Set([start])
    const lit = new Set()
    let frontier = [start]
    for (let d = 0; d < depth; d++) {
      const next = []
      for (const id of frontier) {
        for (const [other, edgeId] of adjacency.get(id) || []) {
          lit.add(edgeId)
          if (!shown.has(other)) {
            shown.add(other)
            next.push(other)
          }
        }
      }
      frontier = next
    }
    return [shown, lit]
  }

  function pathEdges(path) {
    const lit = new Set()
    for (let i = 0; i + 1 < path.length; i++) {
      for (const pair of [`${path[i]}>${path[i + 1]}`, `${path[i + 1]}>${path[i]}`]) {
        for (const id of edgesByPair.get(pair) || []) lit.add(id)
      }
    }
    return lit
  }

  /** Nodes, edges and badges of one overlay (a model view) for some of its keys. */
  function overlayParts(name, keys) {
    const data = name === 'stride' && threatItems.length ? strideNow() : usable && usable.views ? usable.views[name] : null
    const out = { nodes: new Set(), edges: new Set(), badges: new Map() }
    const add = (ref) => (edges.has(ref) ? out.edges : nodes.has(ref) ? out.nodes : null)?.add(ref)
    // ownEdges: the item's own edges when parallel ones join the same nodes (MAESTRO chains)
    const addPath = (ids, ownEdges = null) => {
      const drawn = ids.filter((id) => nodes.has(id))
      drawn.forEach((id) => out.nodes.add(id))
      const lit = Array.isArray(ownEdges) ? ownEdges.filter((id) => edges.has(id)) : pathEdges(drawn)
      lit.forEach((id) => out.edges.add(id))
    }
    if (Array.isArray(data)) {
      for (const item of data) {
        if (Array.isArray(item)) addPath([...item, item[0]]) // a cycle closes on itself
        else if (item && Array.isArray(item.path)) {
          if (keys.length && !keys.includes(item.id)) continue
          addPath(item.path, item.edges)
        } else if (item && item.id) {
          add(item.id)
          if (typeof item.score === 'number' && nodes.has(item.id)) out.badges.set(item.id, String(item.score))
        }
      }
    } else if (data && typeof data === 'object') {
      for (const key of keys.length ? keys : Object.keys(data)) {
        for (const ref of data[key] || []) {
          add(ref)
          // STRIDE: each node lists the selected letters it carries
          if (name === 'stride' && nodes.has(ref)) out.badges.set(ref, `${out.badges.get(ref) || ''}${key}`)
        }
      }
    }
    return out
  }

  /** Nodes hidden by collapsing: every parent hidden or collapsed (a shared child stays while one parent is open). */
  function hiddenNodes() {
    const hidden = new Set()
    if (!collapsed.size) return hidden
    let changed = true
    while (changed) {
      changed = false
      for (const id of nodes.keys()) {
        if (hidden.has(id)) continue
        const ps = parents.get(id)
        if (ps && ps.size && [...ps].every((p) => hidden.has(p) || collapsed.has(p))) {
          hidden.add(id)
          changed = true
        }
      }
    }
    return hidden
  }

  function foldedUnder(id, hidden) {
    const seen = new Set()
    const stack = [...(children.get(id) || [])]
    while (stack.length) {
      const c = stack.pop()
      if (seen.has(c) || !hidden.has(c)) continue
      seen.add(c)
      stack.push(...(children.get(c) || []))
    }
    return seen.size
  }

  let lastBadges = {}

  function state() {
    return {
      query: view.query,
      filters: Object.fromEntries(Object.entries(view.filters).map(([k, v]) => [k, [...v]])),
      focus: view.focus,
      depth: view.depth,
      path: view.path ? [...view.path] : null,
      reach: view.reach ? { ...view.reach, hops: Object.fromEntries(reachFrom(view.reach.id, view.reach.direction, view.reach.depth).hops) } : null,
      overlay: view.overlay ? { name: view.overlay.name, keys: [...view.overlay.keys] } : null,
      collapsed: [...collapsed],
      whatIf: scenarioActive()
        ? {
            removeNodes: [...scenario.nodes],
            removeEdges: [...scenario.edges],
            mitigate: [...scenario.mitigated],
            alsoRemoved: [...removed].filter((id) => !scenario.nodes.has(id)),
            summary: scenarioSummary
          }
        : null,
      badges: { ...lastBadges },
      matches: filtering() ? matching() : null
    }
  }

  // Runtime badges (overlay values, "+N" on folded nodes), placed from each node's box
  let badgeLayer = null
  function drawBadges(entries) {
    if (badgeLayer) badgeLayer.remove()
    badgeLayer = null
    if (!entries.size) return
    badgeLayer = layer('badges')
    for (const [id, text] of entries) {
      const el = nodes.get(id)
      if (!el || typeof el.getBBox !== 'function') continue
      let box
      try {
        box = el.getBBox()
      } catch {
        continue
      }
      const g = document.createElementNS(SVG_NS, 'g')
      g.setAttribute('class', 'usv-ov-badge')
      g.setAttribute('data-ref', id)
      const width = 8 + 6.5 * text.length
      const rect = document.createElementNS(SVG_NS, 'rect')
      rect.setAttribute('x', String(box.x - width / 2 + 4))
      rect.setAttribute('y', String(box.y - 9))
      rect.setAttribute('width', String(width))
      rect.setAttribute('height', '16')
      rect.setAttribute('rx', '8')
      const label = document.createElementNS(SVG_NS, 'text')
      label.setAttribute('x', String(box.x + 4))
      label.setAttribute('y', String(box.y + 3))
      label.setAttribute('text-anchor', 'middle')
      label.textContent = text
      g.append(rect, label)
      badgeLayer.appendChild(g)
    }
  }

  // Removed nodes are struck through (a runtime line across the node's box)
  let strikeLayer = null
  function drawStrikes() {
    if (strikeLayer) strikeLayer.remove()
    strikeLayer = null
    if (!removed.size) return
    strikeLayer = layer('whatif')
    for (const id of removed) {
      const el = nodes.get(id)
      if (!el || typeof el.getBBox !== 'function') continue
      let box
      try {
        box = el.getBBox()
      } catch {
        continue
      }
      const line = document.createElementNS(SVG_NS, 'line')
      line.setAttribute('class', 'usv-strike')
      line.setAttribute('data-ref', id)
      line.setAttribute('x1', String(box.x - 2))
      line.setAttribute('y1', String(box.y + box.height / 2))
      line.setAttribute('x2', String(box.x + box.width + 2))
      line.setAttribute('y2', String(box.y + box.height / 2))
      strikeLayer.appendChild(line)
    }
  }

  function apply() {
    let shown = null // nodes left undimmed (null: everything)
    let lit = null // nodes highlighted
    let litEdges = null // edges highlighted (null: follow their ends)
    let overlayBadges = new Map()
    const hidden = hiddenNodes()
    if (view.path) {
      shown = new Set(view.path)
      lit = shown
      litEdges = pathEdges(view.path)
    } else if (view.reach) {
      const { hops, walked } = reachFrom(view.reach.id, view.reach.direction, view.reach.depth)
      shown = new Set(hops.keys())
      lit = shown
      litEdges = walked
      // Hop counts on every node reached
      for (const [id, n] of hops) if (n > 0) overlayBadges.set(id, String(n))
    } else if (view.focus) {
      ;[shown, litEdges] = neighbourhood(view.focus, view.depth)
      lit = shown
    } else if (view.overlay) {
      const parts = overlayParts(view.overlay.name, view.overlay.keys)
      shown = new Set(parts.nodes)
      for (const id of parts.edges) ends.get(id).forEach((n) => shown.add(n))
      lit = parts.nodes
      litEdges = parts.edges.size ? parts.edges : null
      overlayBadges = parts.badges
    } else if (filtering()) {
      shown = new Set(matching())
      lit = view.query ? shown : null
    }
    for (const [id, el] of nodes) {
      el.classList.toggle('usv-removed', removed.has(id))
      el.classList.toggle('usv-hidden', hidden.has(id))
      el.classList.toggle('usv-dim', shown !== null && !shown.has(id))
      el.classList.toggle('usv-hl', lit !== null && lit.has(id))
    }
    const edgeOn = new Map()
    const edgeHidden = new Map()
    for (const [id, el] of edges) {
      const [from, to] = ends.get(id)
      const gone = hidden.has(from) || hidden.has(to) || collapsed.has(from)
      const on = litEdges ? litEdges.has(id) : shown === null || (shown.has(from) && shown.has(to))
      edgeOn.set(id, on)
      edgeHidden.set(id, gone)
      el.classList.toggle('usv-removed', scenario.edges.has(id) || removed.has(from) || removed.has(to))
      el.classList.toggle('usv-hidden', gone)
      el.classList.toggle('usv-dim', !on)
      el.classList.toggle('usv-hl', !!litEdges && litEdges.has(id))
    }
    for (const hit of hitPaths) hit.classList.toggle('usv-hidden', !!edgeHidden.get(hit.getAttribute('data-edge-ref')))
    // A shared rail dims (hides) only when every edge it carries does, lights when any does
    const edgeRemoved = (id) => edges.get(id).classList.contains('usv-removed')
    for (const rail of rails) {
      rail.el.classList.toggle('usv-removed', rail.ids.length > 0 && rail.ids.every(edgeRemoved))
      rail.el.classList.toggle('usv-hidden', rail.ids.length > 0 && rail.ids.every((id) => edgeHidden.get(id)))
      rail.el.classList.toggle('usv-dim', rail.ids.length > 0 && rail.ids.every((id) => !edgeOn.get(id)))
      rail.el.classList.toggle('usv-hl', !!litEdges && rail.ids.some((id) => litEdges.has(id)))
    }
    // Badges follow their node, edge labels their edge(s)
    for (const el of badges) {
      const id = el.getAttribute('data-ref')
      el.classList.toggle('usv-hidden', hidden.has(id))
      el.classList.toggle('usv-dim', shown !== null && !shown.has(id))
    }
    for (const el of edgeLabels) {
      const ids = edgesByPair.get(`${el.getAttribute('data-from')}>${el.getAttribute('data-to')}`) || []
      el.classList.toggle('usv-hidden', ids.length > 0 && ids.every((id) => edgeHidden.get(id)))
      el.classList.toggle('usv-dim', ids.length > 0 && ids.every((id) => !edgeOn.get(id)))
      el.classList.toggle('usv-removed', ids.length > 0 && ids.every(edgeRemoved))
    }
    // A group dims when none of its (nested) members is shown
    if (usable) {
      const live = new Set()
      if (shown !== null) {
        for (const id of shown) {
          const entry = usable.nodes[id]
          if (entry && entry.group) for (const g of ancestors(entry.group)) live.add(g)
        }
      }
      for (const [id, el] of groups) el.classList.toggle('usv-dim', shown !== null && !live.has(id))
    }
    svg.classList.toggle('usv-filtered', shown !== null)
    // Overlay values, and "+N" on folded nodes
    const runtimeBadges = new Map(overlayBadges)
    for (const id of collapsed) {
      const n = foldedUnder(id, hidden)
      if (n && !hidden.has(id)) runtimeBadges.set(id, `+${n}`)
    }
    lastBadges = Object.fromEntries(runtimeBadges)
    drawBadges(runtimeBadges)
    drawStrikes()
    emit('view', state())
  }

  // ------------------------------------------------------------- keyboard
  // The picture is one tab stop; arrows move a focus ring between nodes by
  // position, Enter / Space select, Escape clears. Each node gets an
  // accessible name; UIs announce the 'focus' event in an aria-live region.

  let focused = null
  const title = (usable && usable.title) || svg.getAttribute('data-usv-module') || 'diagram'
  const savedA11y = { tabindex: svg.getAttribute('tabindex'), role: svg.getAttribute('role'), label: svg.getAttribute('aria-label') }
  if (keyboard) {
    svg.setAttribute('tabindex', '0')
    svg.setAttribute('role', 'application')
    svg.setAttribute('aria-label', `${title}: interactive diagram. Arrow keys move between nodes, Enter selects, Escape clears.`)
    for (const [id, el] of nodes) {
      const entry = usable ? usable.nodes[id] : null
      const parts = [labelOf(id), (entry && entry.kind) || el.getAttribute('data-kind'), entry && entry.severity]
      el.setAttribute('aria-label', parts.filter(Boolean).join(', '))
    }
  }

  function centre(id) {
    const el = nodes.get(id)
    if (typeof el.getBBox !== 'function') return null
    try {
      const b = el.getBBox()
      return { x: b.x + b.width / 2, y: b.y + b.height / 2 }
    } catch {
      return null
    }
  }

  /** The nearest visible node in a direction (drawing order when there is no layout, e.g. jsdom). */
  function step(from, key) {
    const order = [...nodes.keys()].filter((id) => !nodes.get(id).classList.contains('usv-hidden'))
    if (!order.length) return null
    if (!from || !order.includes(from)) return order[0]
    if (key === 'Home') return order[0]
    if (key === 'End') return order[order.length - 1]
    const here = centre(from)
    if (!here) {
      const i = order.indexOf(from) + (key === 'ArrowRight' || key === 'ArrowDown' ? 1 : -1)
      return order[Math.min(order.length - 1, Math.max(0, i))]
    }
    const [dx, dy] = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[key]
    let best = null
    let bestScore = Infinity
    for (const id of order) {
      if (id === from) continue
      const c = centre(id)
      if (!c) continue
      const ax = c.x - here.x
      const ay = c.y - here.y
      const along = ax * dx + ay * dy
      if (along <= 0) continue
      const across = Math.abs(ax * dy - ay * dx)
      const score = along + 2 * across // prefer straight ahead
      if (score < bestScore) {
        bestScore = score
        best = id
      }
    }
    return best || from
  }

  function setFocus(id) {
    if (focused) mark({ type: 'node', id: focused }, 'usv-focus', false)
    focused = id
    if (focused) mark({ type: 'node', id: focused }, 'usv-focus', true)
    emit('focus', focused ? { type: 'node', id: focused } : null, focused ? nodes.get(focused).getAttribute('aria-label') : '')
  }

  function onKey(event) {
    const key = event.key
    if (['ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp', 'Home', 'End'].includes(key)) {
      event.preventDefault()
      setFocus(step(focused, key))
    } else if ((key === 'Enter' || key === ' ') && focused) {
      event.preventDefault()
      select({ type: 'node', id: focused })
    } else if (key === 'Escape') {
      select(null)
    }
  }
  if (keyboard) svg.addEventListener('keydown', onKey)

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

    /** Search labels and ids (case-insensitive substring; '' clears). Returns the matching node ids. */
    search(text) {
      view.query = String(text || '').trim()
      view.focus = null
      view.path = null
      view.overlay = null
      view.reach = null
      apply()
      return state().matches || []
    },

    /** Filter one dimension (kind, severity, group, or a model facet) to some values; empty/null clears it. */
    filter(name, values) {
      const wanted = new Set([].concat(values || []).map(String))
      if (wanted.size) view.filters[name] = wanted
      else delete view.filters[name]
      view.focus = null
      view.path = null
      view.overlay = null
      view.reach = null
      apply()
      return state().matches || []
    },

    /** Focus a node and its neighbours up to `depth` hops (null clears). */
    neighbours(id, { depth = 1 } = {}) {
      view.focus = id && nodes.has(id) ? id : null
      view.depth = Math.max(1, depth)
      view.path = null
      view.reach = null
      apply()
    },

    /**
     * Show what a node reaches ('out') or what reaches it ('in'), following
     * the links in their direction, with hop counts (null clears). Returns
     * {node id: hops}.
     */
    reach(id, { direction = 'out', depth = Infinity } = {}) {
      view.reach = id && nodes.has(id) ? { id, direction: direction === 'in' ? 'in' : 'out', depth: Math.max(1, depth) } : null
      view.focus = null
      view.path = null
      view.overlay = null
      apply()
      return view.reach ? Object.fromEntries(reachFrom(view.reach.id, view.reach.direction, view.reach.depth).hops) : {}
    },

    /** Nodes a node has links to ('out') or from ('in'), drawn or implied: whether reach() has anything to show. */
    canReach(id, direction = 'out') {
      const index = direction === 'in' ? backward : forward
      return !!index.get(id) && index.get(id).size > 0
    },

    /**
     * Set the what-if scenario (null clears it): nodes removed (patched,
     * taken offline), edges blocked, ids mitigated (module items such as
     * threats). Reachability and findPaths() follow it; removed elements
     * are struck through. Returns the summary: attack paths and reachable
     * source / target pairs before -> after, the pairs cut off, and nodes
     * reachable from the entry points before -> after.
     */
    whatIf(next) {
      const { removeNodes = [], removeEdges = [], mitigate = [] } = next || {}
      scenario.nodes = new Set([].concat(removeNodes).filter((id) => nodes.has(id)))
      scenario.edges = new Set([].concat(removeEdges).filter((id) => edges.has(id)))
      scenario.mitigated = new Set([].concat(mitigate).map(String))
      removed = withDependents(scenario.nodes)
      scenarioSummary = scenarioActive() ? summarize() : null
      apply()
      return scenarioSummary
    },

    /**
     * The what-if action the module offers on an element ('Mark patched',
     * 'Block'...), or null. toggleWhatIf() adds it to / takes it out of
     * the scenario.
     */
    whatIfAction(r) {
      if (!r || !usable) return null
      const actions = WHAT_IF_ACTIONS[usable.module] || {}
      if (r.type === 'edge') return edges.has(r.id) ? actions.edge || null : null
      if (r.type !== 'node' || !nodes.has(r.id)) return null
      return (actions.node || {})[valuesOf(r.id, 'kind')[0]] || null
    },
    /** Whether an element is in the scenario: 'removed' (chosen), 'dependent' (needs a removed one) or null. */
    whatIfState(r) {
      if (!r) return null
      if (r.type === 'edge') return scenario.edges.has(r.id) ? 'removed' : null
      if (scenario.nodes.has(r.id)) return 'removed'
      return removed.has(r.id) ? 'dependent' : null
    },
    toggleWhatIf(r) {
      if (!this.whatIfAction(r)) return scenarioSummary
      const key = r.type === 'edge' ? 'edges' : 'nodes'
      const next = new Set(scenario[key])
      if (next.has(r.id)) next.delete(r.id)
      else next.add(r.id)
      return this.whatIf({
        removeNodes: key === 'nodes' ? [...next] : [...scenario.nodes],
        removeEdges: key === 'edges' ? [...next] : [...scenario.edges],
        mitigate: [...scenario.mitigated]
      })
    },

    /** Threats on an element (threat models), in the order of its "Threats" list: [{id, category, cvss, mitigated}]. */
    threatsOf(r) {
      if (!r) return []
      return threatItems
        .filter((t) => t.ref === r.id && (r.type === 'edge' ? edges.has(r.id) : nodes.has(r.id)))
        .map((t) => ({ id: String(t.id), category: t.category, cvss: typeof t.cvss === 'number' ? t.cvss : null, mitigated: scenario.mitigated.has(String(t.id)) }))
    },
    /** Mark a threat mitigated in the scenario, or take the mark back. */
    toggleMitigated(id) {
      const next = new Set(scenario.mitigated)
      if (next.has(String(id))) next.delete(String(id))
      else if (threatItems.some((t) => String(t.id) === String(id))) next.add(String(id))
      else return scenarioSummary
      return this.whatIf({ removeNodes: [...scenario.nodes], removeEdges: [...scenario.edges], mitigate: [...next] })
    },

    /** Simple paths from source to target under the scenario, within the library's limits. */
    findPaths(source, target, options = {}) {
      return pathsBetween(source, target, options)
    },

    /** Highlight a path given as node ids (null clears). */
    showPath(ids) {
      const path = (ids || []).filter((id) => nodes.has(id))
      view.path = path.length ? path : null
      view.focus = null
      view.reach = null
      apply()
    },

    /** Model views that can be shown as overlays: [{name, title, keys}] (keys empty: on / off). */
    overlays() {
      if (!usable || !usable.views) return []
      return Object.entries(usable.views)
        .filter(
          ([name, data]) =>
            // a plain value (a name, a number) is model data, never an overlay
            !NOT_OVERLAYS.has(name) && data && typeof data === 'object' && (Array.isArray(data) ? data.length : Object.keys(data).length)
        )
        .map(([name, data]) => ({
          name,
          title: OVERLAY_TITLES[name] || name,
          keys: Array.isArray(data)
            ? data.filter((item) => item && Array.isArray(item.path)).map((item) => item.id)
            : Object.keys(data)
        }))
    },

    /** Show an overlay for some of its keys (all when empty); a null name clears it. */
    overlay(name, keys = []) {
      view.overlay = name ? { name, keys: [].concat(keys || []).map(String) } : null
      view.focus = null
      view.path = null
      view.reach = null
      apply()
    },

    /** Fold / unfold a node's subtree (nodes reached only through it hide; layout never moves). */
    collapse(id) {
      if (nodes.has(id) && children.has(id)) collapsed.add(id)
      apply()
    },
    expand(id) {
      collapsed.delete(id)
      apply()
    },
    toggleCollapse(id) {
      if (collapsed.has(id)) collapsed.delete(id)
      else if (nodes.has(id) && children.has(id)) collapsed.add(id)
      apply()
    },
    /** True when a node has children to fold. */
    canCollapse(id) {
      return children.has(id) && children.get(id).size > 0
    },
    /** Fold every node at `depth` hops below the roots (1: the roots' children). */
    collapseToDepth(depth) {
      collapsed.clear()
      let level = [...nodes.keys()].filter((id) => !(parents.get(id) || new Set()).size)
      const seen = new Set(level)
      for (let d = 0; d < depth && level.length; d++) {
        const next = []
        for (const id of level) {
          for (const c of children.get(id) || []) {
            if (!seen.has(c)) {
              seen.add(c)
              next.push(c)
            }
          }
        }
        level = next
      }
      for (const id of level) if (children.has(id)) collapsed.add(id)
      apply()
    },
    expandAll() {
      collapsed.clear()
      apply()
    },

    /** Clear search, filters, neighbour focus, path and overlay (selection, folding and the what-if scenario are kept). */
    reset() {
      view.query = ''
      view.filters = {}
      view.focus = null
      view.path = null
      view.overlay = null
      view.reach = null
      apply()
    },

    /** Current search, filters, focus, path and matching node ids. */
    state,

    /** The node the keyboard focus ring is on (id or null). */
    get focused() {
      return focused
    },

    /** Subscribe to 'select' (ref|null), 'hover' (ref|null, {clientX, clientY}), 'view' (state) or 'focus' (ref|null, accessible name); returns unsubscribe. */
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
      svg.removeEventListener('keydown', onKey)
      if (focused) mark({ type: 'node', id: focused }, 'usv-focus', false)
      if (keyboard) {
        for (const [name, value] of [['tabindex', savedA11y.tabindex], ['role', savedA11y.role], ['aria-label', savedA11y.label]]) {
          if (value === null) svg.removeAttribute(name)
          else svg.setAttribute(name, value)
        }
        for (const el of nodes.values()) el.removeAttribute('aria-label')
      }
      mark(selected, 'usv-selected', false)
      mark(hovered, 'usv-hover', false)
      for (const el of svg.querySelectorAll('.usv-dim, .usv-hl, .usv-hidden, .usv-removed')) {
        el.classList.remove('usv-dim', 'usv-hl', 'usv-hidden', 'usv-removed')
      }
      svg.classList.remove('usv-interactive', 'usv-has-selection', 'usv-filtered')
      for (const g of runtime) g.remove()
      runtime.length = 0
      for (const set of Object.values(listeners)) set.clear()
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
  const link = (id) => ({ id, label: label(id) })
  let title = entry.label || r.id
  if (r.type === 'edge' && !entry.label) title = `${label(entry.from)} → ${label(entry.to)}`

  // Cross-references the UI can follow: a node's neighbours, its group, a group's members
  const connections = { to: [], from: [] }
  if (r.type === 'node') {
    const seen = { to: new Set(), from: new Set() }
    for (const e of model.edges) {
      if (e.from === r.id && e.to !== r.id && !seen.to.has(e.to)) {
        seen.to.add(e.to)
        connections.to.push(link(e.to))
      }
      if (e.to === r.id && e.from !== r.id && !seen.from.has(e.from)) {
        seen.from.add(e.from)
        connections.from.push(link(e.from))
      }
    }
  }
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
    // As shown: a module's own wording (views.facet_labels) replaces the raw values
    facets: Object.fromEntries(
      Object.entries(entry.facets || {}).map(([k, v]) => [
        k,
        Array.isArray(v) ? v.map((x) => facetLabel(model, k, x)) : facetLabel(model, k, v)
      ])
    ),
    from: r.type === 'edge' ? label(entry.from) : null,
    to: r.type === 'edge' ? label(entry.to) : null,
    members: r.type === 'group' ? (entry.members || []).length : null,
    // ids to follow (select + centre)
    fromId: r.type === 'edge' ? entry.from : null,
    toId: r.type === 'edge' ? entry.to : null,
    groupId: entry.group || null,
    memberList: r.type === 'group' ? (entry.members || []).map(link) : [],
    connections
  }
}

// Security identifiers in text, linked to their reference pages (ATLAS before ATT&CK: AML.T0051 is not T0051)
const REF_PATTERN = /\b(AML\.T\d{4}(?:\.\d{3})?)|\b(CVE-\d{4}-\d{4,})\b|\b(CWE-\d+)\b|\b(T\d{4}(?:\.\d{3})?)\b/g

function refUrl(atlas, cve, cwe, attack) {
  if (atlas) return `https://atlas.mitre.org/techniques/${atlas}`
  if (cve) return `https://nvd.nist.gov/vuln/detail/${cve}`
  if (cwe) return `https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html`
  const [technique, sub] = attack.split('.')
  return `https://attack.mitre.org/techniques/${technique}/${sub ? `${sub}/` : ''}`
}

/**
 * A facet value as shown: a group's label, the model's own wording
 * (`views.facet_labels`, e.g. a kill chain's legend) or the value itself.
 */
export function facetLabel(model, name, value) {
  if (!model) return value
  if (name === 'group') return (model.groups[value] || {}).label || value
  const labels = ((model.views || {}).facet_labels || {})[name] || {}
  return Object.prototype.hasOwnProperty.call(labels, value) ? String(labels[value]) : value
}

/**
 * Engagements [IV7.11]: where else an element appears, from the engagement's
 * shared links ([{key, kind, value, refs: [{picture, type, id}]}]).
 *
 * @returns {{picture: string, type: string, id: string, reasons: string[]}[]} one entry per other element
 */
export function crossReferences(links, picture, r) {
  if (!Array.isArray(links) || !r) return []
  const out = new Map()
  for (const link of links) {
    if (!link || !Array.isArray(link.refs)) continue
    if (!link.refs.some((x) => x.picture === picture && x.id === r.id && x.type === r.type)) continue
    for (const x of link.refs) {
      if (x.picture === picture) continue
      const key = `${x.picture}/${x.type}/${x.id}`
      if (!out.has(key)) out.set(key, { picture: x.picture, type: x.type, id: x.id, reasons: [] })
      const reason = link.kind === 'label' ? 'same name' : link.value
      if (!out.get(key).reasons.includes(reason)) out.get(key).reasons.push(reason)
    }
  }
  return [...out.values()]
}

/**
 * Split text into parts, linking CVE, CWE, MITRE ATT&CK and ATLAS identifiers.
 * The UI sets each part as text (an <a> for linked ones): nothing is parsed as HTML.
 *
 * @returns {{text: string, href?: string}[]}
 */
export function linkify(text) {
  const value = String(text)
  const parts = []
  let last = 0
  for (const match of value.matchAll(REF_PATTERN)) {
    if (match.index > last) parts.push({ text: value.slice(last, match.index) })
    parts.push({ text: match[0], href: refUrl(match[1], match[2], match[3], match[4]) })
    last = match.index + match[0].length
  }
  if (last < value.length || !parts.length) parts.push({ text: value.slice(last) })
  return parts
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

/** Read a deep link: "#node=<id>" and/or "#path=<id>,<id>,..." (ids as drawn). */
export function parseHash(hash) {
  const params = new URLSearchParams(String(hash || '').replace(/^#/, ''))
  const path = (params.get('path') || '').split(',').filter(Boolean)
  // whatif=n:<node>,e:<edge>,m:<threat> (each id percent-encoded)
  let whatIf = null
  for (const item of (params.get('whatif') || '').split(',').filter(Boolean)) {
    const key = { n: 'removeNodes', e: 'removeEdges', m: 'mitigate' }[item.slice(0, 1)]
    if (!key || item[1] !== ':') continue
    let id
    try {
      id = decodeURIComponent(item.slice(2))
    } catch {
      continue
    }
    whatIf = whatIf || { removeNodes: [], removeEdges: [], mitigate: [] }
    whatIf[key].push(id)
  }
  return { node: params.get('node') || null, path: path.length ? path : null, whatIf }
}

/** Write a deep link for a selected node, a path and / or a what-if scenario. */
export function formatHash({ node = null, path = null, whatIf = null } = {}) {
  const params = new URLSearchParams()
  if (node) params.set('node', node)
  if (path && path.length) params.set('path', path.join(','))
  if (whatIf) {
    const items = [
      ...(whatIf.removeNodes || []).map((id) => `n:${encodeURIComponent(id)}`),
      ...(whatIf.removeEdges || []).map((id) => `e:${encodeURIComponent(id)}`),
      ...(whatIf.mitigate || []).map((id) => `m:${encodeURIComponent(id)}`)
    ]
    if (items.length) params.set('whatif', items.join(','))
  }
  const text = params.toString()
  return text ? `#${text}` : ''
}
