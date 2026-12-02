/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: usv_page.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Page UI of the interactive HTML export [IV4.2]: the web app's interactive
 * view without Vue. html_export.py inlines usv_interactive.js and this file
 * as one module script (the import line below is dropped there) under a
 * CSP that allows only that script. Everything from the model is set as
 * text (textContent); only http(s) values become links.
 */

import { attach, facetLabel, formatHash, linkify, parseHash, pathPairs, safeHref } from './usv_interactive.js'

const STRIDE_TITLES = {
  S: 'Spoofing',
  T: 'Tampering',
  R: 'Repudiation',
  I: 'Information disclosure',
  D: 'Denial of service',
  E: 'Elevation of privilege'
}
const METRIC_LABELS = {
  time_to_detect_min: 'Time to detect',
  time_to_contain_min: 'Time to contain',
  time_to_resolve_min: 'Time to resolve'
}
const FACET_TITLES = { kind: 'Kind', severity: 'Severity', group: 'Group' }

/** Create an element with a class and optional text (always text, never HTML). */
function el(tag, cls, text) {
  const node = document.createElement(tag)
  if (cls) node.className = cls
  if (text !== undefined && text !== null) node.textContent = String(text)
  return node
}

function button(text, onClick, cls = 'btn') {
  const b = el('button', cls, text)
  b.type = 'button'
  b.addEventListener('click', onClick)
  return b
}

/** Text with CVE / CWE / ATT&CK / ATLAS ids linked (each part set as text). */
function linked(tag, cls, text) {
  const node = el(tag, cls)
  const whole = safeHref(text)
  const parts = whole ? [{ text, href: whole }] : linkify(text)
  for (const part of parts) {
    if (!part.href) {
      node.append(document.createTextNode(part.text))
      continue
    }
    const a = el('a', null, part.text)
    a.href = part.href
    a.target = '_blank'
    a.rel = 'noopener noreferrer'
    node.append(a)
  }
  return node
}

function duration(minutes) {
  const m = Math.round(minutes)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  return h < 48 ? `${h}h ${m % 60}m` : `${Math.floor(h / 24)}d ${h % 24}h`
}

/**
 * Light/dark: the page follows the viewer's colour-scheme preference until
 * the toggle is used, then keeps that choice. Sets data-usv-scheme on <html>
 * (the page CSS reads it) and calls onChange('light' | 'dark') at once and
 * on every change; onChange repaints the picture.
 */
export function mountSchemes(toggle, onChange) {
  const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null
  let chosen = null
  const current = () => chosen || (media && media.matches ? 'dark' : 'light')
  const apply = () => {
    const scheme = current()
    document.documentElement.setAttribute('data-usv-scheme', scheme)
    if (toggle) {
      toggle.textContent = scheme === 'dark' ? 'Light' : 'Dark'
      toggle.title = `Show the ${scheme === 'dark' ? 'light' : 'dark'} colour scheme`
    }
    onChange(scheme)
  }
  if (toggle) {
    toggle.hidden = false
    toggle.addEventListener('click', () => {
      chosen = current() === 'dark' ? 'light' : 'dark'
      apply()
    })
  }
  if (media && media.addEventListener) media.addEventListener('change', () => chosen || apply())
  apply()
}

/**
 * Mount the page UI.
 *
 * @param {object} parts - {stage, viewport, bar, details, tip, model}
 * @returns {object} the core controller (for tests)
 */
/**
 * Mount the page UI on a picture. Options for pages holding several pictures
 * (engagements): hashPrefix ("picture=x&") goes before this picture's link
 * state; alsoIn(ref) lists the same thing in other pictures, as
 * [{text, title, go()}]. The returned controller also has follow(ref)
 * (select and show) and unmount() (remove listeners and the UI).
 */
export function mountPage({ stage, viewport, bar, details, tip, model, findings = null, hashPrefix = '', alsoIn = null }) {
  const svg = stage.querySelector('svg')
  const ctl = attach(svg, model)
  // Listeners on elements that outlive this picture go when it is unmounted
  const lifetime = new AbortController()
  const signal = lifetime.signal
  const isTree = svg.getAttribute('data-usv-module') === 'attacktrees'

  // ------------------------------------------------------------ zoom / pan
  const zoom = { k: 1, x: 0, y: 0 }
  let drag = null
  let dragMoved = false
  const applyZoom = () => {
    stage.style.transform = `translate(${zoom.x}px, ${zoom.y}px) scale(${zoom.k})`
  }
  const zoomBy = (f) => {
    zoom.k = Math.min(5, Math.max(0.25, zoom.k * f))
    applyZoom()
  }
  viewport.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault()
      zoomBy(e.deltaY > 0 ? 0.9 : 1.1)
    },
    { passive: false, signal }
  )
  viewport.addEventListener(
    'mousedown',
    (e) => {
      drag = { x: e.clientX - zoom.x, y: e.clientY - zoom.y, sx: e.clientX, sy: e.clientY }
      dragMoved = false
    },
    { signal }
  )
  window.addEventListener(
    'mousemove',
    (e) => {
      if (!drag) return
      if (Math.abs(e.clientX - drag.sx) + Math.abs(e.clientY - drag.sy) > 3) dragMoved = true
      zoom.x = e.clientX - drag.x
      zoom.y = e.clientY - drag.y
      applyZoom()
    },
    { signal }
  )
  window.addEventListener(
    'mouseup',
    () => {
      drag = null
    },
    { signal }
  )
  // The click that ends a pan is not a selection
  viewport.addEventListener(
    'click',
    (e) => {
      if (dragMoved) {
        e.stopPropagation()
        dragMoved = false
      }
    },
    { capture: true, signal }
  )
  function panTo(id) {
    const target = ctl.element({ type: 'node', id })
    if (!target) return
    const box = target.getBoundingClientRect()
    const view = viewport.getBoundingClientRect()
    zoom.x += view.left + view.width / 2 - (box.left + box.width / 2)
    zoom.y += view.top + view.height / 2 - (box.top + box.height / 2)
    applyZoom()
  }

  // --------------------------------------------------------------- toolbar
  const row = el('div', 'row')
  const zoomOut = button('−', () => zoomBy(0.8))
  const zoomIn = button('+', () => zoomBy(1.25))
  const zoomReset = button('⟲', () => {
    Object.assign(zoom, { k: 1, x: 0, y: 0 })
    applyZoom()
  })
  zoomOut.title = 'Zoom out'
  zoomIn.title = 'Zoom in'
  zoomReset.title = 'Reset view'
  const search = el('input', 'search')
  search.type = 'search'
  search.placeholder = 'Search nodes  ( / )'
  search.setAttribute('aria-label', 'Search nodes')
  const count = el('span', 'count')
  count.setAttribute('aria-live', 'polite')
  const filtersBtn = button('Filters', () => {
    filterRows.hidden = !filterRows.hidden
  })
  // View (overlays, metrics, folding) and Paths open their rows on demand [IV6.3]
  const viewBtn = button('View ▾', () => {
    overlayRows.hidden = !overlayRows.hidden
    pathLine.hidden = true
  })
  const pathsBtn = button('Paths ▾', () => {
    pathLine.hidden = !pathLine.hidden
    overlayRows.hidden = true
  })
  const modeChip = el('span', 'mode-chip')
  modeChip.hidden = true
  const clearBtn = button('Clear', () => {
    cursor = -1
    search.value = ''
    ctl.reset()
    paths = []
    renderPath()
  })
  row.append(zoomOut, zoomIn, zoomReset, search, count, filtersBtn, viewBtn, pathsBtn, modeChip, clearBtn)
  bar.append(row)

  let cursor = -1
  search.addEventListener('input', () => {
    cursor = -1
    ctl.search(search.value)
  })
  search.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return
    e.preventDefault()
    const matches = ctl.state().matches || []
    if (!matches.length) return
    cursor = (cursor + (e.shiftKey ? -1 : 1) + matches.length) % matches.length
    ctl.select({ type: 'node', id: matches[cursor] })
    panTo(matches[cursor])
    renderBar(ctl.state())
  })

  // Filters: one chip row per facet
  const filterRows = el('div', 'rows')
  filterRows.hidden = true
  const facets = Object.entries((model && model.facets) || {}).filter(([, values]) => values.length > 1)
  const overlayNames = new Set(ctl.overlays().map((ov) => ov.name))
  filtersBtn.hidden = !facets.length
  for (const [name, values] of facets) {
    const line = el('div', 'line')
    // A facet that is also an overlay (stride, coverage): say which row filters
    const title = FACET_TITLES[name] || name.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase())
    line.append(el('span', 'line-title', overlayNames.has(name) ? `${title} filter` : title))
    for (const value of values) {
      const label = facetLabel(model, name, value)
      const chip = button(label, () => {
        const current = new Set(ctl.state().filters[name] || [])
        if (current.has(value)) current.delete(value)
        else current.add(value)
        cursor = -1
        ctl.filter(name, [...current])
      }, 'chip')
      chip.dataset.facet = name
      chip.dataset.value = value
      line.append(chip)
    }
    filterRows.append(line)
  }
  bar.append(filterRows)

  // Overlays, response metrics, folding
  const overlayRows = el('div', 'rows')
  for (const ov of ctl.overlays()) {
    const line = el('div', 'line')
    line.append(el('span', 'line-title', ov.title))
    if (ov.keys.length) {
      for (const key of ov.keys) {
        const chip = button(key.replace(/_/g, ' '), () => {
          const active = ctl.state().overlay
          const keys = new Set(active && active.name === ov.name ? active.keys : [])
          if (keys.has(key)) keys.delete(key)
          else keys.add(key)
          ctl.overlay(keys.size ? ov.name : null, [...keys])
        }, 'chip')
        chip.title = STRIDE_TITLES[key] || key
        chip.dataset.overlay = ov.name
        chip.dataset.key = key
        line.append(chip)
      }
    } else {
      const chip = button('Off', () => {
        const active = ctl.state().overlay
        ctl.overlay(active && active.name === ov.name ? null : ov.name)
      }, 'chip')
      chip.dataset.overlay = ov.name
      line.append(chip)
    }
    overlayRows.append(line)
  }
  const metrics = (model && model.views && model.views.metrics) || {}
  const metricEntries = Object.entries(metrics).filter(([, v]) => typeof v === 'number')
  if (metricEntries.length) {
    const line = el('div', 'line')
    line.append(el('span', 'line-title', 'Response'))
    for (const [key, minutes] of metricEntries) line.append(el('span', 'metric', `${METRIC_LABELS[key] || key} ${duration(minutes)}`))
    overlayRows.append(line)
  }
  if (isTree) {
    const line = el('div', 'line')
    line.append(el('span', 'line-title', 'Fold'))
    for (const depth of [1, 2, 3]) line.append(button(`depth ${depth}`, () => ctl.collapseToDepth(depth), 'chip'))
    line.append(button('Expand all', () => ctl.expandAll(), 'chip'))
    overlayRows.append(line)
  }
  overlayRows.hidden = true
  viewBtn.hidden = !overlayRows.childElementCount
  if (overlayRows.childElementCount) bar.append(overlayRows)

  // Paths: the source / target pairs precomputed in the model (no server here)
  const pairs = pathPairs(model && model.views)
  const attackPaths = !!(model && model.views && model.views.attack_paths)
  let paths = []
  let pathIndex = 0
  const pathLine = el('div', 'line')
  const pathInfo = el('span', 'count')
  const select = el('select', 'pairs')
  if (pairs.length) {
    select.setAttribute('aria-label', attackPaths ? 'Attack path' : 'Path')
    select.append(new Option(attackPaths ? 'Attack paths…' : 'Paths…', ''))
    pairs.forEach((pair, i) => {
      const name = (id) => (model.nodes[id] || {}).label || id
      const note = pair.label ? ` (${pair.label})` : ''
      select.append(new Option(`${name(pair.source)} → ${name(pair.target)}${note}`, String(i)))
    })
    select.addEventListener('change', () => {
      paths = pathsFor(select.value)
      pathIndex = 0
      renderPath()
    })
    const prev = button('‹', () => step(-1))
    const next = button('›', () => step(1))
    prev.title = 'Previous path'
    next.title = 'Next path'
    pathLine.append(el('span', 'line-title', 'Paths'), select, prev, pathInfo, next)
    bar.append(pathLine)
  }
  pathLine.hidden = true
  pathsBtn.hidden = !pairs.length

  // What-if scenario: what it changes and its effect before -> after [IV7.5]
  const scenarioLine = el('div', 'line scenario')
  scenarioLine.hidden = true
  bar.append(scenarioLine)
  function renderScenario(whatIf) {
    scenarioLine.replaceChildren()
    scenarioLine.hidden = !whatIf
    if (!whatIf) return
    const label = (id) => (model && model.nodes[id] && model.nodes[id].label) || id
    const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`
    const changes = [
      whatIf.removeNodes.length ? `${plural(whatIf.removeNodes.length, 'element')} removed` : '',
      whatIf.alsoRemoved.length ? `${whatIf.alsoRemoved.length} with them` : '',
      // Privilege gradients draw influences; elsewhere a connection is blocked
      whatIf.removeEdges.length
        ? model && model.module === 'privilegegradient'
          ? `${plural(whatIf.removeEdges.length, 'influence')} removed`
          : `${plural(whatIf.removeEdges.length, 'connection')} blocked`
        : '',
      whatIf.mitigate.length ? `${plural(whatIf.mitigate.length, 'threat')} mitigated` : ''
    ].filter(Boolean)
    scenarioLine.append(el('span', 'line-title', 'What-if'), el('span', null, changes.join(', ')))
    const s = whatIf.summary
    const metric = (text, better) => scenarioLine.append(el('span', better ? 'metric better' : 'metric', text))
    if (s && s.pairs.total) {
      const pathWord = model && model.views && model.views.attack_paths ? 'Attack paths' : 'Paths'
      metric(`${pathWord} ${s.paths.before} → ${s.paths.after}`, s.paths.after < s.paths.before)
      metric(`Targets reachable ${s.pairs.before} → ${s.pairs.after} of ${s.pairs.total}`, s.pairs.after < s.pairs.before)
    }
    if (s && s.entries.length) metric(`Reachable from entry points ${s.reachable.before} → ${s.reachable.after}`, s.reachable.after < s.reachable.before)
    if (s && s.threats.before) {
      metric(`Open threats ${s.threats.before} → ${s.threats.after}`, s.threats.after < s.threats.before)
      const changed = Object.entries(s.threats.byCategory).filter(([, n]) => n.after !== n.before)
      if (changed.length) scenarioLine.append(el('span', 'muted', changed.map(([letter, n]) => `${letter} ${n.before}→${n.after}`).join(' · ')))
    }
    if (s && s.inversions.before) metric(`Inversions ${s.inversions.before} → ${s.inversions.after}`, s.inversions.after < s.inversions.before)
    if (s && s.entries.length && s.zones.before.length) {
      metric(`Zones reachable ${s.zones.before.length} → ${s.zones.after.length}`, s.zones.after.length < s.zones.before.length)
      const lost = s.zones.before.filter((z) => !s.zones.after.includes(z))
      const zoneLabel = (id) => (model && model.groups[id] && model.groups[id].label) || id
      if (lost.length) scenarioLine.append(el('span', 'muted', `No longer reached: ${lost.map(zoneLabel).join(', ')}`))
    }
    if (s && s.closed.length) scenarioLine.append(el('span', 'muted', `Cut off: ${s.closed.map(([a, b]) => `${label(a)} → ${label(b)}`).join(', ')}`))
    scenarioLine.append(button('Reset', () => {
      ctl.whatIf(null)
      renderDetails(ctl.selected)
    }))
  }
  // Searched in the browser, so they follow the what-if scenario
  function pathsFor(value) {
    if (value === '' || !pairs[Number(value)]) return []
    const pair = pairs[Number(value)]
    return ctl.findPaths(pair.source, pair.target)
  }
  let pathScenario = ''
  ctl.on('view', (state) => {
    const key = JSON.stringify(state.whatIf && [state.whatIf.removeNodes, state.whatIf.removeEdges])
    if (key === pathScenario) return
    pathScenario = key
    if (select.value !== '') {
      paths = pathsFor(select.value)
      pathIndex = 0
      renderPath()
    }
  })
  function step(d) {
    pathIndex = Math.min(paths.length - 1, Math.max(0, pathIndex + d))
    renderPath()
  }
  function renderPath() {
    const path = paths[pathIndex]
    ctl.showPath(path || null)
    if (path) panTo(path[0])
    pathInfo.textContent = path ? `${pathIndex + 1}/${paths.length} · ${path.length - 1} steps` : select.value !== '' ? 'no path' : ''
  }

  function renderBar(state) {
    count.textContent = state.matches
      ? `${state.matches.length} match${state.matches.length === 1 ? '' : 'es'}${cursor >= 0 ? ` · ${cursor + 1}/${state.matches.length}` : ''}`
      : ''
    const n = Object.values(state.filters).reduce((a, v) => a + v.length, 0)
    filtersBtn.textContent = n ? `Filters (${n})` : 'Filters'
    for (const chip of filterRows.querySelectorAll('.chip')) {
      chip.classList.toggle('on', (state.filters[chip.dataset.facet] || []).includes(chip.dataset.value))
    }
    for (const chip of overlayRows.querySelectorAll('[data-overlay]')) {
      const on = !!state.overlay && state.overlay.name === chip.dataset.overlay && (!chip.dataset.key || state.overlay.keys.includes(chip.dataset.key))
      chip.classList.toggle('on', on)
      if (!chip.dataset.key) chip.textContent = on ? 'On' : 'Off'
    }
    const label = (id) => (model && model.nodes[id] && model.nodes[id].label) || id
    const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`
    const mode = state.path
      ? `Path: ${state.path.length - 1} steps`
      : state.reach
        ? `${state.reach.direction === 'in' ? 'Can reach' : 'Reachable from'} ${label(state.reach.id)}: ${plural(Object.keys(state.reach.hops).length - 1, 'node')}`
        : state.focus
          ? `Neighbours of ${label(state.focus)}`
          : ''
    modeChip.textContent = mode
    modeChip.hidden = !mode
    clearBtn.hidden = !(state.query || n || state.focus || state.reach || state.path || state.overlay)
    renderScenario(state.whatIf)
  }

  // ------------------------------------------------------- details / tooltip
  function renderDetails(selected) {
    details.replaceChildren()
    const info = selected && ctl.describe(selected)
    details.hidden = !info
    if (!info) return
    const head = el('div', 'head')
    head.append(el('span', 'type', { node: 'Node', edge: 'Connection', group: 'Group' }[info.type]))
    head.append(button('×', () => ctl.clear(), 'close'))
    details.append(head, el('h2', null, info.title))
    const chips = el('div', 'chips')
    for (const text of [info.kind, info.severity, info.cvss !== null ? `CVSS ${info.cvss.toFixed(1)}` : null]) {
      if (text) chips.append(el('span', 'tag', text))
    }
    if (info.group) chips.append(button(`in ${info.group}`, () => follow({ type: 'group', id: info.groupId }), 'tag ref'))
    details.append(chips)
    if (info.type === 'node') {
      const actions = el('div', 'chips')
      actions.append(button('Neighbours', () => ctl.neighbours(info.id)), button('2 hops', () => ctl.neighbours(info.id, { depth: 2 })))
      // Reachability is for directed graphs; attack trees fold instead
      if (!isTree && ctl.canReach(info.id, 'out')) actions.append(button('Reaches →', () => ctl.reach(info.id)))
      if (!isTree && ctl.canReach(info.id, 'in')) actions.append(button('← Reached from', () => ctl.reach(info.id, { direction: 'in' })))
      if (isTree && ctl.canCollapse(info.id)) {
        actions.append(button(ctl.state().collapsed.includes(info.id) ? 'Expand' : 'Collapse', () => {
          ctl.toggleCollapse(info.id)
          renderDetails(ctl.selected)
        }))
      }
      details.append(actions)
    }
    // What-if: take the element out of the scenario's picture
    const action = ctl.whatIfAction(selected)
    const inScenario = ctl.whatIfState(selected)
    if (action || inScenario) {
      const whatIf = el('div', 'chips')
      if (action) {
        whatIf.append(button(inScenario === 'removed' ? `Undo: ${action}` : action, () => {
          ctl.toggleWhatIf(selected)
          renderDetails(ctl.selected)
        }, inScenario === 'removed' ? 'btn whatif-on' : 'btn'))
      }
      if (inScenario === 'dependent') whatIf.append(el('span', 'tag', 'Out: needs a removed element'))
      details.append(whatIf)
    }
    if (info.type === 'edge') {
      const ends = el('p', 'muted')
      ends.append(
        button(info.from, () => follow({ type: 'node', id: info.fromId }), 'ref'),
        document.createTextNode(' → '),
        button(info.to, () => follow({ type: 'node', id: info.toId }), 'ref')
      )
      details.append(ends)
    }
    if (info.description) details.append(linked('p', 'desc', info.description))
    if (info.fields.length) {
      const dl = el('dl')
      for (const f of info.fields) {
        dl.append(el('dt', null, f.label), linked('dd', null, f.value))
      }
      details.append(dl)
    }
    // Threat models: a Mitigate toggle per threat (what-if) [IV7.7]
    const threats = ctl.threatsOf(selected)
    const mitigate = (li, t) => {
      li.classList.toggle('mitigated', t.mitigated)
      li.append(button(t.mitigated ? 'Undo' : 'Mitigate', () => {
        ctl.toggleMitigated(t.id)
        renderDetails(ctl.selected)
      }, 'btn small'))
    }
    for (const list of info.lists) {
      details.append(el('h3', null, `${list.label} (${list.items.length})`))
      const ul = el('ul')
      const paired = list.label === 'Threats' && threats.length === list.items.length
      list.items.forEach((item, i) => {
        const li = linked('li', null, item)
        if (paired) mitigate(li, threats[i])
        ul.append(li)
      })
      details.append(ul)
    }
    if (threats.length && !info.lists.some((l) => l.label === 'Threats')) {
      details.append(el('h3', null, `Threats (${threats.length})`))
      const ul = el('ul')
      for (const t of threats) {
        const li = el('li', null, `${t.category} · ${t.id}${t.cvss !== null ? ` (CVSS ${t.cvss.toFixed(1)})` : ''}`)
        mitigate(li, t)
        ul.append(li)
      }
      details.append(ul)
    }
    // Cross-references: follow a connection or a member [IV6.4]
    for (const [title, items] of [
      ['Connects to', info.connections.to],
      ['Connected from', info.connections.from],
      ['Members', info.memberList]
    ]) {
      if (!items.length) continue
      details.append(el('h3', null, `${title} (${items.length})`))
      const ul = el('ul', 'refs')
      for (const item of items) {
        const li = el('li')
        li.append(button(item.label, () => follow({ type: 'node', id: item.id }), 'ref'))
        ul.append(li)
      }
      details.append(ul)
    }
    // Engagements: the same identifier or name in other pictures [IV7.11]
    const elsewhere = alsoIn && info.type !== 'group' ? alsoIn({ type: info.type, id: info.id }) : []
    if (elsewhere.length) {
      details.append(el('h3', null, `Also in (${elsewhere.length})`))
      const ul = el('ul', 'refs')
      for (const item of elsewhere) {
        const li = el('li')
        const b = button(item.text, () => item.go(), 'ref')
        if (item.title) b.title = item.title
        li.append(b)
        ul.append(li)
      }
      details.append(ul)
    }
    const facetText = Object.entries(info.facets).map(([k, v]) => `${k}: ${[].concat(v).join(', ')}`)
    if (facetText.length) details.append(el('p', 'muted', facetText.join(' · ')))
  }

  function follow(target) {
    ctl.select(target)
    if (target.type === 'node') panTo(target.id)
  }

  // Report findings: a row naming an element selects it and brings the picture into view [IV7.12]
  if (findings) {
    const open = (event) => {
      const row = event.target.closest('tr[data-ref-id]')
      if (!row || !findings.contains(row)) return
      if (event.type === 'keydown' && event.key !== 'Enter' && event.key !== ' ') return
      event.preventDefault()
      follow({ type: row.getAttribute('data-ref-type') || 'node', id: row.getAttribute('data-ref-id') })
      if (typeof viewport.scrollIntoView === 'function') viewport.scrollIntoView({ block: 'nearest' })
    }
    findings.addEventListener('click', open, { signal })
    findings.addEventListener('keydown', open, { signal })
  }

  // Deep link to the selection and the what-if scenario (some browsers refuse on file://)
  let lastHash = null
  function writeHash() {
    const selected = ctl.selected
    const own = formatHash({ node: selected && selected.type === 'node' ? selected.id : null, whatIf: ctl.state().whatIf })
    const hash = hashPrefix ? `#${hashPrefix}${own.slice(1)}`.replace(/&$/, '') : own || ' '
    if (hash === lastHash) return
    lastHash = hash
    try {
      history.replaceState(null, '', hash)
    } catch {
      // the link just isn't updated
    }
  }
  ctl.on('select', (selected) => {
    renderDetails(selected)
    writeHash()
  })
  ctl.on('view', writeHash)
  ctl.on('hover', (hovered, at) => {
    const info = hovered && at ? ctl.describe(hovered) : null
    tip.hidden = !info
    if (!info) return
    tip.replaceChildren(el('strong', null, info.title), el('span', null, [info.kind, info.severity].filter(Boolean).join(' · ')))
    tip.style.left = `${at.clientX + 12}px`
    tip.style.top = `${at.clientY + 12}px`
  })
  ctl.on('view', renderBar)
  // Screen readers hear the node the arrow keys move to
  const live = el('div', 'sr-only')
  live.setAttribute('aria-live', 'polite')
  viewport.append(live)
  ctl.on('focus', (_ref, label) => {
    live.textContent = label || ''
  })

  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Escape') ctl.clear()
      if (e.key === '/' && document.activeElement !== search) {
        e.preventDefault()
        search.focus()
      }
    },
    { signal }
  )

  // Open fitted to the viewport (large pictures would start off-screen)
  const viewBox = (svg.getAttribute('viewBox') || '').split(/\s+/).map(Number)
  if (viewBox.length === 4 && viewBox[2] > 0 && viewport.clientWidth > 0) {
    const fit = Math.min(1, (viewport.clientWidth - 32) / viewBox[2], (viewport.clientHeight - 32) / viewBox[3])
    if (fit > 0 && fit < 1) {
      zoom.k = fit
      applyZoom()
    }
  }

  // Deep link on load: #whatif= sets the scenario, #node=<id> selects, #path=a,b,c highlights
  const link = parseHash(location.hash)
  if (link.whatIf) ctl.whatIf(link.whatIf)
  if (link.path) ctl.showPath(link.path)
  if (link.node) {
    ctl.select({ type: 'node', id: link.node })
    panTo(link.node)
  }
  renderBar(ctl.state())
  ctl.follow = follow
  ctl.unmount = () => {
    lifetime.abort()
    ctl.destroy()
    bar.replaceChildren()
    details.replaceChildren()
    details.hidden = true
    tip.hidden = true
    live.remove()
    stage.style.transform = ''
  }
  return ctl
}
