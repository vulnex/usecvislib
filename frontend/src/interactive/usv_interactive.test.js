/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: usv_interactive.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Unit tests for the interaction core [IV1.4]. They run against this
 * frontend copy; tests/test_packaging.py keeps it identical to the
 * canonical src/usecvislib/svgengine/static/usv_interactive.js.
 */

import { afterEach, beforeEach, describe as group, expect, it } from 'vitest'
import {
  MODEL_VERSION,
  attach,
  crossReferences,
  describe,
  facetLabel,
  formatHash,
  linkify,
  parseHash,
  pathPairs,
  safeHref
} from './usv_interactive.js'

// The canvas paints groups, edges, nodes, badges, labels as direct children
const SVG = `
<svg xmlns="http://www.w3.org/2000/svg" class="usv-svg usv-attackgraphs" data-usv-engine="svg"
     data-usv-module="attackgraphs" data-usv-theme="sv_default">
  <g class="usv-cluster" data-group-id="dmz" data-label="DMZ"><rect width="100" height="100"/></g>
  <g class="usv-edge usv-edge--network" data-from="web_01" data-to="db"><path d="M0 0 L10 10"/></g>
  <g class="usv-edge usv-edge--network" data-from="web_01" data-to="db"><path d="M0 5 L10 15"/></g>
  <g class="usv-node" data-node-id="web_01" data-label="Web" data-kind="host"><rect width="10" height="10"/><text>Web</text></g>
  <g class="usv-node" data-node-id="db" data-label="DB" data-kind="host"><rect width="10" height="10"/></g>
  <g class="usv-badge" data-value="8.1"><circle r="3"/></g>
</svg>`

const MODEL = {
  version: MODEL_VERSION,
  module: 'attackgraphs',
  title: 'Net',
  nodes: {
    web_01: {
      label: 'Web',
      kind: 'host',
      severity: 'high',
      cvss: 8.1,
      group: 'dmz',
      description: 'Front door',
      fields: [{ label: 'OS', value: 'Linux' }],
      lists: [{ label: 'CVEs', items: ['CVE-1', 'CVE-2'] }],
      facets: { zone: 'dmz' }
    },
    db: { label: 'DB', kind: 'host' }
  },
  edges: [
    { id: 'web_01>db#0', from: 'web_01', to: 'db', kind: 'network', label: 'SQL' },
    { id: 'web_01>db#1', from: 'web_01', to: 'db', kind: 'network' }
  ],
  groups: { dmz: { label: 'DMZ', kind: 'cluster', members: ['web_01'] } },
  facets: { kind: ['host'] },
  views: {}
}

let svg
let ctl

function fire(el, type, init = {}) {
  el.dispatchEvent(new MouseEvent(type, { bubbles: true, ...init }))
}

beforeEach(() => {
  document.body.innerHTML = SVG
  svg = document.querySelector('svg')
})

afterEach(() => {
  if (ctl) ctl.destroy()
  ctl = null
})

group('attach', () => {
  it('rejects pictures that are not from the SVG engine', () => {
    svg.removeAttribute('data-usv-engine')
    expect(() => attach(svg, MODEL)).toThrow(/SVG-engine/)
  })

  it('adds one hit area per edge path, above edges and below nodes', () => {
    ctl = attach(svg, MODEL)
    const hits = svg.querySelector('.usv-runtime-hits')
    expect(hits.nextElementSibling.getAttribute('data-node-id')).toBe('web_01')
    expect([...hits.children].map((h) => h.getAttribute('data-edge-ref'))).toEqual(['web_01>db#0', 'web_01>db#1'])
    expect(hits.firstElementChild.getAttribute('stroke')).toBe('transparent')
  })

  it('can skip hit areas', () => {
    ctl = attach(svg, MODEL, { hitAreas: false })
    expect(svg.querySelector('.usv-runtime-hits')).toBeNull()
  })
})

group('selection', () => {
  it('selects the clicked node and clears on empty space', () => {
    ctl = attach(svg, MODEL)
    const events = []
    ctl.on('select', (r) => events.push(r))
    fire(svg.querySelector('[data-node-id="web_01"] text'), 'click')
    expect(ctl.selected).toEqual({ type: 'node', id: 'web_01' })
    expect(svg.querySelector('[data-node-id="web_01"]').classList.contains('usv-selected')).toBe(true)
    expect(svg.classList.contains('usv-has-selection')).toBe(true)
    fire(svg, 'click')
    expect(ctl.selected).toBeNull()
    expect(svg.querySelector('.usv-selected')).toBeNull()
    expect(events).toEqual([{ type: 'node', id: 'web_01' }, null])
  })

  it('selects edges through their hit areas, with the model numbering for parallel edges', () => {
    ctl = attach(svg, MODEL)
    fire(svg.querySelectorAll('.usv-hit')[1], 'click')
    expect(ctl.selected).toEqual({ type: 'edge', id: 'web_01>db#1' })
    expect(svg.querySelectorAll('g.usv-edge')[1].classList.contains('usv-selected')).toBe(true)
  })

  it('selects groups', () => {
    ctl = attach(svg, MODEL)
    fire(svg.querySelector('.usv-cluster rect'), 'click')
    expect(ctl.selected).toEqual({ type: 'group', id: 'dmz' })
  })

  it('ignores unknown refs and emits only on change', () => {
    ctl = attach(svg, MODEL)
    let count = 0
    ctl.on('select', () => count++)
    ctl.select({ type: 'node', id: 'nope' })
    ctl.select({ type: 'node', id: 'db' })
    ctl.select({ type: 'node', id: 'db' })
    expect(ctl.selected).toEqual({ type: 'node', id: 'db' })
    expect(count).toBe(1)
  })
})

group('hover', () => {
  it('reports the element under the pointer and clears on leave', () => {
    ctl = attach(svg, MODEL)
    const seen = []
    ctl.on('hover', (r, at) => seen.push([r, at]))
    fire(svg.querySelector('[data-node-id="db"] rect'), 'pointerover', { clientX: 5, clientY: 6 })
    expect(svg.querySelector('[data-node-id="db"]').classList.contains('usv-hover')).toBe(true)
    fire(svg, 'pointerleave')
    expect(seen).toEqual([
      [{ type: 'node', id: 'db' }, { clientX: 5, clientY: 6 }],
      [null, null]
    ])
    expect(svg.querySelector('.usv-hover')).toBeNull()
  })
})

group('model', () => {
  it('looks entries up and describes them as plain data', () => {
    ctl = attach(svg, MODEL)
    expect(ctl.lookup({ type: 'edge', id: 'web_01>db#0' }).label).toBe('SQL')
    expect(ctl.describe({ type: 'node', id: 'web_01' })).toMatchObject({
      title: 'Web',
      kind: 'host',
      severity: 'high',
      cvss: 8.1,
      group: 'DMZ',
      description: 'Front door',
      fields: [{ label: 'OS', value: 'Linux' }],
      lists: [{ label: 'CVEs', items: ['CVE-1', 'CVE-2'] }],
      facets: { zone: 'dmz' }
    })
    expect(describe(MODEL, { type: 'edge', id: 'web_01>db#1' })).toMatchObject({ title: 'Web → DB', from: 'Web', to: 'DB' })
    expect(describe(MODEL, { type: 'group', id: 'dmz' }).members).toBe(1)
    expect(describe(MODEL, { type: 'node', id: 'missing' })).toBeNull()
  })

  it('degrades to view-only on an unknown model version', () => {
    ctl = attach(svg, { ...MODEL, version: 99 })
    expect(ctl.viewOnly).toBe(true)
    expect(ctl.lookup({ type: 'node', id: 'web_01' })).toBeNull()
    fire(svg.querySelector('[data-node-id="db"] rect'), 'click')
    expect(ctl.selected).toEqual({ type: 'node', id: 'db' }) // selection still works on the SVG contract
  })

  it('works without a model', () => {
    ctl = attach(svg, null)
    expect(ctl.viewOnly).toBe(true)
    expect(ctl.describe({ type: 'node', id: 'db' })).toBeNull()
  })
})

group('destroy', () => {
  it('removes runtime layers, classes and listeners', () => {
    ctl = attach(svg, MODEL)
    ctl.select({ type: 'node', id: 'db' })
    ctl.destroy()
    expect(svg.querySelector('.usv-runtime')).toBeNull()
    expect(svg.querySelector('.usv-selected')).toBeNull()
    expect(svg.classList.contains('usv-interactive')).toBe(false)
    fire(svg.querySelector('[data-node-id="web_01"] rect'), 'click')
    expect(svg.querySelector('.usv-selected')).toBeNull()
    ctl = null
  })
})

group('safeHref', () => {
  it('allows only http(s) links', () => {
    expect(safeHref('https://nvd.nist.gov/vuln/detail/CVE-2021-44228')).toBe(
      'https://nvd.nist.gov/vuln/detail/CVE-2021-44228'
    )
    expect(safeHref('javascript:alert(1)')).toBeNull()
    expect(safeHref('data:text/html,<b>x</b>')).toBeNull()
    expect(safeHref('/relative')).toBeNull()
  })
})

// ------------------------------------------------------------------ views [IV2.1-IV2.3]

const VIEW_SVG = `
<svg xmlns="http://www.w3.org/2000/svg" class="usv-svg" data-usv-engine="svg" data-usv-module="attackgraphs">
  <g class="usv-cluster" data-group-id="dmz" data-label="DMZ"><rect/></g>
  <g class="usv-cluster" data-group-id="dmz_web" data-parent="dmz" data-label="Web tier"><rect/></g>
  <g class="usv-cluster" data-group-id="lan" data-label="LAN"><rect/></g>
  <g class="usv-edge" data-from="inet" data-to="web"><path d="M0 0"/></g>
  <g class="usv-edge" data-from="web" data-to="app"><path d="M0 0"/></g>
  <g class="usv-edge" data-from="app" data-to="db"><path d="M0 0"/></g>
  <g class="usv-rail" data-edges="web>app app>db"><path d="M0 0"/></g>
  <g class="usv-node" data-node-id="inet" data-label="Internet" data-kind="external"><rect/></g>
  <g class="usv-node" data-node-id="web" data-label="Web Server" data-kind="host"><rect/></g>
  <g class="usv-node" data-node-id="app" data-label="App Server" data-kind="host"><rect/></g>
  <g class="usv-node" data-node-id="db" data-label="Database" data-kind="datastore"><rect/></g>
</svg>`

const VIEW_MODEL = {
  version: MODEL_VERSION,
  module: 'attackgraphs',
  title: 'Net',
  nodes: {
    inet: { label: 'Internet', kind: 'external' },
    web: { label: 'Web Server', kind: 'host', severity: 'high', group: 'dmz_web', facets: { zone: 'dmz', stride: ['S', 'T'] } },
    app: { label: 'App Server', kind: 'host', severity: 'medium', group: 'lan', facets: { zone: 'lan' } },
    db: { label: 'Database', kind: 'datastore', severity: 'high', group: 'lan', facets: { zone: 'lan', stride: ['I'] } }
  },
  edges: [
    { id: 'inet>web#0', from: 'inet', to: 'web', kind: 'edge' },
    { id: 'web>app#0', from: 'web', to: 'app', kind: 'edge' },
    { id: 'app>db#0', from: 'app', to: 'db', kind: 'edge' }
  ],
  groups: {
    dmz: { label: 'DMZ', kind: 'cluster', members: [] },
    dmz_web: { label: 'Web tier', kind: 'cluster', members: ['web'], parent: 'dmz' },
    lan: { label: 'LAN', kind: 'cluster', members: ['app', 'db'] }
  },
  facets: {},
  views: {}
}

const dimmed = (root) => [...root.querySelectorAll('.usv-dim')].map((el) => el.getAttribute('data-node-id') || el.getAttribute('data-group-id') || `${el.getAttribute('data-from') || 'rail'}>${el.getAttribute('data-to') || el.getAttribute('data-edges')}`)
const lit = (root) => [...root.querySelectorAll('.usv-node.usv-hl')].map((el) => el.getAttribute('data-node-id'))

group('views', () => {
  beforeEach(() => {
    document.body.innerHTML = VIEW_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, VIEW_MODEL)
  })

  it('searches labels and ids, case-insensitively, and highlights the matches', () => {
    expect(ctl.search('server')).toEqual(['web', 'app'])
    expect(lit(svg)).toEqual(['web', 'app'])
    expect(dimmed(svg)).toEqual(expect.arrayContaining(['inet', 'db', 'inet>web', 'app>db']))
    expect(dimmed(svg)).not.toContain('web>app') // both ends shown
    expect(ctl.search('DB')).toEqual(['db']) // by id
    expect(ctl.search('')).toEqual([])
    expect(svg.querySelector('.usv-dim')).toBeNull()
  })

  it('filters: OR within a dimension, AND across dimensions', () => {
    expect(ctl.filter('kind', ['host', 'datastore'])).toEqual(['web', 'app', 'db'])
    expect(ctl.filter('severity', ['high'])).toEqual(['web', 'db'])
    expect(lit(svg)).toEqual([]) // filters dim, only search highlights
    expect(ctl.filter('kind', [])).toEqual(['web', 'db']) // clearing one dimension keeps the other
    expect(ctl.state().filters).toEqual({ severity: ['high'] })
  })

  it('filters by module facets, including multi-valued ones', () => {
    expect(ctl.filter('zone', 'lan')).toEqual(['app', 'db'])
    ctl.reset()
    expect(ctl.filter('stride', ['T'])).toEqual(['web'])
  })

  it('filters by group, nested groups included, and dims groups left empty', () => {
    expect(ctl.filter('group', ['dmz'])).toEqual(['web']) // web sits in dmz_web, inside dmz
    expect(dimmed(svg)).toContain('lan')
    expect(dimmed(svg)).not.toContain('dmz')
    expect(dimmed(svg)).not.toContain('dmz_web')
  })

  it('focuses a node and its neighbours by depth', () => {
    ctl.neighbours('web')
    expect(lit(svg).sort()).toEqual(['app', 'inet', 'web'])
    expect(dimmed(svg)).toContain('db')
    expect(dimmed(svg)).toContain('app>db')
    ctl.neighbours('web', { depth: 2 })
    expect(lit(svg).sort()).toEqual(['app', 'db', 'inet', 'web'])
    ctl.neighbours(null)
    expect(svg.querySelector('.usv-dim')).toBeNull()
  })

  it('highlights a path and its edges (either direction)', () => {
    ctl.showPath(['inet', 'web', 'app', 'unknown'])
    expect(lit(svg)).toEqual(['inet', 'web', 'app'])
    expect([...svg.querySelectorAll('.usv-edge.usv-hl')].map((e) => e.getAttribute('data-to'))).toEqual(['web', 'app'])
    expect(dimmed(svg)).toContain('app>db')
    ctl.showPath(['app', 'web']) // drawn web -> app
    expect(svg.querySelector('.usv-edge[data-from="web"]').classList.contains('usv-hl')).toBe(true)
  })

  it('treats a shared rail as dimmed only when every edge it carries is', () => {
    const rail = svg.querySelector('.usv-rail')
    ctl.showPath(['web', 'app'])
    expect(rail.classList.contains('usv-dim')).toBe(false) // carries web>app
    expect(rail.classList.contains('usv-hl')).toBe(true)
    ctl.showPath(['inet', 'web'])
    expect(rail.classList.contains('usv-dim')).toBe(true)
  })

  it('a path wins over a focus, which wins over filters; reset clears all', () => {
    const states = []
    ctl.on('view', (s) => states.push(s))
    ctl.filter('kind', ['host'])
    ctl.showPath(['inet', 'web'])
    expect(ctl.state().filters).toEqual({ kind: ['host'] }) // kept, not applied
    expect(lit(svg)).toEqual(['inet', 'web'])
    ctl.search('data') // a new search leaves the path
    expect(ctl.state().path).toBeNull()
    ctl.reset()
    expect(ctl.state()).toEqual({
      query: '',
      filters: {},
      focus: null,
      depth: 1,
      path: null,
      reach: null,
      overlay: null,
      collapsed: [],
      whatIf: null,
      badges: {},
      matches: null
    })
    expect(svg.querySelector('.usv-dim, .usv-hl')).toBeNull()
    expect(states.length).toBe(4)
  })

  it('filters on the SVG contract alone when there is no model', () => {
    ctl.destroy()
    ctl = attach(svg, null)
    expect(ctl.filter('kind', ['host'])).toEqual(['web', 'app'])
    expect(ctl.filter('group', ['lan'])).toEqual([]) // membership needs the model
  })
})

group('deep links', () => {
  it('round-trips node and path', () => {
    expect(parseHash('#node=web_01&path=a,b,c')).toEqual({ node: 'web_01', path: ['a', 'b', 'c'], whatIf: null })
    expect(parseHash('')).toEqual({ node: null, path: null, whatIf: null })
    expect(formatHash({ node: 'x', path: ['a', 'b'] })).toBe('#node=x&path=a%2Cb')
    expect(parseHash(formatHash({ node: 'x', path: ['a', 'b'] }))).toEqual({ node: 'x', path: ['a', 'b'], whatIf: null })
    expect(formatHash({})).toBe('')
  })
})

// ------------------------------------------------------- overlays and folding [IV3.1, IV3.3]

group('overlays', () => {
  const OV_MODEL = {
    ...VIEW_MODEL,
    views: {
      stride: { S: ['web', 'inet>web#0'], T: ['web', 'db'] },
      critical: [{ id: 'app', score: 7 }, { id: 'ghost', score: 1 }],
      cycles: [['web', 'app']],
      chains: [{ id: 'C1', severity: 'high', path: ['inet', 'web'] }, { id: 'C2', severity: 'low', path: ['app', 'db'] }],
      attack_paths: [{ source: 'inet', target: 'db', paths: [['inet', 'web', 'app', 'db']] }],
      metrics: { time_to_detect_min: 5 }
    }
  }

  beforeEach(() => {
    document.body.innerHTML = VIEW_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, OV_MODEL)
  })

  it('lists the model views usable as overlays', () => {
    expect(ctl.overlays()).toEqual([
      { name: 'stride', title: 'STRIDE', keys: ['S', 'T'] },
      { name: 'critical', title: 'Critical nodes', keys: [] },
      { name: 'cycles', title: 'Cycles', keys: [] },
      { name: 'chains', title: 'Cross-layer chains', keys: ['C1', 'C2'] }
    ])
  })

  it('STRIDE: lights nodes and edges for the chosen letters, badges the letters', () => {
    ctl.overlay('stride', ['S'])
    expect(lit(svg)).toEqual(['web'])
    expect(svg.querySelector('.usv-edge[data-to="web"]').classList.contains('usv-hl')).toBe(true)
    expect(dimmed(svg)).toContain('app')
    expect(ctl.state().badges).toEqual({ web: 'S' })
    ctl.overlay('stride', [])
    expect(ctl.state().badges).toEqual({ web: 'ST', db: 'T' })
  })

  it('scores, cycles and chains', () => {
    ctl.overlay('critical')
    expect(lit(svg)).toEqual(['app'])
    expect(ctl.state().badges).toEqual({ app: '7' })
    ctl.overlay('cycles')
    expect(lit(svg).sort()).toEqual(['app', 'web'])
    ctl.overlay('chains', ['C2'])
    expect(lit(svg).sort()).toEqual(['app', 'db'])
    expect(svg.querySelector('.usv-edge[data-from="app"]').classList.contains('usv-hl')).toBe(true)
  })

  it('chains light only their own edges when parallel ones join the same nodes', () => {
    document.body.innerHTML = VIEW_SVG.replace(
      '<g class="usv-edge" data-from="app" data-to="db">',
      '<g class="usv-edge" data-from="app" data-to="db"><path d="M0 0"/></g><g class="usv-edge" data-from="app" data-to="db">'
    )
    svg = document.querySelector('svg')
    ctl.destroy()
    const model = {
      ...OV_MODEL,
      views: {
        chains: [
          { id: 'C1', path: ['app', 'db'], edges: ['app>db#0'] },
          { id: 'C2', path: ['app', 'db'], edges: ['app>db#1'] }
        ]
      }
    }
    ctl = attach(svg, model)
    const litPairs = () => [...svg.querySelectorAll('g.usv-edge.usv-hl')].map((e) => [...svg.querySelectorAll('g.usv-edge')].indexOf(e))
    ctl.overlay('chains', ['C2'])
    expect(litPairs()).toEqual([3])
    ctl.overlay('chains', ['C1', 'C2'])
    expect(litPairs()).toEqual([2, 3])
  })

  it('a search replaces the overlay; reset clears it', () => {
    ctl.overlay('critical')
    ctl.search('web')
    expect(ctl.state().overlay).toBeNull()
    ctl.overlay('critical')
    ctl.reset()
    expect(ctl.state().overlay).toBeNull()
    expect(ctl.state().badges).toEqual({})
  })
})

const TREE_SVG = `
<svg xmlns="http://www.w3.org/2000/svg" class="usv-svg usv-attacktrees" data-usv-engine="svg" data-usv-module="attacktrees">
  <g class="usv-rail" data-edges="R>A R>B"><path d="M0 0"/></g>
  <g class="usv-edge usv-edge--tree" data-from="R" data-to="A"><path d="M0 0"/></g>
  <g class="usv-edge usv-edge--tree" data-from="R" data-to="B"><path d="M0 0"/></g>
  <g class="usv-edge usv-edge--tree" data-from="A" data-to="C"><path d="M0 0"/></g>
  <g class="usv-edge usv-edge--tree" data-from="A" data-to="D"><path d="M0 0"/></g>
  <g class="usv-edge usv-edge--tree" data-from="B" data-to="D"><path d="M0 0"/></g>
  <g class="usv-node" data-node-id="R" data-label="Root" data-kind="root"><rect/></g>
  <g class="usv-node" data-node-id="A" data-label="A" data-kind="node"><rect/></g>
  <g class="usv-node" data-node-id="B" data-label="B" data-kind="node"><rect/></g>
  <g class="usv-node" data-node-id="C" data-label="C" data-kind="node"><rect/></g>
  <g class="usv-node" data-node-id="D" data-label="D" data-kind="node"><rect/></g>
  <g class="usv-badge" data-ref="C" data-value="9.8"><rect/></g>
  <g class="usv-edge-label" data-from="A" data-to="C"><text>OR</text></g>
</svg>`

const hiddenIds = (root) =>
  [...root.querySelectorAll('.usv-hidden')].map((el) =>
    el.classList.contains('usv-hit')
      ? `hit:${el.getAttribute('data-edge-ref')}`
      : el.classList.contains('usv-badge')
        ? `badge:${el.getAttribute('data-ref')}`
        : el.classList.contains('usv-edge-label')
          ? `label:${el.getAttribute('data-from')}>${el.getAttribute('data-to')}`
          : el.getAttribute('data-node-id') || `${el.getAttribute('data-from')}>${el.getAttribute('data-to')}`
  )

group('folding', () => {
  beforeEach(() => {
    document.body.innerHTML = TREE_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, null)
  })

  it('hides what only the folded node reaches, with its edges, hits, badges and labels', () => {
    expect(ctl.canCollapse('A')).toBe(true)
    expect(ctl.canCollapse('C')).toBe(false)
    ctl.collapse('A')
    const gone = hiddenIds(svg)
    expect(gone).toEqual(expect.arrayContaining(['C', 'A>C', 'A>D', 'hit:A>C#0', 'badge:C', 'label:A>C']))
    expect(gone).not.toContain('D') // still reached through B
    expect(gone).not.toContain('A')
    expect(ctl.state().badges).toEqual({ A: '+1' })
    ctl.collapse('B')
    expect(hiddenIds(svg)).toContain('D')
    expect(ctl.state().badges).toEqual({ A: '+2', B: '+1' })
  })

  it('keeps a shared rail while any edge it carries is shown', () => {
    ctl.collapse('R')
    expect(svg.querySelector('.usv-rail').classList.contains('usv-hidden')).toBe(true)
    expect(hiddenIds(svg).sort()).toEqual(expect.arrayContaining(['A', 'B', 'C', 'D']))
    ctl.expand('R')
    expect(svg.querySelector('.usv-hidden')).toBeNull()
  })

  it('folds to a depth and expands everything', () => {
    ctl.collapseToDepth(1)
    expect(ctl.state().collapsed.sort()).toEqual(['A', 'B'])
    ctl.collapseToDepth(0)
    expect(ctl.state().collapsed).toEqual(['R'])
    ctl.expandAll()
    expect(ctl.state().collapsed).toEqual([])
    expect(svg.querySelector('.usv-hidden')).toBeNull()
  })

  it('badges and labels dim with their element', () => {
    ctl.search('B')
    expect(svg.querySelector('.usv-badge').classList.contains('usv-dim')).toBe(true) // C is dimmed
    expect(svg.querySelector('.usv-edge-label').classList.contains('usv-dim')).toBe(true)
  })
})

// ---------------------------------------------------------------- keyboard [IV5.1]

group('keyboard', () => {
  beforeEach(() => {
    document.body.innerHTML = VIEW_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, VIEW_MODEL)
  })

  const press = (key) => svg.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))

  it('makes the picture one tab stop with accessible names', () => {
    expect(svg.getAttribute('tabindex')).toBe('0')
    expect(svg.getAttribute('role')).toBe('application')
    expect(svg.getAttribute('aria-label')).toMatch(/^Net: interactive diagram/)
    expect(svg.querySelector('[data-node-id="web"]').getAttribute('aria-label')).toBe('Web Server, host, high')
  })

  it('arrows move a focus ring (drawing order without layout), Enter selects, Escape clears', () => {
    const announced = []
    ctl.on('focus', (ref, label) => announced.push(label))
    press('ArrowRight')
    expect(ctl.focused).toBe('inet')
    press('ArrowRight')
    press('ArrowRight')
    expect(ctl.focused).toBe('app')
    expect(svg.querySelector('.usv-focus').getAttribute('data-node-id')).toBe('app')
    press('ArrowLeft')
    expect(ctl.focused).toBe('web')
    press('End')
    expect(ctl.focused).toBe('db')
    press('Enter')
    expect(ctl.selected).toEqual({ type: 'node', id: 'db' })
    press('Escape')
    expect(ctl.selected).toBeNull()
    expect(announced).toEqual(['Internet, external', 'Web Server, host, high', 'App Server, host, medium', 'Web Server, host, high', 'Database, datastore, high'])
  })

  it('skips folded nodes and restores the svg on destroy', () => {
    ctl.collapse('web')
    press('Home')
    press('ArrowRight')
    press('ArrowRight')
    expect(ctl.focused).toBe('web') // app and db are folded under web
    ctl.destroy()
    expect(svg.hasAttribute('tabindex')).toBe(false)
    expect(svg.querySelector('[aria-label]')).toBeNull()
    expect(svg.querySelector('.usv-focus')).toBeNull()
    ctl = null
  })
})

// ---------------------------------------------------- cross-references and links [IV6.4, IV6.5]

group('cross-references', () => {
  it('lists a node connections, its group, a group members and an edge ends', () => {
    const web = describe(VIEW_MODEL, { type: 'node', id: 'web' })
    expect(web.connections).toEqual({ to: [{ id: 'app', label: 'App Server' }], from: [{ id: 'inet', label: 'Internet' }] })
    expect(web.groupId).toBe('dmz_web')
    const lan = describe(VIEW_MODEL, { type: 'group', id: 'lan' })
    expect(lan.memberList).toEqual([{ id: 'app', label: 'App Server' }, { id: 'db', label: 'Database' }])
    const edge = describe(VIEW_MODEL, { type: 'edge', id: 'web>app#0' })
    expect([edge.fromId, edge.toId]).toEqual(['web', 'app'])
  })
})

group('linkify', () => {
  it('links CVE, CWE, ATT&CK and ATLAS ids and leaves the rest as text', () => {
    expect(linkify('CVE-2021-44228 (CWE-502)')).toEqual([
      { text: 'CVE-2021-44228', href: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' },
      { text: ' (' },
      { text: 'CWE-502', href: 'https://cwe.mitre.org/data/definitions/502.html' },
      { text: ')' }
    ])
    expect(linkify('T1566.001')[0].href).toBe('https://attack.mitre.org/techniques/T1566/001/')
    expect(linkify('AML.T0051')).toEqual([{ text: 'AML.T0051', href: 'https://atlas.mitre.org/techniques/AML.T0051' }])
    expect(linkify('plain text')).toEqual([{ text: 'plain text' }])
    expect(linkify('')).toEqual([{ text: '' }])
    expect(linkify('build T1234x')).toEqual([{ text: 'build T1234x' }])
  })
})

// internet -> web -> exploit -> priv; priv => web (implied, undrawn) -> db
const REACH_SVG = `
<svg xmlns="http://www.w3.org/2000/svg" class="usv-svg usv-attackgraphs" data-usv-engine="svg" data-usv-module="attackgraphs">
  <g class="usv-edge" data-from="internet" data-to="web"><path d="M0 0"/></g>
  <g class="usv-edge" data-from="web" data-to="exploit"><path d="M0 0"/></g>
  <g class="usv-edge" data-from="exploit" data-to="priv"><path d="M0 0"/></g>
  <g class="usv-edge" data-from="app" data-to="db"><path d="M0 0"/></g>
  <g class="usv-node" data-node-id="internet" data-label="Internet" data-kind="host"><rect/></g>
  <g class="usv-node" data-node-id="web" data-label="Web" data-kind="host"><rect/></g>
  <g class="usv-node" data-node-id="exploit" data-label="RCE" data-kind="exploit"><rect/></g>
  <g class="usv-node" data-node-id="priv" data-label="Root" data-kind="privilege"><rect/></g>
  <g class="usv-node" data-node-id="app" data-label="App" data-kind="host"><rect/></g>
  <g class="usv-node" data-node-id="db" data-label="DB" data-kind="host"><rect/></g>
</svg>`

const REACH_MODEL = {
  version: MODEL_VERSION,
  module: 'attackgraphs',
  title: 'Reach',
  nodes: Object.fromEntries(['internet', 'web', 'exploit', 'priv', 'app', 'db'].map((id) => [id, { label: id, kind: 'host' }])),
  edges: [
    { id: 'internet>web#0', from: 'internet', to: 'web', kind: 'network' },
    { id: 'web>exploit#0', from: 'web', to: 'exploit', kind: 'exploit' },
    { id: 'exploit>priv#0', from: 'exploit', to: 'priv', kind: 'exploit' },
    { id: 'app>db#0', from: 'app', to: 'db', kind: 'network' }
  ],
  groups: {},
  facets: {},
  views: { implied: [['priv', 'app'], ['priv', 'ghost']] }
}

const classed = (cls) => [...svg.querySelectorAll(`.${cls}`)].map((el) => el.getAttribute('data-node-id') || `${el.getAttribute('data-from')}>${el.getAttribute('data-to')}`)

group('reachability', () => {
  beforeEach(() => {
    document.body.innerHTML = REACH_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, REACH_MODEL)
  })

  it('follows edges in their direction, and implied links, with hop counts', () => {
    const hops = ctl.reach('internet')
    expect(hops).toEqual({ internet: 0, web: 1, exploit: 2, priv: 3, app: 4, db: 5 })
    expect(ctl.state().badges).toEqual({ web: '1', exploit: '2', priv: '3', app: '4', db: '5' })
    expect(ctl.state().reach).toMatchObject({ id: 'internet', direction: 'out', hops })
    expect(classed('usv-dim')).toEqual([])
    expect(classed('usv-hl')).toEqual(expect.arrayContaining(['internet>web', 'app>db', 'db']))
  })

  it('searches against the direction for "can reach", and stops at a depth', () => {
    expect(ctl.reach('db', { direction: 'in' })).toEqual({ db: 0, app: 1, priv: 2, exploit: 3, web: 4, internet: 5 })
    expect(ctl.reach('web', { depth: 2 })).toEqual({ web: 0, exploit: 1, priv: 2 })
    expect(classed('usv-dim')).toEqual(expect.arrayContaining(['internet', 'app', 'db', 'internet>web', 'app>db']))
    expect(classed('usv-dim')).not.toContain('web>exploit')
  })

  it('reports whether a node has anywhere to go; other views and reset clear it', () => {
    expect(ctl.canReach('priv')).toBe(true) // only through the implied link
    expect(ctl.canReach('db')).toBe(false)
    expect(ctl.canReach('internet', 'in')).toBe(false)
    expect(ctl.reach('nope')).toEqual({})
    ctl.reach('web')
    ctl.neighbours('db')
    expect(ctl.state().reach).toBeNull()
    ctl.reach('web')
    ctl.search('db')
    expect(ctl.state().reach).toBeNull()
    ctl.reach('web')
    ctl.reset()
    expect(ctl.state().reach).toBeNull()
    expect(ctl.state().badges).toEqual({})
  })

  it('does not offer the implied links as an overlay', () => {
    expect(ctl.overlays().map((o) => o.name)).not.toContain('implied')
  })
})

// Real attack graphs with the library's own find_attack_paths results
// (scripts/make_path_fixture.py), without and with a node removed
import fixture from './fixtures/attack_paths.json'

const sortPaths = (paths) => paths.map((p) => p.join(' ')).sort()

group('what-if [IV7.4]', () => {
  for (const c of fixture.cases) {
    it(`finds the library's attack paths in ${c.template}, before and after removing ${c.remove}`, () => {
      document.body.innerHTML = c.svg
      svg = document.querySelector('svg')
      ctl = attach(svg, c.model)
      for (const [pair, paths] of Object.entries(c.before)) {
        expect(sortPaths(ctl.findPaths(...pair.split('>'))), pair).toEqual(sortPaths(paths))
      }
      const summary = ctl.whatIf({ removeNodes: c.remove })
      for (const [pair, paths] of Object.entries(c.after)) {
        expect(sortPaths(ctl.findPaths(...pair.split('>'))), pair).toEqual(sortPaths(paths))
      }
      const count = (side) => Object.values(side).reduce((n, paths) => n + paths.length, 0)
      expect(summary.paths).toEqual({ before: count(c.before), after: count(c.after) })
      const open = (side) => Object.values(side).filter((paths) => paths.length).length
      expect(summary.pairs).toEqual({ total: Object.keys(c.before).length, before: open(c.before), after: open(c.after) })
      expect(summary.closed.map((p) => p.join('>')).sort()).toEqual(
        Object.keys(c.before)
          .filter((pair) => c.before[pair].length && !(c.after[pair] || []).length)
          .sort()
      )
    })
  }

  beforeEach(() => {
    document.body.innerHTML = REACH_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, { ...REACH_MODEL, views: { ...REACH_MODEL.views, attack_paths: [{ source: 'internet', target: 'db', paths: [] }] } })
  })

  it('removed nodes cut reachability and paths, and are marked with their edges', () => {
    expect(ctl.findPaths('internet', 'db')).toEqual([['internet', 'web', 'exploit', 'priv', 'app', 'db']])
    const summary = ctl.whatIf({ removeNodes: ['exploit', 'nope'] })
    expect(summary).toMatchObject({ paths: { before: 1, after: 0 }, pairs: { total: 1, before: 1, after: 0 }, closed: [['internet', 'db']] })
    expect(summary.reachable).toEqual({ before: 5, after: 1 })
    expect(ctl.findPaths('internet', 'db')).toEqual([])
    expect(ctl.reach('internet')).toEqual({ internet: 0, web: 1 })
    expect(classed('usv-removed')).toEqual(['web>exploit', 'exploit>priv', 'exploit'])
    expect(ctl.state().whatIf).toMatchObject({ removeNodes: ['exploit'], removeEdges: [], mitigate: [] })
  })

  it('a blocked edge cuts its link; the implied link goes with its node', () => {
    ctl.whatIf({ removeEdges: ['app>db#0'] })
    expect(ctl.reach('internet')).toEqual({ internet: 0, web: 1, exploit: 2, priv: 3, app: 4 })
    expect(classed('usv-removed')).toEqual(['app>db'])
    ctl.whatIf({ removeNodes: ['app'] })
    expect(ctl.reach('priv')).toEqual({ priv: 0 })
  })

  it('outlives view modes and reset; null clears it', () => {
    ctl.whatIf({ removeNodes: ['web'], mitigate: ['T1'] })
    ctl.search('db')
    ctl.reset()
    expect(ctl.state().whatIf).toMatchObject({ removeNodes: ['web'], mitigate: ['T1'] })
    expect(ctl.whatIf(null)).toBeNull()
    expect(ctl.state().whatIf).toBeNull()
    expect(classed('usv-removed')).toEqual([])
  })
})

group('what-if on attack graphs [IV7.5]', () => {
  for (const c of fixture.cases) {
    const needs = (c.model.views.requires || {})[c.remove[0]]
    if (!needs) continue
    it(`patching ${needs} in ${c.template} removes ${c.remove}, which needs it`, () => {
      document.body.innerHTML = c.svg
      svg = document.querySelector('svg')
      ctl = attach(svg, c.model)
      const vuln = { type: 'node', id: needs[0] }
      expect(ctl.whatIfAction(vuln)).toBe('Mark patched')
      ctl.toggleWhatIf(vuln)
      expect(ctl.whatIfState(vuln)).toBe('removed')
      expect(ctl.whatIfState({ type: 'node', id: c.remove[0] })).toBe('dependent')
      expect(ctl.state().whatIf.alsoRemoved).toEqual(c.remove)
      for (const [pair, paths] of Object.entries(c.after)) {
        expect(sortPaths(ctl.findPaths(...pair.split('>'))), pair).toEqual(sortPaths(paths))
      }
      expect(ctl.state().whatIf.summary.reachable.after).toBeLessThan(ctl.state().whatIf.summary.reachable.before)
      ctl.toggleWhatIf(vuln)
      expect(ctl.state().whatIf).toBeNull()
    })
  }

  it('offers Mark patched on vulnerabilities and exploits, Block on edges, nothing on hosts', () => {
    const c = fixture.cases[0]
    document.body.innerHTML = c.svg
    svg = document.querySelector('svg')
    ctl = attach(svg, c.model)
    const kindOf = (kind) => Object.keys(c.model.nodes).find((id) => c.model.nodes[id].kind === kind)
    expect(ctl.whatIfAction({ type: 'node', id: kindOf('exploit') })).toBe('Mark patched')
    expect(ctl.whatIfAction({ type: 'node', id: kindOf('host') })).toBeNull()
    expect(ctl.whatIfAction({ type: 'edge', id: c.model.edges[0].id })).toBe('Block')
    ctl.toggleWhatIf({ type: 'node', id: kindOf('host') })
    expect(ctl.state().whatIf).toBeNull()
  })
})

group('what-if on privilege gradients [IV7.6]', () => {
  const zoneOf = { internet: 'z0', web: 'z1', exploit: 'z1', priv: 'z2', app: 'z2', db: 'sub' }
  const model = {
    ...REACH_MODEL,
    module: 'privilegegradient',
    nodes: Object.fromEntries(Object.entries(zoneOf).map(([id, g]) => [id, { label: id, kind: 'component', group: g }])),
    groups: {
      z0: { label: 'Internet', kind: 'cluster', members: ['internet'] },
      z1: { label: 'DMZ', kind: 'cluster', members: ['web', 'exploit'] },
      z2: { label: 'Core', kind: 'cluster', members: ['priv', 'app'] },
      sub: { label: 'Vault', kind: 'group', parent: 'z2', members: ['db'] }
    },
    views: { implied: REACH_MODEL.views.implied, entries: ['internet'], inversions: [{ id: 'app>db#0', severity: 'high' }] }
  }

  beforeEach(() => {
    document.body.innerHTML = REACH_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, model)
  })

  it('removing an influence resolves its inversion and cuts zones off the entry points', () => {
    expect(ctl.whatIfAction({ type: 'edge', id: 'web>exploit#0' })).toBe('Remove influence')
    expect(ctl.whatIfAction({ type: 'node', id: 'web' })).toBeNull()
    let summary = ctl.toggleWhatIf({ type: 'edge', id: 'web>exploit#0' })
    expect(summary.zones).toEqual({ before: ['z1', 'z2'], after: ['z1'] }) // the nested group counts as its zone
    expect(summary.inversions).toEqual({ before: 1, after: 1 })
    expect(summary.paths).toEqual({ before: 0, after: 0 })
    summary = ctl.toggleWhatIf({ type: 'edge', id: 'app>db#0' })
    expect(summary.inversions).toEqual({ before: 1, after: 0 })
  })
})

group('what-if on threat models [IV7.7]', () => {
  const model = {
    ...REACH_MODEL,
    module: 'dfd',
    views: {
      stride: { S: ['web', 'app'], T: ['web'], R: ['app>db#0'] },
      threats: [
        { id: 'S-1', category: 'S', ref: 'web', cvss: 7.5 },
        { id: 'takeover', category: 'S', ref: 'app' },
        { id: 'T-1', category: 'T', ref: 'web' },
        { id: 'R-1', category: 'R', ref: 'app>db#0' },
        { id: 'ghost', category: 'S', ref: 'nowhere' }
      ]
    }
  }

  beforeEach(() => {
    document.body.innerHTML = REACH_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, model)
  })

  it("lists an element's threats and mitigates them one by one", () => {
    expect(ctl.threatsOf({ type: 'node', id: 'web' })).toEqual([
      { id: 'S-1', category: 'S', cvss: 7.5, mitigated: false },
      { id: 'T-1', category: 'T', cvss: null, mitigated: false }
    ])
    expect(ctl.overlays().map((o) => o.name)).toEqual(['stride'])
    const summary = ctl.toggleMitigated('S-1')
    expect(summary.threats).toEqual({ before: 4, after: 3, byCategory: { S: { before: 2, after: 1 }, T: { before: 1, after: 1 }, R: { before: 1, after: 1 } } })
    expect(ctl.threatsOf({ type: 'node', id: 'web' })[0].mitigated).toBe(true)
    expect(ctl.toggleMitigated('nope').threats.after).toBe(3)
  })

  it('the STRIDE overlay and badges drop what is mitigated', () => {
    ctl.overlay('stride')
    expect(ctl.state().badges).toEqual({ web: 'ST', app: 'S' })
    ctl.toggleMitigated('S-1')
    ctl.toggleMitigated('takeover')
    expect(ctl.state().badges).toEqual({ web: 'T' })
    ctl.overlay('stride', ['S'])
    expect(classed('usv-hl')).toEqual([])
    ctl.toggleMitigated('R-1')
    ctl.overlay('stride', ['R'])
    expect(classed('usv-hl')).toEqual([])
    ctl.whatIf(null)
    ctl.overlay('stride', ['R'])
    expect(classed('usv-hl')).toEqual(['app>db'])
  })
})

group('what-if deep links [IV7.8]', () => {
  it('round-trips a scenario, ids with separators included', () => {
    const whatIf = { removeNodes: ['vuln_web'], removeEdges: ['a>b#0'], mitigate: ['S-1', 'odd,id&x'] }
    const hash = formatHash({ node: 'web', whatIf })
    expect(parseHash(hash)).toEqual({ node: 'web', path: null, whatIf })
    expect(parseHash('#node=web').whatIf).toBeNull()
    expect(parseHash('#whatif=x:1,n:%E0%A4%A,n:ok').whatIf).toEqual({ removeNodes: ['ok'], removeEdges: [], mitigate: [] })
    expect(formatHash({ whatIf: { removeNodes: [] } })).toBe('')
  })
})

group('engagement cross-references [IV7.11]', () => {
  const links = [
    { key: 'cve:CVE-1', kind: 'cve', value: 'CVE-1', refs: [{ picture: 'a', type: 'node', id: 'x' }, { picture: 'b', type: 'node', id: 'y' }, { picture: 'c', type: 'node', id: 'z' }] },
    { key: 'label:web', kind: 'label', value: 'Web', refs: [{ picture: 'a', type: 'node', id: 'x' }, { picture: 'b', type: 'node', id: 'y' }] },
    { key: 'cwe:CWE-2', kind: 'cwe', value: 'CWE-2', refs: [{ picture: 'b', type: 'node', id: 'q' }, { picture: 'c', type: 'node', id: 'z' }] }
  ]

  it('lists the elements of other pictures that share something, with why', () => {
    expect(crossReferences(links, 'a', { type: 'node', id: 'x' })).toEqual([
      { picture: 'b', type: 'node', id: 'y', reasons: ['CVE-1', 'same name'] },
      { picture: 'c', type: 'node', id: 'z', reasons: ['CVE-1'] }
    ])
    expect(crossReferences(links, 'a', { type: 'edge', id: 'x' })).toEqual([])
    expect(crossReferences(null, 'a', { type: 'node', id: 'x' })).toEqual([])
  })
})

group('facetLabel', () => {
  const model = {
    groups: { lan: { label: 'Internal LAN' } },
    views: { facet_labels: { coverage: { gap: 'not observed' } } }
  }

  it('uses the model wording, group labels, or the raw value', () => {
    expect(facetLabel(model, 'coverage', 'gap')).toBe('not observed')
    expect(facetLabel(model, 'coverage', 'covered')).toBe('covered')
    expect(facetLabel(model, 'group', 'lan')).toBe('Internal LAN')
    expect(facetLabel(model, 'zone', 'dmz')).toBe('dmz')
    expect(facetLabel({ groups: {}, views: {} }, 'coverage', 'gap')).toBe('gap')
  })

  it('does not read inherited keys', () => {
    expect(facetLabel(model, 'coverage', 'toString')).toBe('toString')
  })
})

group('control flow: generic paths, overlays and what-if', () => {
  // entry a -> b -> c (exit, calls memcpy), and a -> c directly
  const CF_SVG = `
<svg xmlns="http://www.w3.org/2000/svg" class="usv-svg usv-controlflow" data-usv-engine="svg"
     data-usv-module="controlflow" data-usv-theme="sv_default">
  <g class="usv-edge" data-from="f__a" data-to="f__b" data-type="false"><path d="M0 0 L10 10"/></g>
  <g class="usv-edge" data-from="f__b" data-to="f__c" data-type="fall"><path d="M0 0 L10 10"/></g>
  <g class="usv-edge" data-from="f__a" data-to="f__c" data-type="true"><path d="M0 0 L10 10"/></g>
  <g class="usv-node" data-node-id="f__a" data-label="0x10" data-kind="entry"><rect width="10" height="10"/></g>
  <g class="usv-node" data-node-id="f__b" data-label="0x20" data-kind="normal"><rect width="10" height="10"/></g>
  <g class="usv-node" data-node-id="f__c" data-label="0x30" data-kind="exit"><rect width="10" height="10"/></g>
</svg>`
  const CF_MODEL = {
    version: MODEL_VERSION,
    module: 'controlflow',
    title: 'f',
    nodes: {
      f__a: { label: '0x10', kind: 'entry' },
      f__b: { label: '0x20', kind: 'normal' },
      f__c: { label: '0x30', kind: 'exit' }
    },
    edges: [
      { id: 'f__a>f__b#0', from: 'f__a', to: 'f__b', kind: 'cf-false' },
      { id: 'f__b>f__c#0', from: 'f__b', to: 'f__c', kind: 'cf-fall' },
      { id: 'f__a>f__c#0', from: 'f__a', to: 'f__c', kind: 'cf-true' }
    ],
    groups: {},
    facets: { kind: ['entry', 'normal', 'exit'] },
    views: {
      paths_kind: 'control-flow reachability (not data flow)',
      sinks: { memcpy: ['f__c'] },
      loops: {},
      paths: [{ source: 'f__a', target: 'f__c', label: 'to memcpy', paths: [['f__a', 'f__c'], ['f__a', 'f__b', 'f__c']] }],
      path_search: true,
      entries: ['f__a']
    }
  }

  beforeEach(() => {
    document.body.innerHTML = CF_SVG
    svg = document.querySelector('svg')
    ctl = attach(svg, CF_MODEL)
  })

  it('pathPairs reads attack_paths first, then the generic paths', () => {
    expect(pathPairs({ attack_paths: [{ source: 'x' }], paths: [{ source: 'y' }] })).toEqual([{ source: 'x' }])
    expect(pathPairs(CF_MODEL.views)).toBe(CF_MODEL.views.paths)
    expect(pathPairs({})).toEqual([])
    expect(pathPairs(null)).toEqual([])
  })

  it('lists the non-empty views as overlays, not the paths, flags or notes', () => {
    const names = ctl.overlays().map((o) => o.name)
    expect(names).toEqual(['sinks'])
    expect(ctl.overlays()[0].title).toBe('Sinks')
  })

  it('offers Remove block on blocks but not the entry, Block edge on edges', () => {
    expect(ctl.whatIfAction({ type: 'node', id: 'f__b' })).toBe('Remove block')
    expect(ctl.whatIfAction({ type: 'node', id: 'f__c' })).toBe('Remove block')
    expect(ctl.whatIfAction({ type: 'node', id: 'f__a' })).toBeNull()
    expect(ctl.whatIfAction({ type: 'edge', id: 'f__a>f__c#0' })).toBe('Block edge')
  })

  it('counts paths to the sink before and after a scenario', () => {
    expect(ctl.findPaths('f__a', 'f__c')).toHaveLength(2)
    ctl.toggleWhatIf({ type: 'edge', id: 'f__a>f__c#0' })
    const summary = ctl.state().whatIf.summary
    expect(summary.paths).toEqual({ before: 2, after: 1 })
    ctl.toggleWhatIf({ type: 'node', id: 'f__b' })
    expect(ctl.state().whatIf.summary.paths.after).toBe(0)
  })
})
