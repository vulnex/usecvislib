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
import { MODEL_VERSION, attach, describe, safeHref } from './usv_interactive.js'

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
