/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: usv_page.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * The HTML export's page UI [IV4.2], on a small tree picture.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { MODEL_VERSION } from './usv_interactive.js'
import { mountPage, mountSchemes } from './usv_page.js'

const SVG = `
<svg xmlns="http://www.w3.org/2000/svg" class="usv-svg usv-attacktrees" data-usv-engine="svg" data-usv-module="attacktrees">
  <g class="usv-edge usv-edge--tree" data-from="R" data-to="A"><path d="M0 0"/></g>
  <g class="usv-edge usv-edge--tree" data-from="A" data-to="B"><path d="M0 0"/></g>
  <g class="usv-node" data-node-id="R" data-label="Root" data-kind="root"><rect/></g>
  <g class="usv-node" data-node-id="A" data-label="Phish" data-kind="node"><rect/></g>
  <g class="usv-node" data-node-id="B" data-label="Payload" data-kind="node"><rect/></g>
</svg>`

const MODEL = {
  version: MODEL_VERSION,
  module: 'attacktrees',
  title: 'T',
  nodes: {
    R: { label: 'Root', kind: 'root' },
    A: {
      label: 'Phish',
      kind: 'node',
      severity: 'high',
      fields: [{ label: 'Ref', value: 'https://attack.mitre.org/techniques/T1566/' }, { label: 'Evil', value: 'javascript:alert(1)' }],
      lists: [{ label: 'Notes', items: ['<img src=x onerror=alert(1)>'] }]
    },
    B: { label: 'Payload', kind: 'node', severity: 'medium' }
  },
  edges: [
    { id: 'R>A#0', from: 'R', to: 'A', kind: 'tree' },
    { id: 'A>B#0', from: 'A', to: 'B', kind: 'tree' }
  ],
  groups: {},
  facets: { kind: ['root', 'node'], severity: ['high', 'medium'] },
  views: { metrics: { time_to_detect_min: 95 } }
}

let parts
let ctl

function mount(hash = '', { svg = SVG, model = MODEL } = {}) {
  history.replaceState(null, '', `/${hash}`)
  document.body.innerHTML = `<div id="bar"></div><div id="view"><div id="stage">${svg}</div></div><aside id="details" hidden></aside><div id="tip" hidden></div>`
  parts = {
    stage: document.getElementById('stage'),
    viewport: document.getElementById('view'),
    bar: document.getElementById('bar'),
    details: document.getElementById('details'),
    tip: document.getElementById('tip'),
    model
  }
  ctl = mountPage(parts)
}

describe('page UI', () => {
  beforeEach(() => mount())

  it('builds the toolbar from the model: filters, metrics, folding', () => {
    const text = parts.bar.textContent
    expect(text).toContain('Filters')
    expect(text).toContain('Time to detect 1h 35m')
    expect(text).toContain('depth 1')
    expect([...parts.bar.querySelectorAll('[data-facet="severity"]')].map((c) => c.textContent)).toEqual(['high', 'medium'])
  })

  it('search counts and Enter selects the next match', () => {
    const search = parts.bar.querySelector('.search')
    search.value = 'p'
    search.dispatchEvent(new Event('input'))
    expect(parts.bar.querySelector('.count').textContent).toBe('2 matches')
    search.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }))
    expect(ctl.selected).toEqual({ type: 'node', id: 'A' })
    expect(parts.bar.querySelector('.count').textContent).toBe('2 matches · 1/2')
  })

  it('details render as text; only http(s) values become links', () => {
    ctl.select({ type: 'node', id: 'A' })
    expect(parts.details.hidden).toBe(false)
    const links = [...parts.details.querySelectorAll('a')]
    expect(links.map((a) => a.getAttribute('href'))).toEqual(['https://attack.mitre.org/techniques/T1566/'])
    expect(links[0].rel).toBe('noopener noreferrer')
    expect(parts.details.querySelector('img')).toBeNull()
    expect(parts.details.textContent).toContain('<img src=x onerror=alert(1)>')
    expect(parts.details.textContent).toContain('javascript:alert(1)')
    expect(location.hash).toBe('#node=A')
  })

  it('folds from the details panel and the fold row', () => {
    ctl.select({ type: 'node', id: 'A' })
    const collapse = [...parts.details.querySelectorAll('button')].find((b) => b.textContent === 'Collapse')
    collapse.click()
    expect(ctl.state().collapsed).toEqual(['A'])
    expect([...parts.details.querySelectorAll('button')].some((b) => b.textContent === 'Expand')).toBe(true)
    ;[...parts.bar.querySelectorAll('button')].find((b) => b.textContent === 'Expand all').click()
    expect(ctl.state().collapsed).toEqual([])
  })

  it('Escape clears the selection', () => {
    ctl.select({ type: 'node', id: 'B' })
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(ctl.selected).toBeNull()
    expect(parts.details.hidden).toBe(true)
  })
})

describe('compact toolbar and cross-references [IV6.3, IV6.4]', () => {
  beforeEach(() => mount())

  it('opens the View row on demand', () => {
    const rows = [...parts.bar.querySelectorAll('.rows')]
    const view = [...parts.bar.querySelectorAll('button')].find((b) => b.textContent.startsWith('View'))
    const overlayRow = rows.find((r) => r.textContent.includes('Fold'))
    expect(overlayRow.hidden).toBe(true)
    view.click()
    expect(overlayRow.hidden).toBe(false)
  })

  it('follows a connection from the details panel', () => {
    ctl.select({ type: 'node', id: 'A' })
    const link = [...parts.details.querySelectorAll('button.ref')].find((b) => b.textContent === 'Payload')
    link.click()
    expect(ctl.selected).toEqual({ type: 'node', id: 'B' })
  })

  it('links security ids in field values', () => {
    MODEL.nodes.B.fields = [{ label: 'CVE', value: 'CVE-2021-44228' }]
    ctl.select({ type: 'node', id: 'B' })
    const a = parts.details.querySelector('dd a')
    expect(a.getAttribute('href')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2021-44228')
    delete MODEL.nodes.B.fields
  })
})

describe('deep links', () => {
  it('selects #node and highlights #path on load', () => {
    mount('#node=B&path=R,A,B')
    expect(ctl.selected).toEqual({ type: 'node', id: 'B' })
    expect(ctl.state().path).toEqual(['R', 'A', 'B'])
  })
})

describe('reachability [IV7.3]', () => {
  const graph = {
    svg: SVG.replace('usv-attacktrees', 'usv-dependencygraph').replace('data-usv-module="attacktrees"', 'data-usv-module="dependencygraph"'),
    model: { ...MODEL, module: 'dependencygraph' }
  }
  const buttons = () => [...parts.details.querySelectorAll('button')].map((b) => b.textContent)

  it('offers both directions where there are links, and shows a summary', () => {
    mount('', graph)
    ctl.select({ type: 'node', id: 'A' })
    expect(buttons()).toEqual(expect.arrayContaining(['Reaches →', '← Reached from']))
    ;[...parts.details.querySelectorAll('button')].find((b) => b.textContent === '← Reached from').click()
    expect(ctl.state().reach).toMatchObject({ id: 'A', direction: 'in', hops: { A: 0, R: 1 } })
    expect(parts.bar.textContent).toContain('Can reach Phish: 1 node')
    ctl.select({ type: 'node', id: 'B' })
    expect(buttons()).not.toContain('Reaches →') // a leaf leads nowhere
  })

  it('is not offered on attack trees, which fold instead', () => {
    mount()
    ctl.select({ type: 'node', id: 'A' })
    expect(buttons()).not.toContain('Reaches →')
  })
})

describe('what-if [IV7.5]', () => {
  it('marks a vulnerability patched from the details, shows the effect, and resets', async () => {
    const { default: fixture } = await import('./fixtures/attack_paths.json')
    const c = fixture.cases[0]
    mount('', { svg: c.svg, model: c.model })
    const vuln = c.model.views.requires[c.remove[0]][0]
    ctl.select({ type: 'node', id: vuln })
    const patch = [...parts.details.querySelectorAll('button')].find((b) => b.textContent === 'Mark patched')
    patch.click()
    const line = parts.bar.querySelector('.scenario')
    expect(line.hidden).toBe(false)
    expect(line.textContent).toContain('1 element removed, 1 with them')
    expect(line.textContent).toMatch(/Attack paths \d+ → 0/)
    expect([...parts.details.querySelectorAll('button')].some((b) => b.textContent === 'Undo: Mark patched')).toBe(true)
    ctl.select({ type: 'node', id: c.remove[0] })
    expect(parts.details.textContent).toContain('Out: needs a removed element')
    ;[...line.querySelectorAll('button')].find((b) => b.textContent === 'Reset').click()
    expect(ctl.state().whatIf).toBeNull()
    expect(line.hidden).toBe(true)
  })
})

describe('what-if on threat models [IV7.7]', () => {
  const tm = {
    svg: SVG.replace('usv-attacktrees', 'usv-dfd').replace('data-usv-module="attacktrees"', 'data-usv-module="dfd"'),
    model: {
      ...MODEL,
      module: 'dfd',
      nodes: { ...MODEL.nodes, B: { label: 'Payload', kind: 'process', lists: [{ label: 'Threats', items: ['S · Spoof (CVSS 7.5)', 'D · Flood'] }] } },
      views: { stride: { S: ['B'], D: ['B'] }, threats: [{ id: 'S-1', category: 'S', ref: 'B', cvss: 7.5 }, { id: 'D-1', category: 'D', ref: 'B' }] }
    }
  }

  it('mitigates a threat from its line in the details', () => {
    mount('', tm)
    ctl.select({ type: 'node', id: 'B' })
    const first = parts.details.querySelector('ul li')
    ;[...first.querySelectorAll('button')].find((b) => b.textContent === 'Mitigate').click()
    expect(ctl.state().whatIf.mitigate).toEqual(['S-1'])
    expect(parts.details.querySelector('ul li').classList.contains('mitigated')).toBe(true)
    expect(parts.bar.querySelector('.scenario').textContent).toContain('Open threats 2 → 1')
    expect(parts.bar.querySelector('.scenario').textContent).toContain('S 1→0')
  })

  it('without the threat texts (minimal), lists the ids with the toggles', () => {
    mount('', { ...tm, model: { ...tm.model, nodes: { ...tm.model.nodes, B: { label: 'Payload', kind: 'process' } } } })
    ctl.select({ type: 'node', id: 'B' })
    expect(parts.details.textContent).toContain('S · S-1 (CVSS 7.5)')
    expect([...parts.details.querySelectorAll('button')].filter((b) => b.textContent === 'Mitigate').length).toBe(2)
  })
})

describe('what-if links and paths [IV7.8]', () => {
  it('restores a scenario from #whatif= and writes it back; paths follow it', async () => {
    const { default: fixture } = await import('./fixtures/attack_paths.json')
    const c = fixture.cases[0]
    const [pair] = Object.entries(c.before).filter(([, paths]) => paths.length)
    mount('', { svg: c.svg, model: c.model })
    const select = parts.bar.querySelector('select.pairs')
    const index = c.model.views.attack_paths.findIndex((p) => `${p.source}>${p.target}` === pair[0])
    select.value = String(index)
    select.dispatchEvent(new Event('change'))
    expect(ctl.state().path).toEqual(pair[1][0])
    ctl.whatIf({ removeNodes: c.remove })
    expect(ctl.state().path).toBeNull() // the shown pair has no path left
    expect(parts.bar.textContent).toContain('no path')
    expect(location.hash).toBe(`#whatif=n%3A${c.remove[0]}`)

    mount(`#whatif=n%3A${c.remove[0]}`, { svg: c.svg, model: c.model })
    expect(ctl.state().whatIf.removeNodes).toEqual(c.remove)
    expect(parts.bar.querySelector('.scenario').hidden).toBe(false)
  })
})

describe('report findings [IV7.12]', () => {
  it('a findings row selects its element, by click or Enter', () => {
    mount()
    const section = document.createElement('section')
    section.id = 'findings'
    section.innerHTML = '<table><tbody><tr data-ref-type="node" data-ref-id="B" tabindex="0"><td>Payload</td></tr><tr><td>no ref</td></tr></tbody></table>'
    document.body.append(section)
    ctl.destroy()
    ctl = mountPage({ ...parts, findings: section })
    section.querySelector('td').click()
    expect(ctl.selected).toEqual({ type: 'node', id: 'B' })
    ctl.select(null)
    section.querySelector('tr').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    expect(ctl.selected).toEqual({ type: 'node', id: 'B' })
    ctl.select(null)
    section.querySelectorAll('td')[1].click()
    expect(ctl.selected).toBeNull()
  })
})

describe('several pictures on one page [engagement export]', () => {
  it('unmount removes the UI and the page-wide listeners', () => {
    mount()
    ctl.select({ type: 'node', id: 'B' })
    ctl.unmount()
    expect(parts.bar.childElementCount).toBe(0)
    expect(parts.details.hidden).toBe(true)
    // Escape no longer reaches the unmounted picture
    const again = mountPage(parts)
    again.select({ type: 'node', id: 'A' })
    ctl = again
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(ctl.selected).toBeNull()
  })

  it('links carry the picture, and Also-in entries follow', () => {
    mount()
    ctl.unmount()
    const went = []
    ctl = mountPage({ ...parts, hashPrefix: 'picture=p1&', alsoIn: (r) => (r.id === 'B' ? [{ text: 'Other · B2', title: 'Shares CVE-1', go: () => went.push('B2') }] : []) })
    ctl.select({ type: 'node', id: 'B' })
    expect(location.hash).toBe('#picture=p1&node=B')
    const link = [...parts.details.querySelectorAll('button.ref')].find((b) => b.textContent === 'Other · B2')
    expect(link.title).toBe('Shares CVE-1')
    link.click()
    expect(went).toEqual(['B2'])
    ctl.select(null)
    expect(location.hash).toBe('#picture=p1')
    ctl.follow({ type: 'node', id: 'A' })
    expect(ctl.selected).toEqual({ type: 'node', id: 'A' })
  })
})

describe('mountSchemes', () => {
  let listeners
  let media
  const real = window.matchMedia

  beforeEach(() => {
    listeners = []
    media = { matches: false, addEventListener: (_type, fn) => listeners.push(fn) }
    window.matchMedia = () => media
    document.body.innerHTML = '<button id="scheme" hidden></button>'
    document.documentElement.removeAttribute('data-usv-scheme')
  })
  afterEach(() => {
    window.matchMedia = real
  })

  it("follows the viewer's preference until the toggle is used", () => {
    media.matches = true
    const seen = []
    const toggle = document.getElementById('scheme')
    mountSchemes(toggle, (scheme) => seen.push(scheme))
    expect(seen).toEqual(['dark'])
    expect(document.documentElement.getAttribute('data-usv-scheme')).toBe('dark')
    expect(toggle.hidden).toBe(false)
    expect(toggle.textContent).toBe('Light')

    media.matches = false
    listeners.forEach((fn) => fn())
    expect(seen).toEqual(['dark', 'light'])

    toggle.click()
    expect(seen).toEqual(['dark', 'light', 'dark'])
    expect(toggle.textContent).toBe('Light')
    media.matches = false
    listeners.forEach((fn) => fn()) // the choice now wins over the preference
    expect(seen).toEqual(['dark', 'light', 'dark'])
  })

  it('works without matchMedia or a toggle', () => {
    window.matchMedia = undefined
    const seen = []
    mountSchemes(null, (scheme) => seen.push(scheme))
    expect(seen).toEqual(['light'])
  })
})
