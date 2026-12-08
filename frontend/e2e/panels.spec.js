/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: panels.spec.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Every SVG-engine module panel, end to end: open it, load a template,
 * generate the interactive picture, validate. The API is answered from
 * fixtures made by the real API (scripts/make_e2e_fixtures.py).
 */

import { expect, test } from '@playwright/test'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..', '..')
const fixturePath = (name) => path.join(here, 'fixtures', 'api', name)
// A 1x1 PNG: the download half of a preview
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64')

async function mockApi (page) {
  const unmatched = []
  await page.route('**/api/**', (route) => {
    const p = new URL(route.request().url()).pathname.replace(/^\/api/, '')
    const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body })
    if (p === '/health') return json(JSON.stringify({ status: 'healthy', version: '0.7.0', modules: {} }))
    if (['/styles', '/formats', '/engines'].includes(p)) return json(readFileSync(fixturePath(`${p.slice(1)}.json`), 'utf-8'))
    // analyze: the groups the grouping controls read (attack graphs, privilege gradients)
    const m = p.match(/^\/(interactive|validate|analyze)\/([a-z-]+)$/)
    if (m && existsSync(fixturePath(`${m[1]}_${m[2].replace(/-/g, '_')}.json`))) {
      return json(readFileSync(fixturePath(`${m[1]}_${m[2].replace(/-/g, '_')}.json`), 'utf-8'))
    }
    if (p.startsWith('/visualize/')) return route.fulfill({ status: 200, contentType: 'image/png', body: PNG })
    // The image pickers of the panels that draw node images: nothing uploaded, no bundled icons
    if (p === '/images') return json(JSON.stringify({ images: [], total: 0 }))
    if (p === '/icons') return json(JSON.stringify({ icons: [], categories: [], subcategories: [], total: 0, page: 1, page_size: 50 }))
    if (p === '/icons/categories') return json(JSON.stringify({ categories: [], counts: {} }))
    unmatched.push(`${route.request().method()} ${p}`)
    return json('{}')
  })
  return unmatched
}

// tab, sub-tab, template, Generate button, has a Validate button, offers the Graphviz engine
const PANELS = [
  ['Attack Trees', null, 'attack-trees/insider_threat.tml', 'Generate Visualization', true, true],
  ['Attack Graphs', null, 'attack-graphs/simple_network.tml', 'Generate Visualization', true, true],
  ['Threat Modeling', null, 'threat-models/web_app.toml', 'Generate DFD', false, true],
  ['Threat Modeling', 'Agentic AI (MAESTRO)', 'maestro/multi-agent-support.toml', 'Generate Visualization', true, true],
  ['Privilege Gradient', null, 'privilege-gradient/corporate_network.tml', 'Generate Visualization', true, true],
  ['Architecture', 'Component Diagram', 'architecture/component-diagram-example.json', 'Generate Visualization', true, true],
  ['Architecture', 'Dependency Graph', 'architecture/dependency-graph-example.json', 'Generate Visualization', true, true],
  ['Kill Chain', null, 'kill-chains/apt_intrusion.tml', 'Generate Visualization', true, true],
  ['Timeline', null, 'timelines/ransomware_incident.tml', 'Generate Visualization', true, true],
  ['Vuln Tree', null, 'vuln-trees/java_log4shell.tml', 'Generate Visualization', true, true],
  ['Matrix', null, 'matrices/control_coverage.toml', 'Generate Visualization', true, false],
  ['Control Flow', null, 'control-flow/parse_packet_overflow.toml', 'Generate Visualization', true, true]
]

for (const [tab, subTab, template, generate, validates, graphviz] of PANELS) {
  test(`${subTab || tab}: template, interactive picture, validation`, async ({ page }) => {
    const unmatched = await mockApi(page)
    // A template naming something its script does not define only warns: fail on it
    const warnings = []
    page.on('console', (msg) => {
      if (msg.type() === 'error' || msg.text().includes('[Vue warn]')) warnings.push(msg.text())
    })
    await page.goto('/')
    await page.getByRole('button', { name: tab }).first().click()
    if (subTab) await page.locator('.sub-tab', { hasText: subTab }).click()
    const panel = page // only the active panel is in the page (keep-alive detaches the others)

    await panel.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', template))
    await panel.getByRole('button', { name: generate }).click()
    const svg = panel.locator('svg.usv-interactive')
    await expect(svg).toBeVisible()
    expect(await svg.locator('g.usv-node').count()).toBeGreaterThan(0)
    await expect(panel.locator('.error-message')).toHaveCount(0)

    if (validates) {
      await panel.getByRole('button', { name: 'Validate', exact: true }).click()
      await expect(panel.locator('.validation-result')).toBeVisible()
      await expect(panel.locator('.error-message')).toHaveCount(0)
    }

    if (graphviz) {
      // Graphviz: a plain picture, and the style list switches to the module's Graphviz presets
      const engine = panel.locator('select:has(option[value="graphviz"])') // the render engine (threat models also pick pytm)
      await engine.selectOption('graphviz')
      await expect(panel.locator('.option-group', { hasText: 'Style' }).locator('select')).not.toHaveValue(/^sv_/)
      await panel.getByRole('button', { name: generate }).click()
      const picture = panel.locator('img[src^="blob:"]')
      await expect(picture).toBeVisible()
      await expect(svg).toHaveCount(0)

      // Change File clears the results; the header's Clean resets the panel (engine back to SVG)
      await panel.getByRole('button', { name: 'Change File' }).click()
      await expect(picture).toHaveCount(0)
      await panel.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', template))
      await expect(engine).toHaveValue('graphviz')
      await page.getByRole('button', { name: /Clean/ }).click()
      await panel.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', template))
      await expect(engine).toHaveValue('svg')
    } else {
      // SVG engine only (the matrix): no engine to switch; Change File clears the picture
      await panel.getByRole('button', { name: 'Change File' }).click()
      await expect(svg).toHaveCount(0)
    }
    expect(unmatched).toEqual([])
    expect(warnings).toEqual([])
  })
}
