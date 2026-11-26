/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: app.spec.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * The web app (vite preview) with its API answered from fixtures made by
 * the real API (scripts/make_e2e_fixtures.py) [IV7.14].
 */

import { expect, test } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..', '..')
const fixture = (name) => readFileSync(path.join(here, 'fixtures', 'api', name), 'utf-8')
// A 1x1 PNG: the download half of a preview
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64')

async function mockApi(page) {
  const unmatched = []
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url())
    const p = url.pathname.replace(/^\/api/, '')
    const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body })
    if (p === '/health') return json(JSON.stringify({ status: 'healthy', version: '0.7.0', modules: {} }))
    if (['/styles', '/formats', '/engines'].includes(p)) return json(fixture(`${p.slice(1)}.json`))
    if (p === '/interactive/attack-graph') return json(fixture('interactive_attack_graph.json'))
    if (p === '/interactive/engagement') return json(fixture('engagement.json'))
    if (p.startsWith('/visualize/')) return route.fulfill({ status: 200, contentType: 'image/png', body: PNG })
    unmatched.push(`${route.request().method()} ${p}`)
    return json('{}')
  })
  return unmatched
}

test('attack graph tab: interactive preview, reachability and what-if', async ({ page }) => {
  await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: /Attack Graphs/ }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', 'attack-graphs', 'simple_network.tml'))
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  const svg = page.locator('svg.usv-interactive')
  await expect(svg).toBeVisible()

  await svg.locator('g.usv-node[data-node-id="vuln_web_rce"]').click({ force: true })
  await expect(page.locator('.details-panel h4')).toHaveText('Web RCE')
  await page.locator('.details-panel .action-btn', { hasText: 'Mark patched' }).click()
  await expect(page.locator('.scenario-bar')).toContainText(/Attack paths \d+ → 0/)
  await page.locator('.scenario-bar .reset').click()
  await expect(page.locator('.scenario-bar')).toHaveCount(0)

  await svg.locator('g.usv-node[data-node-id="attacker"]').click({ force: true })
  await page.locator('.details-panel .action-btn', { hasText: 'Reaches →' }).click()
  await expect(page.locator('.mode-chip')).toContainText(/Reachable from Attacker: \d+ nodes/)
})

test('engagement tool: pictures and Also-in links', async ({ page }) => {
  await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: /Tools/ }).click()
  await page.getByRole('button', { name: /Engagement/ }).click()
  const folder = path.join(root, 'templates', 'engagements', 'log4shell_response')
  await page
    .locator('input[type=file][multiple]')
    .setInputFiles(['engagement.toml', 'dependencies.tml', 'attack_graph.tml', 'kill_chain.tml'].map((f) => path.join(folder, f)))
  await expect(page.locator('.file-chip.manifest')).toContainText('engagement.toml')
  await page.getByRole('button', { name: 'Build engagement' }).click()
  await expect(page.locator('.picture-tab')).toHaveCount(3)

  await page.locator('.engagement g.usv-node[data-node-id="log4j-core"]').click({ force: true })
  const link = page.locator('.details-panel .ref', { hasText: 'Log4Shell' })
  await link.click()
  await expect(page.locator('.picture-tab.active')).toContainText('From the internet to the payments database')
  await expect(page.locator('.details-panel h4')).toHaveText('Log4Shell')
})
