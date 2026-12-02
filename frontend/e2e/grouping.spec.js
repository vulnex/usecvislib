/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: grouping.spec.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.1
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Grouping controls (attack graphs, privilege gradients) and the drift
 * view's grouping and inversions, against the built web app with the API
 * answered from fixtures (scripts/make_e2e_fixtures.py).
 */

import { expect, test } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..', '..')
const fixture = (name) => readFileSync(path.join(here, 'fixtures', 'api', name), 'utf-8')
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64')

// Answers the app's API calls from fixtures and records each call's path and query
async function mockApi (page) {
  const calls = []
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url())
    const p = url.pathname.replace(/^\/api/, '')
    const q = Object.fromEntries(url.searchParams)
    calls.push({ path: p, query: q })
    const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body })
    if (p === '/health') return json(JSON.stringify({ status: 'healthy', version: '0.7.1', modules: {} }))
    if (['/styles', '/formats', '/engines'].includes(p)) return json(fixture(`${p.slice(1)}.json`))
    if (p === '/analyze/attack-graph') return json(fixture('analyze_attack_graph.json'))
    if (p === '/analyze/privilege-gradient') return json(fixture('analyze_privilege_gradient.json'))
    if (p === '/interactive/attack-graph') {
      return json(fixture(q.collapse && q.collapse !== 'none' ? 'interactive_attack_graph_collapsed.json' : 'interactive_attack_graph.json'))
    }
    if (p === '/interactive/privilege-gradient') return json(fixture('interactive_privilege_gradient_grouped.json'))
    if (p === '/diff/compare') return json(fixture('diff_compare_privilege_gradient.json'))
    if (p === '/interactive/drift') return json(fixture('interactive_drift_privilege_gradient.json'))
    if (p === '/diff/series') return json(fixture('diff_series_privilege_gradient.json'))
    if (p.startsWith('/visualize/')) return route.fulfill({ status: 200, contentType: 'image/png', body: PNG })
    if (p === '/images') return json(JSON.stringify({ images: [], total: 0 }))
    return json('{}')
  })
  return calls
}

const last = (calls, p) => [...calls].reverse().find((c) => c.path === p)

test('attack graph: collapse all, then expand one group from its card', async ({ page }) => {
  const calls = await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Attack Graphs' }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', 'attack-graphs/simple_network.tml'))

  await page.locator('#ag-grouping-group-by').fill('ip/24')
  await page.locator('#ag-grouping-group-by').dispatchEvent('change')
  await page.locator('#ag-grouping-collapse').selectOption('all')
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  const card = page.locator('svg.usv-interactive g.usv-node[data-node-id="__group_192_168_1_0_24"]')
  await expect(card).toBeVisible()
  expect(last(calls, '/interactive/attack-graph').query).toMatchObject({ group_by: 'ip/24', collapse: 'all' })

  // The groups /analyze lists are read for the picker
  await expect.poll(() => last(calls, '/analyze/attack-graph')?.query.group_by).toBe('ip/24')

  // Select a collapsed card: expanding it redraws with the other groups still collapsed
  await card.click({ force: true })
  const expandButton = page.getByRole('button', { name: 'Expand this group' })
  await expect(expandButton).toBeVisible()
  await expandButton.click()
  await expect.poll(() => last(calls, '/interactive/attack-graph').query.collapse).toBe('192.168.2.0/24,192.168.3.0/24')
  await expect(page.locator('#ag-grouping-collapse')).toHaveValue('pick')

  // Downloads use the same grouping
  await page.locator('select').filter({ has: page.locator('option[value="graphviz"]') }).selectOption('graphviz')
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  await expect.poll(() => last(calls, '/visualize/attack-graph')?.query.collapse).toBe('192.168.2.0/24,192.168.3.0/24')
})

test('privilege gradient: chosen groups and keep inversions', async ({ page }) => {
  const calls = await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: 'Privilege Gradient' }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', 'privilege-gradient/ad_tiers_grouped.tml'))

  await page.locator('#pg-grouping-collapse').selectOption('pick')
  const choice = page.locator('.group-choice', { hasText: 'tier1/app_server' })
  await expect(choice).toBeVisible()
  await choice.locator('input').check()
  await page.getByText('Keep components in an inversion').click()
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  await expect(page.locator('svg.usv-interactive')).toBeVisible()
  expect(last(calls, '/interactive/privilege-gradient').query).toMatchObject({ collapse: 'tier1/app_server', keep: 'inversions' })

  // The file collapses the workstations itself ([groups."tier2/workstation"] collapsed = true):
  // locked in the picker, and its card explains instead of offering Expand
  await expect(page.locator('.group-choice', { hasText: 'tier2/workstation' })).toContainText('set in the file')
  await expect(page.locator('.group-choice', { hasText: 'tier2/workstation' }).locator('input')).toBeDisabled()
  await page.locator('svg.usv-interactive g.usv-cluster[data-group-id="tier2_workstation"]').click({ force: true })
  await expect(page.locator('.expand-hint')).toContainText('Tier 2 workstations')
  await expect(page.locator('.expand-hint')).toContainText('The file collapses it')
  await expect(page.getByRole('button', { name: 'Expand this group' })).toHaveCount(0)
})

test('drift: inversions table selects the connection; grouping redraws', async ({ page }) => {
  const calls = await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: /Tools/ }).click()
  await page.getByRole('button', { name: /File Compare/ }).click()
  const inputs = page.locator('.compare-uploads input[type=file]')
  // New first: a loaded file's input leaves the page, so the old one stays nth(0)
  await inputs.nth(1).setInputFiles(path.join(root, 'templates', 'drift/privilege_gradient_q2.tml'))
  await inputs.nth(0).setInputFiles(path.join(root, 'templates', 'drift/privilege_gradient_q1.tml'))
  await page.getByRole('button', { name: 'Compare Files' }).click()

  const table = page.locator('.drift-inversions')
  await expect(table).toBeVisible()
  await expect(table.locator('tbody tr')).toHaveCount(4)
  await expect(table.locator('tbody tr').first()).toContainText('New')
  await table.locator('tbody tr', { hasText: 'Direct SQL' }).click()
  await expect(page.locator('svg.usv-interactive g.usv-edge.usv-selected')).toHaveCount(1)

  await page.locator('#drift-grouping-collapse').selectOption('all')
  await page.getByRole('button', { name: 'Redraw' }).click()
  await expect.poll(() => last(calls, '/interactive/drift').query).toMatchObject({ mode: 'privilege_gradient', collapse: 'all' })
})

test('series: steps and net change, a step opened as two versions', async ({ page }) => {
  const calls = await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: /Tools/ }).click()
  await page.getByRole('button', { name: /File Compare/ }).click()
  await page.getByRole('tab', { name: 'Series' }).click()

  const drift = path.join(root, 'templates', 'drift')
  // Added out of order: the list sorts by name, and the arrows reorder
  await page.locator('.series-compare input[type=file]').setInputFiles([
    path.join(drift, 'privilege_gradient_q2.tml'),
    path.join(drift, 'privilege_gradient_q1.tml')
  ])
  await expect(page.locator('.series-list li .name')).toHaveText(['privilege_gradient_q1.tml', 'privilege_gradient_q2.tml'])
  await page.locator('.series-list li').nth(1).getByTitle('Move up').click()
  await expect(page.locator('.series-list li .name').first()).toHaveText('privilege_gradient_q2.tml')
  await page.locator('.series-list li').nth(0).getByTitle('Move down').click()

  await page.getByRole('button', { name: /Compare 2 Versions/ }).click()
  await expect.poll(() => calls.filter((c) => c.path === '/diff/series').length).toBe(1)

  // The fixture is q1 -> q2 -> q1: two steps, no net change
  const result = page.locator('.series-result')
  await expect(result.locator('h3')).toHaveText('3 versions, 2 steps')
  await expect(result.locator('tr.net')).toContainText('q1.tml → q3.tml')
  await expect(result.locator('tr.net td.num').last()).toHaveText('0')
  await result.locator('tbody tr').first().getByRole('button', { name: 'Changes' }).click()
  await expect(result.locator('tr.details li')).toHaveCount(3)

  // Open a step: the two-version view with its drift picture
  await result.locator('tbody tr').first().getByRole('button', { name: 'Open' }).click()
  await expect(page.getByRole('tab', { name: 'Two versions' })).toHaveAttribute('aria-selected', 'true')
  await expect(page.locator('.drift-inversions')).toBeVisible()
  expect(calls.some((c) => c.path === '/diff/compare')).toBe(true)

  // Back to the series: the list is still there
  await page.getByRole('tab', { name: 'Series' }).click()
  await expect(page.locator('.series-list li')).toHaveCount(2)
})
