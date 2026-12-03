/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: controlflow.spec.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * The control flow panel's own controls (view, function, code, paths,
 * statistics) and the control flow drift in File Compare, against the built
 * web app with the API answered from fixtures (scripts/make_e2e_fixtures.py).
 */

import { expect, test } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..', '..')
const fixture = (name) => readFileSync(path.join(here, 'fixtures', 'api', name), 'utf-8')
const template = (name) => path.join(root, 'templates', 'control-flow', name)
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64')

// Answers the app's API calls from fixtures and records each call's path and query
async function mockApi (page) {
  const calls = []
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url())
    const p = url.pathname.replace(/^\/api/, '')
    calls.push({ path: p, query: Object.fromEntries(url.searchParams) })
    const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body })
    if (p === '/health') return json(JSON.stringify({ status: 'healthy', version: '0.7.2', modules: {} }))
    if (['/styles', '/formats', '/engines'].includes(p)) return json(fixture(`${p.slice(1)}.json`))
    if (p === '/interactive/control-flow') return json(fixture('interactive_control_flow.json'))
    if (p === '/analyze/control-flow') return json(fixture('analyze_control_flow.json'))
    if (p === '/validate/control-flow') return json(fixture('validate_control_flow.json'))
    if (p === '/control-flow/paths') return json(fixture('control_flow_paths.json'))
    if (p === '/diff/compare') return json(fixture('diff_compare_control_flow.json'))
    if (p === '/interactive/drift') return json(fixture('interactive_drift_control_flow.json'))
    if (p.startsWith('/visualize/')) return route.fulfill({ status: 200, contentType: 'image/png', body: PNG })
    return json('{}')
  })
  return calls
}

const last = (calls, p) => [...calls].reverse().find((c) => c.path === p)

async function openPanel (page, file = 'parse_packet_overflow.toml') {
  await page.goto('/')
  await page.getByRole('button', { name: 'Control Flow' }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(template(file))
}

test('control flow: function picker, code and view reach the interactive call', async ({ page }) => {
  const calls = await mockApi(page)
  await openPanel(page)

  // The picker lists the functions with blocks, not the imports
  const picker = page.locator('#cf-function')
  await expect(picker.locator('option')).toHaveText(['Entry (parse_packet)', 'parse_packet', 'recv_header', 'log_empty'])
  await picker.selectOption('log_empty')
  await page.locator('#cf-code').selectOption('none')
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  await expect(page.locator('svg.usv-interactive')).toBeVisible()
  expect(last(calls, '/interactive/control-flow').query).toMatchObject({
    view: 'function',
    function: 'log_empty',
    code: 'none',
    focus: 'all'
  })

  // The call graph: grouping instead of the function controls
  await page.locator('#cf-view').selectOption('callgraph')
  await expect(page.locator('#cf-function')).toHaveCount(0)
  await page.locator('#cf-group').selectOption('library')
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  await expect.poll(() => last(calls, '/interactive/control-flow').query).toMatchObject({
    view: 'callgraph',
    group_by: 'library'
  })
  expect(last(calls, '/interactive/control-flow').query.function).toBeUndefined()
  expect(last(calls, '/interactive/control-flow').query.collapse).toBeUndefined()

  // Groups collapsed into one card each
  await page.locator('#cf-collapse').selectOption('all')
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  await expect.poll(() => last(calls, '/interactive/control-flow').query).toMatchObject({
    view: 'callgraph',
    collapse: 'all'
  })
})

test('control flow: statistics and a path search', async ({ page }) => {
  const calls = await mockApi(page)
  await openPanel(page)

  await page.getByRole('button', { name: 'Analyze' }).click()
  const stats = page.locator('.stats-section')
  await expect(stats).toContainText('Dangerous calls')
  await expect(stats.locator('.cf-table').first()).toContainText('memcpy')
  await expect(stats.locator('.root-chip')).toHaveText(['parse_packet'])

  await page.locator('#cf-path-source').fill('b0')
  await page.locator('#cf-path-target').fill('b3')
  await page.getByRole('button', { name: 'Find', exact: true }).click()
  await expect(page.locator('.paths-result li')).toHaveText(['b0 → b1 → b2 → b3'])
  expect(last(calls, '/control-flow/paths').query).toMatchObject({ source: 'b0', target: 'b3', function: 'parse_packet' })
})

test('control flow drift: the two builds, and the view switch redraws', async ({ page }) => {
  const calls = await mockApi(page)
  await page.goto('/')
  await page.getByRole('button', { name: /Tools/ }).click()
  await page.getByRole('button', { name: /File Compare/ }).click()
  const inputs = page.locator('.compare-uploads input[type=file]')
  // New first: a loaded file's input leaves the page, so the old one stays nth(0)
  await inputs.nth(1).setInputFiles(template('auth_check_v2.toml'))
  await inputs.nth(0).setInputFiles(template('auth_check_v1.toml'))
  await page.getByRole('button', { name: 'Compare Files' }).click()

  await expect(page.locator('.drift-section svg.usv-interactive')).toBeVisible()
  expect(last(calls, '/interactive/drift').query).toMatchObject({ mode: 'control_flow', view: 'function' })
  // No grouping controls for a control flow graph
  await expect(page.locator('#drift-grouping-collapse')).toHaveCount(0)

  await page.locator('#drift-cf-view').selectOption('callgraph')
  await expect.poll(() => last(calls, '/interactive/drift').query).toMatchObject({ mode: 'control_flow', view: 'callgraph' })
})
