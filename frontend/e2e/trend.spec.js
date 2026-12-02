/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: trend.spec.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.1
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * The Trend panel against the built web app, the API answered from
 * fixtures (scripts/make_e2e_fixtures.py).
 */

import { expect, test } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..', '..')
const fixture = (name) => readFileSync(path.join(here, 'fixtures', 'api', name), 'utf-8')
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64')

test('trend: chart, statistics and validation', async ({ page }) => {
  const calls = []
  const problems = []
  page.on('console', (m) => (m.type() === 'error' || m.text().includes('[Vue warn]')) && problems.push(m.text()))
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url())
    const p = url.pathname.replace(/^\/api/, '')
    calls.push({ path: p, query: Object.fromEntries(url.searchParams) })
    const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body })
    if (p === '/health') return json(JSON.stringify({ status: 'healthy', version: '0.7.1', modules: {} }))
    if (['/styles', '/formats', '/engines'].includes(p)) return json(fixture(`${p.slice(1)}.json`))
    if (p === '/visualize/trend') return route.fulfill({ status: 200, contentType: 'image/png', body: PNG })
    if (p === '/analyze/trend') return json(fixture('analyze_trend.json'))
    if (p === '/validate/trend') return json(fixture('validate_trend.json'))
    problems.push(`unexpected ${p}`)
    return json('{}')
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Trend' }).first().click()
  await page.locator('input[type=file]').first().setInputFiles(path.join(root, 'templates', 'trends', 'engagement_metrics.toml'))
  await expect(page.locator('.template-warning')).toHaveCount(0) // detected as a trend chart

  // Matplotlib only: its own presets and formats, no engine choice, no interactive request
  const styleSelect = page.locator('.option-group', { hasText: 'Style' }).locator('select')
  await expect(styleSelect).toHaveValue('tr_default')
  await expect(page.locator('.option-group', { hasText: 'Engine' })).toHaveCount(0)
  await expect(page.locator('.option-group', { hasText: 'Output Format' }).locator('option')).toHaveText(['PNG', 'PDF', 'SVG']) // no HTML: no interactive page
  await styleSelect.selectOption('tr_dark')
  await page.getByRole('button', { name: 'Generate Visualization' }).click()
  await expect(page.locator('img[src^="blob:"]')).toBeVisible()
  const draw = calls.find((c) => c.path === '/visualize/trend')
  expect(draw.query).toMatchObject({ format: 'png', style: 'tr_dark' })
  expect(calls.some((c) => c.path.startsWith('/interactive/'))).toBe(false)

  await page.getByRole('button', { name: 'Analyze' }).click()
  await expect(page.locator('.series-table tbody tr', { hasText: 'Hosts' })).toContainText('+13')

  await page.getByRole('button', { name: 'Validate' }).click()
  await expect(page.locator('.validation-result')).toContainText('Valid trend chart structure')
  expect(problems).toEqual([])
})
