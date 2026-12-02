/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: pages.spec.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Exported interactive pages, opened from file:// with nothing else
 * [IV7.14]. Fixtures: scripts/make_e2e_fixtures.py.
 */

import { expect, test } from '@playwright/test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const page_url = (name, hash = '') => pathToFileURL(path.join(here, 'fixtures', 'pages', name)).href + hash

// Every page: no errors, nothing fetched beyond the file itself (the CSP allows nothing else)
let problems = []
test.beforeEach(async ({ page }) => {
  problems = []
  page.on('pageerror', (e) => problems.push(String(e)))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  page.on('request', (r) => !r.url().startsWith('file:') && !r.url().startsWith('data:') && problems.push(`fetched ${r.url()}`))
})
test.afterEach(async () => {
  expect(problems).toEqual([])
})

test('attack graph report: findings, what-if and its link', async ({ page }) => {
  await page.goto(page_url('attack_graph_report.html'))
  await expect(page.locator('.classification').first()).toHaveText('Confidential')
  await expect(page.locator('h1')).toHaveText('Simple network review')

  // A findings row selects its element
  await page.locator('#findings tr[data-ref-id="vuln_web_rce"]').click()
  await expect(page.locator('#details h2')).toHaveText('Web RCE')

  // Patching it removes the exploit that needs it and every attack path
  await page.locator('#details button', { hasText: 'Mark patched' }).click()
  const scenario = page.locator('#bar .scenario')
  await expect(scenario).toBeVisible()
  await expect(scenario).toContainText('1 element removed, 1 with them')
  await expect(scenario).toContainText(/Attack paths \d+ → 0/)
  await expect(page.locator('g.usv-node[data-node-id="exploit_web_rce"]')).toHaveClass(/usv-removed/)
  expect(page.url()).toContain('whatif=n%3Avuln_web_rce')

  // The link restores the scenario
  await page.goto(page.url())
  await expect(page.locator('#bar .scenario')).toContainText('1 element removed')
  await page.locator('#bar .scenario button', { hasText: 'Reset' }).click()
  await expect(page.locator('#bar .scenario')).toBeHidden()
})

test('attack graph: reachability and search', async ({ page }) => {
  await page.goto(page_url('attack_graph_report.html', '#node=priv_db_admin'))
  await expect(page.locator('#details h2')).toHaveText('DB Admin')
  await page.locator('#details button', { hasText: '← Reached from' }).click()
  await expect(page.locator('#bar')).toContainText(/Can reach DB Admin: \d+ nodes/)
  await expect(page.locator('g.usv-node[data-node-id="attacker"]')).toHaveClass(/usv-hl/)
  await page.locator('#bar button', { hasText: 'Clear' }).click()
  await page.locator('#bar .search').fill('database')
  await expect(page.locator('#bar .count').first()).toContainText('match')
})

test('threat model: mitigating a threat updates the counts', async ({ page }) => {
  await page.goto(page_url('threat_model.html', '#node=database'))
  const first = page.locator('#details li', { has: page.locator('button', { hasText: 'Mitigate' }) }).first()
  await first.locator('button', { hasText: 'Mitigate' }).click()
  await expect(page.locator('#details li.mitigated')).toHaveCount(1)
  await expect(page.locator('#bar .scenario')).toContainText(/Open threats (\d+) → \d+/)
})

test('attack tree: folding and the keyboard', async ({ page }) => {
  await page.goto(page_url('attack_tree.html'))
  const hiddenBefore = await page.locator('g.usv-node.usv-hidden').count()
  await page.locator('#bar button', { hasText: /^View/ }).click()
  await page.locator('#bar button', { hasText: 'depth 1' }).click()
  expect(await page.locator('g.usv-node.usv-hidden').count()).toBeGreaterThan(hiddenBefore)
  await page.locator('#bar button', { hasText: 'Expand all' }).click()
  await expect(page.locator('g.usv-node.usv-hidden')).toHaveCount(0)

  await page.locator('svg.usv-interactive').focus()
  await page.keyboard.press('Home')
  await page.keyboard.press('Enter')
  await expect(page.locator('#details')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.locator('#details')).toBeHidden()
})

test('engagement page: tabs, one picture at a time, Also-in across pictures', async ({ page }) => {
  await page.goto(page_url('engagement.html'))
  await expect(page.locator('#tabs button')).toHaveCount(3)
  await expect(page.locator('#stage svg')).toHaveCount(1)
  await page.locator('#stage g.usv-node[data-node-id="log4j-core"]').click({ force: true })
  await page.locator('#details button.ref', { hasText: 'Log4Shell' }).click()
  await expect(page.locator('#tabs button.on')).toContainText('From the internet to the payments database')
  await expect(page.locator('#details h2')).toHaveText('Log4Shell')
  await expect(page.locator('#stage svg')).toHaveCount(1)
  await expect(page.locator('#bar .row')).toHaveCount(1) // the previous picture's UI is gone
  expect(page.url()).toContain('#picture=attack_paths&node=log4shell')

  // The link reopens that picture on that element
  await page.goto(page.url())
  await expect(page.locator('#tabs button.on')).toContainText('From the internet')
  await expect(page.locator('#details h2')).toHaveText('Log4Shell')

  // A link by name alone says so; an identifier link does not
  await page.locator('#stage g.usv-node[data-node-id="payments_svc"]').click({ force: true })
  await expect(page.locator('#details button.ref', { hasText: 'payments-svc' })).toContainText('(same name)')
  await page.locator('#stage g.usv-node[data-node-id="log4shell"]').click({ force: true })
  await expect(page.locator('#details button.ref', { hasText: 'log4j-core' })).not.toContainText('(same name)')
})

test('colour scheme: follows the viewer, the toggle switches and keeps the selection', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto(page_url('attack_graph_report.html'))
  await expect(page.locator('html')).toHaveAttribute('data-usv-scheme', 'dark')
  await expect(page.locator('#stage svg')).toHaveAttribute('data-usv-theme', 'sv_dark')
  await page.locator('#findings tr[data-ref-id="vuln_web_rce"]').click()
  await expect(page.locator('#details h2')).toHaveText('Web RCE')

  const toggle = page.locator('#scheme')
  await expect(toggle).toHaveText('Light')
  await toggle.click()
  await expect(page.locator('html')).toHaveAttribute('data-usv-scheme', 'light')
  await expect(page.locator('#stage svg')).toHaveCount(1)
  await expect(page.locator('#stage svg')).toHaveAttribute('data-usv-theme', 'sv_default')
  await expect(page.locator('#details h2')).toHaveText('Web RCE') // the hash brings the selection back
  await expect(page.locator('#bar .row')).toHaveCount(1) // one UI, not two

  // The choice wins over the viewer's setting from now on
  await page.emulateMedia({ colorScheme: 'dark' })
  await expect(page.locator('#stage svg')).toHaveAttribute('data-usv-theme', 'sv_default')
})

test('colour scheme: engagement pictures switch too', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' })
  await page.goto(page_url('engagement.html'))
  await expect(page.locator('#stage svg')).toHaveAttribute('data-usv-theme', 'sv_default')
  await page.locator('#scheme').click()
  await expect(page.locator('#stage svg')).toHaveAttribute('data-usv-theme', 'sv_dark')
  await page.locator('#tabs button').nth(1).click()
  await expect(page.locator('#stage svg')).toHaveAttribute('data-usv-theme', 'sv_dark')
  await expect(page.locator('#stage svg')).toHaveCount(1)
})
