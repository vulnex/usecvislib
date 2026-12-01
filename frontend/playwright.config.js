/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: playwright.config.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Browser end-to-end tests [IV7.14]: exported HTML pages from file:// and
 * the built web app (vite preview) with its API answered from fixtures.
 * Build first: npm run build && npm run e2e.
 */

import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: 'e2e',
  timeout: 30000,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? 'line' : 'list',
  use: { browserName: 'chromium', baseURL: 'http://localhost:4173', viewport: { width: 1400, height: 900 } },
  webServer: {
    command: 'npx vite preview --port 4173 --strictPort',
    url: 'http://localhost:4173',
    reuseExistingServer: !process.env.CI
  }
})
