/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: playwright.dev.config.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * The end-to-end tests against the Vite dev server: a production build strips
 * Vue's warnings, so this is where e2e/panels.spec.js can catch a template
 * that names something its script does not define.
 *
 *   npx playwright test -c playwright.dev.config.js e2e/panels.spec.js
 */

import base from './playwright.config.js'

export default {
  ...base,
  use: { ...base.use, baseURL: 'http://localhost:4174' },
  webServer: {
    command: 'npx vite --port 4174 --strictPort',
    url: 'http://localhost:4174',
    reuseExistingServer: !process.env.CI
  }
}
