/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: color-scheme.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * The SVG-engine preset a panel starts with: sv_dark when the browser
 * prefers a dark colour scheme, sv_default otherwise. Every SVG-engine
 * module has both.
 */

export function prefersDark () {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: dark)').matches
}

export function defaultSvgStyle () {
  return prefersDark() ? 'sv_dark' : 'sv_default'
}
