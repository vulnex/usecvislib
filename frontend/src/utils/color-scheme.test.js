/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: color-scheme.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { afterEach, describe, expect, it } from 'vitest'
import { defaultSvgStyle } from './color-scheme.js'

describe('defaultSvgStyle', () => {
  const real = window.matchMedia
  afterEach(() => {
    window.matchMedia = real
  })

  it('is sv_dark when the browser prefers dark', () => {
    window.matchMedia = (query) => ({ matches: query === '(prefers-color-scheme: dark)' })
    expect(defaultSvgStyle()).toBe('sv_dark')
  })

  it('is sv_default otherwise, or without matchMedia', () => {
    window.matchMedia = () => ({ matches: false })
    expect(defaultSvgStyle()).toBe('sv_default')
    window.matchMedia = undefined
    expect(defaultSvgStyle()).toBe('sv_default')
  })
})
