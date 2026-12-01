/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: template-detector.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-01
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { TemplateType, detectTemplateType, validateTemplateType } from './template-detector.js'

// Tests run from frontend/; the templates sit beside it
const template = (path) => readFileSync(resolve(process.cwd(), '..', 'templates', path), 'utf8')

describe('matrix templates', () => {
  it.each(['matrices/hardening_scorecard.toml', 'matrices/control_coverage.toml', 'matrices/attack_mitigation_assets.toml'])(
    '%s is a matrix',
    (path) => {
      expect(detectTemplateType(template(path), 'toml').type).toBe(TemplateType.MATRIX)
    }
  )

  it('JSON matrices are detected too', () => {
    const json = JSON.stringify({ matrix: { name: 'x' }, rows: [{ id: 'a', cells: { c: 'present' } }] })
    expect(detectTemplateType(json, 'json').type).toBe(TemplateType.MATRIX)
  })

  it('other modules are not taken for a matrix', () => {
    expect(detectTemplateType(template('vuln-trees/java_log4shell.tml'), 'toml').type).toBe(TemplateType.VULN_TREE)
    expect(detectTemplateType(template('timelines/phishing_compromise.tml'), 'toml').type).toBe(TemplateType.TIMELINE)
  })

  it('a matrix in another panel is flagged', () => {
    const result = validateTemplateType(template('matrices/control_coverage.toml'), TemplateType.KILL_CHAIN, 'toml')
    expect(result.matches).toBe(false)
    expect(result.suggestedPanel).toBe('Matrix')
  })
})
