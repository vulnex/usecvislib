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

describe('trend templates', () => {
  it('trends/engagement_metrics.toml is a trend chart', () => {
    expect(detectTemplateType(template('trends/engagement_metrics.toml'), 'toml').type).toBe(TemplateType.TREND)
  })

  it('tidy rows count too, and a matrix stays a matrix', () => {
    const rows = JSON.stringify({ trend: { name: 'x' }, rows: [{ t: '2026-10-01', metric: 'Hosts', value: 3 }] })
    expect(detectTemplateType(rows, 'json').type).toBe(TemplateType.TREND)
    expect(detectTemplateType(template('matrices/control_coverage.toml'), 'toml').type).toBe(TemplateType.MATRIX)
  })
})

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

describe('control flow templates', () => {
  it.each([
    'control-flow/parse_packet_overflow.toml',
    'control-flow/malware_unpacker_stub.toml',
    'control-flow/auth_check_v1.toml',
    'control-flow/auth_check_v2.toml',
    'control-flow/service_call_graph.toml',
    'control-flow/switch_dispatch.toml'
  ])('%s is a control flow graph', (path) => {
    expect(detectTemplateType(template(path), 'toml').type).toBe(TemplateType.CONTROL_FLOW)
  })

  it('a functions table (keyed by id) in JSON is detected too', () => {
    const json = JSON.stringify({ cfg: { name: 'x' }, functions: { main: { blocks: [{ id: 'b0' }] } } })
    expect(detectTemplateType(json, 'json').type).toBe(TemplateType.CONTROL_FLOW)
  })

  it('a control flow graph in another panel is flagged', () => {
    const result = validateTemplateType(template('control-flow/auth_check_v1.toml'), TemplateType.VULN_TREE, 'toml')
    expect(result.matches).toBe(false)
    expect(result.suggestedPanel).toBe('Control Flow')
  })
})
