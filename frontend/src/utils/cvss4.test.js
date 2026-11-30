/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: cvss4.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { describe, expect, it } from 'vitest'
import { MACROVECTOR_LOOKUP, cvss4Score, parseCvss4 } from './cvss4.js'
// The library's reference scores (scripts/make_cvss_fixtures.py)
import REFERENCE from '../../../tests/golden/cvss4_scores.json'

const BASE = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'

describe('cvss4Score', () => {
  it('matches the reference calculator on every fixture vector', () => {
    const wrong = REFERENCE.filter((e) => cvss4Score(parseCvss4(e.vector)) !== e.score)
      .map((e) => `${e.vector}: ${cvss4Score(parseCvss4(e.vector))} != ${e.score}`)
    expect(REFERENCE.length).toBeGreaterThan(1000)
    expect(wrong).toEqual([])
  })

  it('scores the known vectors', () => {
    expect(cvss4Score(parseCvss4(BASE))).toBe(9.3)
    expect(cvss4Score(parseCvss4('CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'))).toBe(8.5)
    // A physical attack is EQ1 level 2 (the old approximation said 5.5)
    expect(cvss4Score(parseCvss4('CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:H/SA:N'))).toBe(1.8)
  })

  it('scores no impact as zero, and treats X as not defined', () => {
    expect(cvss4Score(parseCvss4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N'))).toBe(0)
    expect(cvss4Score({ ...parseCvss4(BASE), E: 'X', CR: 'X', IR: 'X', AR: 'X' })).toBe(9.3)
  })

  it('has every MacroVector', () => {
    expect(Object.keys(MACROVECTOR_LOOKUP)).toHaveLength(270)
  })
})
