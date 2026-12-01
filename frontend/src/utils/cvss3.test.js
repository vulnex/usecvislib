/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: cvss3.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { describe, expect, it } from 'vitest'
import { cvss3BaseScore, cvss3Score, parseCvss3, roundUp } from './cvss3.js'
// The library's reference scores (scripts/make_cvss_fixtures.py)
import REFERENCE from '../../../tests/golden/cvss3_scores.json'

describe('cvss3Score', () => {
  it('matches the reference calculator on every fixture vector', () => {
    const wrong = REFERENCE.filter((e) => {
      const m = parseCvss3(e.vector)
      return !m || cvss3BaseScore(m) !== e.base || cvss3Score(m) !== e.score
    }).map((e) => e.vector)
    expect(REFERENCE.length).toBeGreaterThan(1000)
    expect(wrong).toEqual([])
  })

  it('applies the temporal metrics', () => {
    expect(cvss3Score(parseCvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))).toBe(9.8)
    expect(cvss3Score(parseCvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C'))).toBe(8.8)
  })

  it('does not round up floating-point error', () => {
    expect(roundUp(9.200000000000001)).toBe(9.2)
    expect(roundUp(4.02)).toBe(4.1)
    expect(cvss3Score(parseCvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U'))).toBe(9.2)
  })

  it('rejects what is not a CVSS 3.x vector', () => {
    expect(parseCvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/RC:C/E:P')).toBeNull() // out of order
    expect(parseCvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H')).toBeNull()
    expect(parseCvss3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull()
  })
})
