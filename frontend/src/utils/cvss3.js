/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: cvss3.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * CVSS 3.0 / 3.1 base and temporal scores as the FIRST specification
 * computes them. Same formulas as the library (src/usecvislib/cvss.py);
 * cvss3.test.js checks both against the same reference scores
 * (tests/golden/cvss3_scores.json).
 */

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }
const AC = { L: 0.77, H: 0.44 }
const PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 }
const PR_CHANGED = { N: 0.85, L: 0.68, H: 0.5 }
const UI = { N: 0.85, R: 0.62 }
const CIA = { N: 0, L: 0.22, H: 0.56 }
const E = { X: 1, H: 1, F: 0.97, P: 0.94, U: 0.91 }
const RL = { X: 1, U: 1, W: 0.97, T: 0.96, O: 0.95 }
const RC = { X: 1, C: 1, R: 0.96, U: 0.92 }

/**
 * Round up to one decimal as CVSS 3.1 defines Roundup: on an integer, so that
 * floating-point error does not round up a whole step (10 x 0.92 is computed
 * as 9.200000000000001, which a plain ceiling turns into 9.3).
 */
export function roundUp (value) {
  const whole = Math.round(value * 100000)
  if (whole % 10000 === 0) return whole / 100000
  return (Math.floor(whole / 10000) + 1) / 10
}

/**
 * CVSS 3.x base score.
 * @param {Object} m - AV, AC, PR, UI, S, C, I, A
 */
export function cvss3BaseScore (m) {
  const iss = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A])
  const changed = m.S === 'C'
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss
  if (impact <= 0) return 0
  const pr = (changed ? PR_CHANGED : PR_UNCHANGED)[m.PR]
  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * pr * UI[m.UI]
  return roundUp(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10))
}

/**
 * CVSS 3.x score: the temporal score (the base score when E, RL and RC are
 * not defined).
 * @param {Object} m - base metrics plus optional E, RL, RC ('X' or absent = not defined)
 */
export function cvss3Score (m) {
  return roundUp(cvss3BaseScore(m) * E[m.E || 'X'] * RL[m.RL || 'X'] * RC[m.RC || 'X'])
}

/**
 * Metrics of a CVSS 3.x vector string, or null when it is not one: base
 * metrics in order, then E, RL and RC, each optional, in that order.
 * @returns {Object|null} metric abbreviation -> value (upper case)
 */
export function parseCvss3 (vector) {
  const match = vector
    .trim()
    .toUpperCase()
    .match(
      /^CVSS:3\.[01]\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([NLH])\/I:([NLH])\/A:([NLH])(?:\/E:([XUPFH]))?(?:\/RL:([XOTWU]))?(?:\/RC:([XURC]))?$/
    )
  if (!match) return null
  const [, av, ac, pr, ui, s, c, i, a, e, rl, rc] = match
  return { AV: av, AC: ac, PR: pr, UI: ui, S: s, C: c, I: i, A: a, E: e || 'X', RL: rl || 'X', RC: rc || 'X' }
}
