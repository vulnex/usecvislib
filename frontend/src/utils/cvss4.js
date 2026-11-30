/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: cvss4.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * CVSS 4.0 score as the FIRST specification computes it: the MacroVector's
 * score from the lookup table, lowered by the vector's severity distance
 * within each equivalence class. Same algorithm and tables as the library
 * (src/usecvislib/cvss4.py); cvss4.test.js checks both against the same
 * reference scores (tests/golden/cvss4_scores.json).
 */

// Score of each MacroVector (EQ1..EQ6 levels)
export const MACROVECTOR_LOOKUP = {
  '000000': 10.0, '000001': 9.9, '000010': 9.8, '000011': 9.5,
  '000020': 9.5, '000021': 9.2, '000100': 10.0, '000101': 9.6,
  '000110': 9.3, '000111': 8.7, '000120': 9.1, '000121': 8.1,
  '000200': 9.3, '000201': 9.0, '000210': 8.9, '000211': 8.0,
  '000220': 8.1, '000221': 6.8, '001000': 9.8, '001001': 9.5,
  '001010': 9.5, '001011': 9.2, '001020': 9.0, '001021': 8.4,
  '001100': 9.3, '001101': 9.2, '001110': 8.9, '001111': 8.1,
  '001120': 8.1, '001121': 6.5, '001200': 8.8, '001201': 8.0,
  '001210': 7.8, '001211': 7.0, '001220': 6.9, '001221': 4.8,
  '002001': 9.2, '002011': 8.2, '002021': 7.2, '002101': 7.9,
  '002111': 6.9, '002121': 5.0, '002201': 6.9, '002211': 5.5,
  '002221': 2.7, '010000': 9.9, '010001': 9.7, '010010': 9.5,
  '010011': 9.2, '010020': 9.2, '010021': 8.5, '010100': 9.5,
  '010101': 9.1, '010110': 9.0, '010111': 8.3, '010120': 8.4,
  '010121': 7.1, '010200': 9.2, '010201': 8.1, '010210': 8.2,
  '010211': 7.1, '010220': 7.2, '010221': 5.3, '011000': 9.5,
  '011001': 9.3, '011010': 9.2, '011011': 8.5, '011020': 8.5,
  '011021': 7.3, '011100': 9.2, '011101': 8.2, '011110': 8.0,
  '011111': 7.2, '011120': 7.0, '011121': 5.9, '011200': 8.4,
  '011201': 7.0, '011210': 7.1, '011211': 5.2, '011220': 5.0,
  '011221': 3.0, '012001': 8.6, '012011': 7.5, '012021': 5.2,
  '012101': 7.1, '012111': 5.2, '012121': 2.9, '012201': 6.3,
  '012211': 2.9, '012221': 1.7, '100000': 9.8, '100001': 9.5,
  '100010': 9.4, '100011': 8.7, '100020': 9.1, '100021': 8.1,
  '100100': 9.4, '100101': 8.9, '100110': 8.6, '100111': 7.4,
  '100120': 7.7, '100121': 6.4, '100200': 8.7, '100201': 7.5,
  '100210': 7.4, '100211': 6.3, '100220': 6.3, '100221': 4.9,
  '101000': 9.4, '101001': 8.9, '101010': 8.8, '101011': 7.7,
  '101020': 7.6, '101021': 6.7, '101100': 8.6, '101101': 7.6,
  '101110': 7.4, '101111': 5.8, '101120': 5.9, '101121': 5.0,
  '101200': 7.2, '101201': 5.7, '101210': 5.7, '101211': 5.2,
  '101220': 5.2, '101221': 2.5, '102001': 8.3, '102011': 7.0,
  '102021': 5.4, '102101': 6.5, '102111': 5.8, '102121': 2.6,
  '102201': 5.3, '102211': 2.1, '102221': 1.3, '110000': 9.5,
  '110001': 9.0, '110010': 8.8, '110011': 7.6, '110020': 7.6,
  '110021': 7.0, '110100': 9.0, '110101': 7.7, '110110': 7.5,
  '110111': 6.2, '110120': 6.1, '110121': 5.3, '110200': 7.7,
  '110201': 6.6, '110210': 6.8, '110211': 5.9, '110220': 5.2,
  '110221': 3.0, '111000': 8.9, '111001': 7.8, '111010': 7.6,
  '111011': 6.7, '111020': 6.2, '111021': 5.8, '111100': 7.4,
  '111101': 5.9, '111110': 5.7, '111111': 5.7, '111120': 4.7,
  '111121': 2.3, '111200': 6.1, '111201': 5.2, '111210': 5.7,
  '111211': 2.9, '111220': 2.4, '111221': 1.6, '112001': 7.1,
  '112011': 5.9, '112021': 3.0, '112101': 5.8, '112111': 2.6,
  '112121': 1.5, '112201': 2.3, '112211': 1.3, '112221': 0.6,
  '200000': 9.3, '200001': 8.7, '200010': 8.6, '200011': 7.2,
  '200020': 7.5, '200021': 5.8, '200100': 8.6, '200101': 7.4,
  '200110': 7.4, '200111': 6.1, '200120': 5.6, '200121': 3.4,
  '200200': 7.0, '200201': 5.4, '200210': 5.2, '200211': 4.0,
  '200220': 4.0, '200221': 2.2, '201000': 8.5, '201001': 7.5,
  '201010': 7.4, '201011': 5.5, '201020': 6.2, '201021': 5.1,
  '201100': 7.2, '201101': 5.7, '201110': 5.5, '201111': 4.1,
  '201120': 4.6, '201121': 1.9, '201200': 5.3, '201201': 3.6,
  '201210': 3.4, '201211': 1.9, '201220': 1.9, '201221': 0.8,
  '202001': 6.4, '202011': 5.1, '202021': 2.0, '202101': 4.7,
  '202111': 2.1, '202121': 1.1, '202201': 2.4, '202211': 0.9,
  '202221': 0.4, '210000': 8.8, '210001': 7.5, '210010': 7.3,
  '210011': 5.3, '210020': 6.0, '210021': 5.0, '210100': 7.3,
  '210101': 5.5, '210110': 5.9, '210111': 4.0, '210120': 4.1,
  '210121': 2.0, '210200': 5.4, '210201': 4.3, '210210': 4.5,
  '210211': 2.2, '210220': 2.0, '210221': 1.1, '211000': 7.5,
  '211001': 5.5, '211010': 5.8, '211011': 4.5, '211020': 4.0,
  '211021': 2.1, '211100': 6.1, '211101': 5.1, '211110': 4.8,
  '211111': 1.8, '211120': 2.0, '211121': 0.9, '211200': 4.6,
  '211201': 1.8, '211210': 1.7, '211211': 0.7, '211220': 0.8,
  '211221': 0.2, '212001': 5.3, '212011': 2.4, '212021': 1.4,
  '212101': 2.4, '212111': 1.2, '212121': 0.5, '212201': 1.0,
  '212211': 0.3, '212221': 0.1,
}

// The highest-severity vectors of each equivalence class (EQ3 and EQ6 together)
const MAX_COMPOSED = {
  eq1: {
    0: ['AV:N/PR:N/UI:N'],
    1: ['AV:A/PR:N/UI:N', 'AV:N/PR:L/UI:N', 'AV:N/PR:N/UI:P'],
    2: ['AV:P/PR:N/UI:N', 'AV:A/PR:L/UI:P']
  },
  eq2: {
    0: ['AC:L/AT:N'],
    1: ['AC:H/AT:N', 'AC:L/AT:P']
  },
  eq3: {
    0: {
      0: ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H'],
      1: ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M']
    },
    1: {
      0: ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H'],
      1: [
        'VC:L/VI:H/VA:L/CR:H/IR:M/AR:H',
        'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M',
        'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M',
        'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H',
        'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M'
      ]
    },
    2: { 1: ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H'] }
  },
  eq4: {
    0: ['SC:H/SI:S/SA:S'],
    1: ['SC:H/SI:H/SA:H'],
    2: ['SC:L/SI:L/SA:L']
  },
  eq5: {
    0: ['E:A'],
    1: ['E:P'],
    2: ['E:U']
  }
}

// The depth of each equivalence class, in severity steps of 0.1
const MAX_SEVERITY = {
  eq1: { 0: 1, 1: 4, 2: 5 },
  eq2: { 0: 1, 1: 2 },
  eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
  eq4: { 0: 6, 1: 5, 2: 4 }
}

// Severity of each metric value, in steps of 0.1 (0 = most severe)
const LEVELS = {
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0.0, L: 0.1, H: 0.2 },
  UI: { N: 0.0, P: 0.1, A: 0.2 },
  AC: { L: 0.0, H: 0.1 },
  AT: { N: 0.0, P: 0.1 },
  VC: { H: 0.0, L: 0.1, N: 0.2 },
  VI: { H: 0.0, L: 0.1, N: 0.2 },
  VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 },
  IR: { H: 0.0, M: 0.1, L: 0.2 },
  AR: { H: 0.0, M: 0.1, L: 0.2 },
  E: { U: 0.2, P: 0.1, A: 0.0 }
}

const BASE_METRICS = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA']
const EPSILON = 1e-6

/**
 * Every metric's effective value: a modified metric (MAV, MVC...) replaces
 * its base metric; E, CR, IR and AR default (X) to A, H, H and H.
 * @param {Object} metrics - metric abbreviation -> value, e.g. { AV: 'N', ... }
 */
function effective (metrics) {
  const out = {}
  for (const m of BASE_METRICS) {
    const modified = metrics['M' + m]
    out[m] = modified && modified !== 'X' ? modified : metrics[m]
  }
  out.E = metrics.E && metrics.E !== 'X' ? metrics.E : 'A'
  for (const m of ['CR', 'IR', 'AR']) out[m] = metrics[m] && metrics[m] !== 'X' ? metrics[m] : 'H'
  return out
}

/** The MacroVector (EQ1..EQ6 levels) of effective metric values. */
export function macroVector (m) {
  let eq1 = 2
  if (m.AV === 'N' && m.PR === 'N' && m.UI === 'N') eq1 = 0
  else if ((m.AV === 'N' || m.PR === 'N' || m.UI === 'N') && m.AV !== 'P') eq1 = 1
  const eq2 = m.AC === 'L' && m.AT === 'N' ? 0 : 1
  let eq3 = 2
  if (m.VC === 'H' && m.VI === 'H') eq3 = 0
  else if (m.VC === 'H' || m.VI === 'H' || m.VA === 'H') eq3 = 1
  let eq4 = 2
  if (m.SI === 'S' || m.SA === 'S') eq4 = 0
  else if (m.SC === 'H' || m.SI === 'H' || m.SA === 'H') eq4 = 1
  const eq5 = { A: 0, P: 1, U: 2 }[m.E]
  const eq6 = (m.CR === 'H' && m.VC === 'H') || (m.IR === 'H' && m.VI === 'H') || (m.AR === 'H' && m.VA === 'H') ? 0 : 1
  return [eq1, eq2, eq3, eq4, eq5, eq6]
}

function lookup (levels) {
  const value = MACROVECTOR_LOOKUP[levels.join('')]
  return value === undefined ? NaN : value
}

/**
 * CVSS 4.0 score (0.0 - 10.0) of a vector's metrics.
 * @param {Object} metrics - metric abbreviation -> value; base metrics required,
 *   threat (E), requirements (CR/IR/AR) and modified metrics (MAV...) optional
 * @returns {number}
 */
export function cvss4Score (metrics) {
  const m = effective(metrics)
  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((k) => m[k] === 'N')) return 0.0

  const [eq1, eq2, eq3, eq4, eq5, eq6] = macroVector(m)
  let value = lookup([eq1, eq2, eq3, eq4, eq5, eq6])

  // Score of the next lower MacroVector in each equivalence class
  const lower = {
    eq1: lookup([eq1 + 1, eq2, eq3, eq4, eq5, eq6]),
    eq2: lookup([eq1, eq2 + 1, eq3, eq4, eq5, eq6]),
    eq4: lookup([eq1, eq2, eq3, eq4 + 1, eq5, eq6])
  }
  if (eq3 === 0 && eq6 === 0) {
    // Two lower neighbours: the higher of them
    lower.eq3eq6 = Math.max(lookup([eq1, eq2, 0, eq4, eq5, 1]), lookup([eq1, eq2, 1, eq4, eq5, 0]))
  } else if (eq3 === 1 && eq6 === 0) {
    lower.eq3eq6 = lookup([eq1, eq2, eq3, eq4, eq5, eq6 + 1])
  } else {
    lower.eq3eq6 = lookup([eq1, eq2, eq3 + 1, eq4, eq5, eq6])
  }
  const lowerEq5 = lookup([eq1, eq2, eq3, eq4, eq5 + 1, eq6])

  // Distance from the highest-severity vector of the MacroVector that this vector does not exceed
  let distances = null
  search:
  for (const a of MAX_COMPOSED.eq1[eq1]) {
    for (const b of MAX_COMPOSED.eq2[eq2]) {
      for (const c of MAX_COMPOSED.eq3[eq3][eq6]) {
        for (const d of MAX_COMPOSED.eq4[eq4]) {
          for (const e of MAX_COMPOSED.eq5[eq5]) {
            const candidate = {}
            for (const part of [a, b, c, d, e].join('/').split('/')) {
              const [metric, max] = part.split(':')
              candidate[metric] = LEVELS[metric][m[metric]] - LEVELS[metric][max]
            }
            if (Object.values(candidate).every((x) => x >= 0)) {
              distances = candidate
              break search
            }
          }
        }
      }
    }
  }

  const current = {
    eq1: distances.AV + distances.PR + distances.UI,
    eq2: distances.AC + distances.AT,
    eq3eq6: distances.VC + distances.VI + distances.VA + distances.CR + distances.IR + distances.AR,
    eq4: distances.SC + distances.SI + distances.SA
  }
  const step = 0.1
  const depth = {
    eq1: MAX_SEVERITY.eq1[eq1] * step,
    eq2: MAX_SEVERITY.eq2[eq2] * step,
    eq3eq6: MAX_SEVERITY.eq3eq6[eq3][eq6] * step,
    eq4: MAX_SEVERITY.eq4[eq4] * step
  }

  // Mean of the normalized distances, over the classes that have a lower MacroVector
  // (EQ5 has no distance within its class but still counts when it has one)
  const normalized = []
  for (const eq of ['eq1', 'eq2', 'eq3eq6', 'eq4']) {
    if (!Number.isNaN(lower[eq])) normalized.push((value - lower[eq]) * (current[eq] / depth[eq]))
  }
  if (!Number.isNaN(lowerEq5)) normalized.push(0)
  if (normalized.length) value -= normalized.reduce((s, x) => s + x, 0) / normalized.length

  value = Math.min(Math.max(value, 0), 10)
  return Math.floor((value + EPSILON) * 10 + 0.5) / 10
}

/**
 * Metrics of a CVSS 4.0 vector string, e.g. 'CVSS:4.0/AV:N/AC:L/...'.
 * @returns {Object} metric abbreviation -> value (upper case)
 */
export function parseCvss4 (vector) {
  const metrics = {}
  for (const part of vector.trim().toUpperCase().split('/').slice(1)) {
    const [metric, value] = part.split(':')
    if (metric && value) metrics[metric] = value
  }
  return metrics
}
