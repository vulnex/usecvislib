/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: grouping.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.1
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Grouping options of attack graphs and privilege gradients for the API
 * (group_by, collapse, max_nodes, keep), and finding the group behind a
 * collapsed summary card so it can be expanded.
 */

/** A fresh set of grouping choices; empty values leave the file's own settings. */
export function emptyGrouping () {
  return { groupBy: '', collapse: '', picked: [], maxNodes: 300, keepInversions: false }
}

/**
 * Query parameters for the choices. collapse: '' keeps the file's setting,
 * 'none' / 'all' / 'auto' as named, 'pick' the picked group ids.
 */
export function groupingParams (grouping) {
  const g = grouping || emptyGrouping()
  const params = {}
  if (g.groupBy && g.groupBy.trim()) params.group_by = g.groupBy.trim()
  if (g.collapse === 'pick') {
    params.collapse = g.picked.length ? g.picked.join(',') : 'none'
  } else if (g.collapse) {
    params.collapse = g.collapse
  }
  if (g.collapse === 'auto' && Number(g.maxNodes) > 0) params.max_nodes = Math.round(Number(g.maxNodes))
  if (g.keepInversions) params.keep = 'inversions'
  return params
}

/** The library's sanitize_node_id: the form group ids take in data-cluster-id. */
export function sanitizeId (id) {
  if (id === null || id === undefined) return 'unnamed'
  let s = String(id).replace(/[^a-zA-Z0-9_-]/g, '_')
  if (/^[0-9]/.test(s)) s = `n_${s}`
  return s || 'unnamed'
}

/**
 * The group a selected element stands for when it is a collapsed summary
 * card, from the picture's SVG: {id, label} out of groups ([{id, label}]),
 * or null.
 */
export function collapsedGroupOf (selected, svgText, groups) {
  if (!selected || !svgText || !groups || !groups.length) return null
  const doc = new DOMParser().parseFromString(svgText, 'image/svg+xml')
  const attr = selected.type === 'node' ? 'data-node-id' : 'data-group-id'
  const element = [...doc.querySelectorAll(`[${attr}]`)].find((el) => el.getAttribute(attr) === selected.id)
  if (!element || element.getAttribute('data-collapsed') !== 'true') return null
  const clusterId = element.getAttribute('data-cluster-id')
  return groups.find((g) => sanitizeId(g.id) === clusterId) || null
}

/**
 * The choices with one group expanded: it leaves the collapsed set, which
 * becomes an explicit list of the groups still collapsed.
 */
export function expandGroup (grouping, groupId, collapsedIds) {
  const remaining = collapsedIds.filter((id) => id !== groupId)
  return { ...grouping, collapse: 'pick', picked: remaining }
}

/**
 * Ids of the groups drawn collapsed in a picture, from its SVG cards
 * (data-collapsed="true") matched against the known groups.
 */
export function collapsedIds (svgText, groups) {
  if (!svgText || !groups || !groups.length) return []
  const doc = new DOMParser().parseFromString(svgText, 'image/svg+xml')
  const clusters = new Set([...doc.querySelectorAll('[data-collapsed="true"]')].map((el) => el.getAttribute('data-cluster-id')))
  return groups.filter((g) => clusters.has(sanitizeId(g.id))).map((g) => g.id)
}

/**
 * Groups from an /analyze/* response with group_by: [{id, label, count, fixed}],
 * sorted by id. fixed is the file's own collapsed setting (true / false),
 * which wins over any collapse option, or null.
 */
export function groupsFromStats (stats) {
  const groups = (stats && stats.groups) || {}
  return Object.entries(groups)
    .map(([id, g]) => ({
      id,
      label: (g && g.label) || id,
      count: g ? (g.members ?? g.hosts ?? null) : null,
      fixed: g && typeof g.collapsed_in_file === 'boolean' ? g.collapsed_in_file : null
    }))
    .sort((a, b) => a.id.localeCompare(b.id))
}
