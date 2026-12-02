/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: grouping.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.1
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { describe, expect, it } from 'vitest'
import {
  collapsedGroupOf,
  collapsedIds,
  emptyGrouping,
  expandGroup,
  groupingParams,
  groupsFromStats,
  sanitizeId
} from './grouping.js'

// Cards as the SVG engine draws them: an attack-graph summary node and a privilege-gradient cluster
const SVG = `<svg xmlns="http://www.w3.org/2000/svg">
  <g class="usv-node usv-node--group" data-node-id="__group_10_0_1_0_24" data-cluster-id="n_10_0_1_0_24" data-collapsed="true"/>
  <g class="usv-cluster" data-group-id="tier2_workstation" data-cluster-id="tier2_workstation" data-collapsed="true"/>
  <g class="usv-cluster" data-group-id="tier2_helpdesk" data-cluster-id="tier2_helpdesk"/>
  <g class="usv-node" data-node-id="web01"/>
</svg>`
const GROUPS = [
  { id: '10.0.1.0/24', label: '10.0.1.0/24' },
  { id: 'tier2/helpdesk', label: 'helpdesk' },
  { id: 'tier2/workstation', label: 'Tier 2 workstations' }
]

describe('groupingParams', () => {
  it('sends nothing by default, so the file decides', () => {
    expect(groupingParams(emptyGrouping())).toEqual({})
  })

  it('sends what is chosen', () => {
    expect(groupingParams({ ...emptyGrouping(), groupBy: ' role ', collapse: 'all' })).toEqual({ group_by: 'role', collapse: 'all' })
    expect(groupingParams({ ...emptyGrouping(), collapse: 'auto', maxNodes: '120' })).toEqual({ collapse: 'auto', max_nodes: 120 })
    expect(groupingParams({ ...emptyGrouping(), collapse: 'pick', picked: ['a/b', 'c'] })).toEqual({ collapse: 'a/b,c' })
    expect(groupingParams({ ...emptyGrouping(), collapse: 'pick' })).toEqual({ collapse: 'none' })
    expect(groupingParams({ ...emptyGrouping(), keepInversions: true })).toEqual({ keep: 'inversions' })
  })

  it('sends max_nodes only with auto', () => {
    expect(groupingParams({ ...emptyGrouping(), collapse: 'all', maxNodes: 50 })).toEqual({ collapse: 'all' })
  })
})

describe('sanitizeId', () => {
  it('matches the library', () => {
    expect(sanitizeId('10.0.1.0/24')).toBe('n_10_0_1_0_24')
    expect(sanitizeId('tier2/workstation')).toBe('tier2_workstation')
    expect(sanitizeId('')).toBe('unnamed')
    expect(sanitizeId(null)).toBe('unnamed')
  })
})

describe('collapsed groups', () => {
  it('finds the group behind a selected card', () => {
    expect(collapsedGroupOf({ type: 'node', id: '__group_10_0_1_0_24' }, SVG, GROUPS)).toEqual(GROUPS[0])
    expect(collapsedGroupOf({ type: 'group', id: 'tier2_workstation' }, SVG, GROUPS)).toEqual(GROUPS[2])
  })

  it('ignores expanded groups and plain nodes', () => {
    expect(collapsedGroupOf({ type: 'group', id: 'tier2_helpdesk' }, SVG, GROUPS)).toBeNull()
    expect(collapsedGroupOf({ type: 'node', id: 'web01' }, SVG, GROUPS)).toBeNull()
    expect(collapsedGroupOf(null, SVG, GROUPS)).toBeNull()
  })

  it('lists the collapsed groups and expands one', () => {
    const ids = collapsedIds(SVG, GROUPS)
    expect(ids).toEqual(['10.0.1.0/24', 'tier2/workstation'])
    expect(expandGroup({ ...emptyGrouping(), collapse: 'all' }, 'tier2/workstation', ids)).toMatchObject({
      collapse: 'pick',
      picked: ['10.0.1.0/24']
    })
  })
})

describe('groupsFromStats', () => {
  it('reads attack-graph and privilege-gradient groups', () => {
    expect(groupsFromStats({ groups: { '10.0.1.0/24': { hosts: 2 }, '0.0.0.0/24': { hosts: 1, collapsed_in_file: null } } })).toEqual([
      { id: '0.0.0.0/24', label: '0.0.0.0/24', count: 1, fixed: null },
      { id: '10.0.1.0/24', label: '10.0.1.0/24', count: 2, fixed: null }
    ])
    expect(
      groupsFromStats({ groups: { 'tier2/workstation': { label: 'Tier 2 workstations', members: 5, collapsed_in_file: true } } })
    ).toEqual([{ id: 'tier2/workstation', label: 'Tier 2 workstations', count: 5, fixed: true }])
    expect(groupsFromStats({})).toEqual([])
  })
})
