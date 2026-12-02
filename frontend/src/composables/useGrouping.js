/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: useGrouping.js
 * Author: Simon Roses Femerling
 * Created: 2026-12-02
 * Last Modified: 2026-12-02
 * Version: 0.7.1
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Grouping state of a panel (attack graphs, privilege gradients): the
 * choices, the file's groups for the collapse picker (read with the
 * module's /analyze route as the file or "Group by" changes), the collapsed
 * group behind the selected card, and expanding it.
 */

import { ref, watch } from 'vue'
import { collapsedGroupOf, collapsedIds, emptyGrouping, expandGroup, groupingParams, groupsFromStats } from '../utils/grouping.js'

/**
 * @param {Object} options
 * @param {import('vue').Ref<string|null>} options.content - the configuration text
 * @param {import('vue').Ref<string>} options.fileFormat - toml, json or yaml
 * @param {import('vue').Ref<string|null>} options.svgText - the picture's SVG (SVG engine)
 * @param {Function} options.analyze - (content, fileFormat, params) => Promise<stats with groups>
 * @param {number} [options.delay=400] - ms to wait for typing to stop before reading the groups
 */
export function useGrouping ({ content, fileFormat, svgText, analyze, delay = 400 }) {
  const grouping = ref(emptyGrouping())
  const groups = ref([])
  const groupsLoading = ref(false)
  const expandable = ref(null)

  let timer = null
  let request = 0
  async function loadGroups () {
    const mine = ++request
    if (!content.value) {
      groups.value = []
      return
    }
    groupsLoading.value = true
    try {
      const params = {}
      if (grouping.value.groupBy.trim()) params.group_by = grouping.value.groupBy.trim()
      const stats = await analyze(content.value, fileFormat.value, params)
      if (mine === request) groups.value = groupsFromStats(stats)
    } catch {
      if (mine === request) groups.value = [] // an unreadable file shows its error on Generate
    } finally {
      if (mine === request) groupsLoading.value = false
    }
  }

  watch([content, () => grouping.value.groupBy], () => {
    clearTimeout(timer)
    timer = setTimeout(loadGroups, delay)
  })
  // A group picked before "Group by" changed may not exist any more
  watch(groups, (list) => {
    const ids = new Set(list.map((g) => g.id))
    const picked = grouping.value.picked.filter((id) => ids.has(id))
    if (picked.length !== grouping.value.picked.length) grouping.value = { ...grouping.value, picked }
  })
  watch(svgText, () => {
    expandable.value = null
  })

  function onSelect (selected) {
    expandable.value = collapsedGroupOf(selected, svgText.value, groups.value)
  }

  /** Expand one group; the caller redraws. */
  function expand (groupId) {
    grouping.value = expandGroup(grouping.value, groupId, collapsedIds(svgText.value, groups.value))
    expandable.value = null
  }

  function reset () {
    grouping.value = emptyGrouping()
    groups.value = []
    expandable.value = null
  }

  return {
    grouping,
    groups,
    groupsLoading,
    expandable,
    params: () => groupingParams(grouping.value),
    onSelect,
    expand,
    reset,
    loadGroups
  }
}
