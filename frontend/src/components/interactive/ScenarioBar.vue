<!--
  VULNEX -Universal Security Visualization Library-

  File: ScenarioBar.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  What-if scenario summary [IV7.5, IV7.8]: what the scenario changes, and
  its effect before -> after (attack paths, source / target pairs still
  open, nodes reachable from the entry points), with the pairs it cuts off.
  Text only.
-->
<template>
  <div class="scenario-bar" role="status">
    <strong>What-if</strong>
    <span>{{ changes }}</span>
    <template v-if="summary">
      <span v-if="summary.pairs.total" class="metric" :class="{ better: summary.paths.after < summary.paths.before }">
        {{ model && model.views && model.views.attack_paths ? 'Attack paths' : 'Paths' }} {{ summary.paths.before }} →
        {{ summary.paths.after }}
      </span>
      <span v-if="summary.pairs.total" class="metric" :class="{ better: summary.pairs.after < summary.pairs.before }">
        Targets reachable {{ summary.pairs.before }} → {{ summary.pairs.after }} of {{ summary.pairs.total }}
      </span>
      <span v-if="summary.entries.length" class="metric" :class="{ better: summary.reachable.after < summary.reachable.before }">
        Reachable from entry points {{ summary.reachable.before }} → {{ summary.reachable.after }}
      </span>
      <span v-if="summary.threats.before" class="metric" :class="{ better: summary.threats.after < summary.threats.before }">
        Open threats {{ summary.threats.before }} → {{ summary.threats.after }}
      </span>
      <span v-if="strideText" class="stride">{{ strideText }}</span>
      <span v-if="summary.inversions.before" class="metric" :class="{ better: summary.inversions.after < summary.inversions.before }">
        Inversions {{ summary.inversions.before }} → {{ summary.inversions.after }}
      </span>
      <span
        v-if="summary.entries.length && summary.zones.before.length"
        class="metric"
        :class="{ better: summary.zones.after.length < summary.zones.before.length }"
      >
        Zones reachable {{ summary.zones.before.length }} → {{ summary.zones.after.length }}
      </span>
      <span v-if="lostZones" class="closed" :title="lostZones">No longer reached: {{ lostZones }}</span>
      <span v-if="summary.closed.length" class="closed" :title="closedText">Cut off: {{ closedText }}</span>
    </template>
    <button class="reset" title="Undo every what-if change" @click="$emit('reset')">Reset</button>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  state: { type: Object, required: true }, // controller state().whatIf
  model: { type: Object, default: null }
})
defineEmits(['reset'])

const summary = computed(() => props.state.summary)
const label = (id) => (props.model && props.model.nodes[id] && props.model.nodes[id].label) || id
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`

const changes = computed(() => {
  const parts = []
  if (props.state.removeNodes.length) parts.push(plural(props.state.removeNodes.length, 'element') + ' removed')
  if (props.state.alsoRemoved.length) parts.push(`${props.state.alsoRemoved.length} with them`)
  // Privilege gradients draw influences; elsewhere a connection is blocked
  const gradient = props.model && props.model.module === 'privilegegradient'
  if (props.state.removeEdges.length) {
    parts.push(plural(props.state.removeEdges.length, gradient ? 'influence' : 'connection') + (gradient ? ' removed' : ' blocked'))
  }
  if (props.state.mitigate.length) parts.push(plural(props.state.mitigate.length, 'threat') + ' mitigated')
  return parts.join(', ')
})

const groupLabel = (id) => (props.model && props.model.groups[id] && props.model.groups[id].label) || id
const lostZones = computed(() =>
  summary.value
    ? summary.value.zones.before
        .filter((z) => !summary.value.zones.after.includes(z))
        .map(groupLabel)
        .join(', ')
    : ''
)

// STRIDE letters whose count changed: "S 6→4 · R 12→11"
const strideText = computed(() =>
  summary.value
    ? Object.entries(summary.value.threats.byCategory)
        .filter(([, n]) => n.after !== n.before)
        .map(([letter, n]) => `${letter} ${n.before}→${n.after}`)
        .join(' · ')
    : ''
)

const closedText = computed(() => (summary.value ? summary.value.closed.map(([s, t]) => `${label(s)} → ${label(t)}`).join(', ') : ''))
</script>

<style scoped>
.scenario-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem 0.8rem;
  padding: 0.35rem 0.6rem;
  border-bottom: 1px solid #fca5a5;
  background: #fef2f2;
  color: #7f1d1d;
  font-size: 0.8rem;
}

.metric {
  padding: 0.05rem 0.45rem;
  border-radius: 999px;
  background: #fee2e2;
}

.metric.better {
  background: #dcfce7;
  color: #14532d;
}

.closed {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 100%;
}

.reset {
  margin-left: auto;
  padding: 0.15rem 0.6rem;
  border: 1px solid #fca5a5;
  border-radius: 4px;
  background: #fff;
  color: #7f1d1d;
  cursor: pointer;
}
</style>
