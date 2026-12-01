<!--
  VULNEX -Universal Security Visualization Library-

  File: GraphToolbar.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Search and filters for an interactive picture [IV2.4]. Stateless: it shows
  the core's view state and emits what the user asks for; InteractiveSvg
  applies it. Filter dimensions come from the model's facets (kind,
  severity, group, and the module's own: zone, coverage, stride, ...).
-->
<template>
  <div class="graph-toolbar">
    <div class="row">
      <input
        ref="searchInput"
        class="search"
        type="search"
        :value="state.query"
        placeholder="Search nodes  ( / )"
        aria-label="Search nodes"
        @input="$emit('search', $event.target.value)"
        @keydown.enter.prevent="$emit('cycle', $event.shiftKey ? -1 : 1)"
        @keydown.esc.stop="$emit('search', '')"
      />
      <span v-if="state.matches" class="count" aria-live="polite">
        {{ state.matches.length }} match{{ state.matches.length === 1 ? '' : 'es' }}
        <template v-if="cursor >= 0 && state.matches.length"> · {{ cursor + 1 }}/{{ state.matches.length }}</template>
      </span>
      <button
        v-if="dimensions.length"
        class="tb-btn"
        :class="{ active: showFilters || activeFilterCount }"
        @click="showFilters = !showFilters"
      >
        Filters<span v-if="activeFilterCount"> ({{ activeFilterCount }})</span>
      </button>
      <button
        v-if="hasView"
        class="tb-btn"
        :class="{ active: open === 'view' || !!state.overlay || (state.collapsed || []).length }"
        title="Overlays, folding, metrics"
        @click="$emit('toggle', 'view')"
      >
        View ▾
      </button>
      <button
        v-if="hasPaths"
        class="tb-btn"
        :class="{ active: open === 'paths' || !!state.path }"
        title="Attack paths"
        @click="$emit('toggle', 'paths')"
      >
        Paths ▾
      </button>
      <span v-if="state.focus" class="mode-chip">
        Neighbours of {{ labelOf(state.focus) }} ({{ state.depth }} hop{{ state.depth > 1 ? 's' : '' }})
        <button class="chip-x" title="Clear" @click="$emit('neighbours', null)">×</button>
      </span>
      <span v-if="state.reach" class="mode-chip">
        {{ state.reach.direction === 'in' ? 'Can reach' : 'Reachable from' }} {{ labelOf(state.reach.id) }}:
        {{ Object.keys(state.reach.hops).length - 1 }} node{{ Object.keys(state.reach.hops).length === 2 ? '' : 's' }}
        <button class="chip-x" title="Clear" @click="$emit('reach', null)">×</button>
      </span>
      <span v-if="state.path" class="mode-chip">
        Path: {{ state.path.length - 1 }} step{{ state.path.length === 2 ? '' : 's' }}
        <button class="chip-x" title="Clear" @click="$emit('path', null)">×</button>
      </span>
      <button v-if="anyActive" class="tb-btn" @click="$emit('reset')">Clear</button>
    </div>

    <div v-if="showFilters" class="filters">
      <div v-for="dim in dimensions" :key="dim.name" class="dimension">
        <span class="dim-name">{{ dim.title }}</span>
        <button
          v-for="value in dim.values"
          :key="value.value"
          class="value-chip"
          :class="{ on: isOn(dim.name, value.value) }"
          :aria-pressed="isOn(dim.name, value.value)"
          @click="toggle(dim.name, value.value)"
        >
          {{ value.label }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue'
import { facetLabel } from '../../interactive/usv_interactive.js'

const props = defineProps({
  model: { type: Object, default: null },
  state: { type: Object, required: true }, // controller.state()
  cursor: { type: Number, default: -1 }, // index of the match Enter last moved to
  hasView: { type: Boolean, default: false }, // overlays / folding / metrics to open
  hasPaths: { type: Boolean, default: false },
  open: { type: String, default: null } // the panel open below the bar
})

const emit = defineEmits(['search', 'filter', 'cycle', 'neighbours', 'reach', 'path', 'reset', 'toggle'])

const showFilters = ref(false)
const searchInput = ref(null)

const TITLES = { kind: 'Kind', severity: 'Severity', group: 'Group' }

const dimensions = computed(() => {
  if (!props.model) return []
  return Object.entries(props.model.facets || {})
    .filter(([name, values]) => values.length > 1 || (props.state.filters[name] || []).length)
    .map(([name, values]) => ({
      name,
      title: TITLES[name] || name.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase()),
      values: values.map((value) => ({
        value,
        label: facetLabel(props.model, name, value)
      }))
    }))
})

const activeFilterCount = computed(() => Object.values(props.state.filters).reduce((n, v) => n + v.length, 0))
const anyActive = computed(
  () => props.state.query || activeFilterCount.value || props.state.focus || props.state.reach || props.state.path
)

function isOn(name, value) {
  return (props.state.filters[name] || []).includes(value)
}

function toggle(name, value) {
  const current = new Set(props.state.filters[name] || [])
  if (current.has(value)) current.delete(value)
  else current.add(value)
  emit('filter', name, [...current])
}

function labelOf(id) {
  return (props.model && props.model.nodes[id] && props.model.nodes[id].label) || id
}

function focusSearch() {
  if (searchInput.value) searchInput.value.focus()
}

defineExpose({ focusSearch })
</script>

<style scoped>
.graph-toolbar {
  flex: 1;
  min-width: 0;
  font-size: 0.82rem;
  color: #333;
}

.row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
}

.search {
  flex: 0 1 220px;
  padding: 0.3rem 0.55rem;
  border: 1px solid #ccc;
  border-radius: 4px;
  font-size: 0.82rem;
}

.count {
  color: #666;
}

.tb-btn {
  padding: 0.25rem 0.6rem;
  border: 1px solid #ccc;
  border-radius: 4px;
  background: white;
  cursor: pointer;
  font-size: 0.8rem;
}

.tb-btn.active {
  border-color: #2563eb;
  color: #1d4ed8;
}

.mode-chip {
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
  background: #dbeafe;
  color: #1e3a8a;
}

.chip-x {
  border: none;
  background: transparent;
  cursor: pointer;
  color: inherit;
  font-size: 0.95rem;
  line-height: 1;
}

.filters {
  margin-top: 0.4rem;
  display: flex;
  flex-direction: column;
  gap: 0.3rem;
}

.dimension {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.3rem;
}

.dim-name {
  min-width: 70px;
  color: #666;
}

.value-chip {
  padding: 0.1rem 0.5rem;
  border: 1px solid #ccc;
  border-radius: 999px;
  background: white;
  cursor: pointer;
  font-size: 0.76rem;
}

.value-chip.on {
  background: #2563eb;
  border-color: #2563eb;
  color: white;
}
</style>
