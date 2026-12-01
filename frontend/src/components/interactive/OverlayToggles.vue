<!--
  VULNEX -Universal Security Visualization Library-

  File: OverlayToggles.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Module overlays for an interactive picture [IV3.2-IV3.7]: STRIDE letters,
  kill chain coverage, matrix states, vuln tree impact, critical nodes, inversions, cycles,
  MAESTRO cross-layer chains (whatever the model's views offer), the
  timeline's response metrics, and folding for attack trees. One overlay at
  a time; stateless like GraphToolbar (InteractiveSvg applies it).
-->
<template>
  <div v-if="overlays.length || metricChips.length || canFold" class="overlay-toggles">
    <div v-for="ov in overlays" :key="ov.name" class="overlay">
      <span class="ov-title">{{ ov.title }}</span>
      <template v-if="ov.keys.length">
        <button
          v-for="key in ov.keys"
          :key="key"
          class="key-chip"
          :class="{ on: isOn(ov.name, key) }"
          :title="KEY_TITLES[key] || key"
          :aria-pressed="isOn(ov.name, key)"
          @click="toggleKey(ov.name, key)"
        >
          {{ keyLabel(key) }}
        </button>
      </template>
      <button
        v-else
        class="key-chip"
        :class="{ on: active && active.name === ov.name }"
        :aria-pressed="!!(active && active.name === ov.name)"
        @click="$emit('overlay', active && active.name === ov.name ? null : ov.name, [])"
      >
        {{ active && active.name === ov.name ? 'On' : 'Off' }}
      </button>
    </div>

    <div v-if="metricChips.length" class="overlay">
      <span class="ov-title">Response</span>
      <span v-for="m in metricChips" :key="m.key" class="metric">{{ m.label }} <strong>{{ m.value }}</strong></span>
    </div>

    <div v-if="canFold" class="overlay">
      <span class="ov-title">Fold</span>
      <button v-for="d in [1, 2, 3]" :key="d" class="key-chip" @click="$emit('fold', d)">depth {{ d }}</button>
      <button class="key-chip" :disabled="!collapsedCount" @click="$emit('fold', null)">
        Expand all<span v-if="collapsedCount"> ({{ collapsedCount }})</span>
      </button>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  overlays: { type: Array, default: () => [] }, // controller.overlays()
  state: { type: Object, required: true }, // controller.state()
  metrics: { type: Object, default: null }, // model.views.metrics
  canFold: { type: Boolean, default: false }
})

const emit = defineEmits(['overlay', 'fold'])

const KEY_TITLES = {
  S: 'Spoofing',
  T: 'Tampering',
  R: 'Repudiation',
  I: 'Information disclosure',
  D: 'Denial of service',
  E: 'Elevation of privilege'
}

const METRIC_LABELS = {
  time_to_detect_min: 'Time to detect',
  time_to_contain_min: 'Time to contain',
  time_to_resolve_min: 'Time to resolve'
}

const active = computed(() => props.state.overlay)
const collapsedCount = computed(() => (props.state.collapsed || []).length)

const metricChips = computed(() =>
  Object.entries(props.metrics || {})
    .filter(([, v]) => typeof v === 'number')
    .map(([key, minutes]) => ({ key, label: METRIC_LABELS[key] || key, value: duration(minutes) }))
)

function duration(minutes) {
  const m = Math.round(minutes)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  if (h < 48) return `${h}h ${m % 60}m`
  return `${Math.floor(h / 24)}d ${h % 24}h`
}

function keyLabel(key) {
  return key.replace(/_/g, ' ')
}

function isOn(name, key) {
  return !!active.value && active.value.name === name && active.value.keys.includes(key)
}

function toggleKey(name, key) {
  const keys = new Set(active.value && active.value.name === name ? active.value.keys : [])
  if (keys.has(key)) keys.delete(key)
  else keys.add(key)
  emit('overlay', keys.size ? name : null, [...keys])
}
</script>

<style scoped>
.overlay-toggles {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem 1.2rem;
  padding: 0.35rem 1rem;
  background: #fafafa;
  border-bottom: 1px solid #e0e0e0;
  font-size: 0.8rem;
  color: #333;
}

.overlay {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.3rem;
}

.ov-title {
  color: #666;
}

.key-chip {
  padding: 0.1rem 0.5rem;
  border: 1px solid #ccc;
  border-radius: 999px;
  background: white;
  cursor: pointer;
  font-size: 0.76rem;
}

.key-chip.on {
  background: #2563eb;
  border-color: #2563eb;
  color: white;
}

.key-chip:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.metric {
  padding: 0.1rem 0.5rem;
  border-radius: 4px;
  background: #eef2f7;
}
</style>
