<!--
  VULNEX -Universal Security Visualization Library-

  File: PathPicker.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Attack paths for an interactive attack graph [IV2.5]. Precomputed pairs
  come with the model (views.attack_paths, found by the library's own
  find_attack_paths); any other pair is asked of the API through the
  panel's pathProvider (/analyze/attack-paths). Paths are node ids as
  drawn; the summary adds up the CVSS scores along the way.
-->
<template>
  <div class="path-picker">
    <span class="label">{{ attackPaths ? 'Attack paths' : 'Paths' }}</span>
    <select v-model="source" aria-label="Path source">
      <option value="">From…</option>
      <option v-for="n in sourceOptions" :key="n.id" :value="n.id">{{ n.label }}</option>
    </select>
    <span>→</span>
    <select v-model="target" aria-label="Path target">
      <option value="">To…</option>
      <option v-for="n in targetOptions" :key="n.id" :value="n.id">{{ n.label }}</option>
    </select>
    <button class="tb-btn" :disabled="!source || !target || loading" @click="find">
      {{ loading ? 'Finding…' : 'Show' }}
    </button>
    <template v-if="paths.length">
      <button class="tb-btn" :disabled="index === 0" title="Previous path" @click="go(-1)">‹</button>
      <span class="summary">
        Path {{ index + 1 }}/{{ paths.length }} · {{ paths[index].length - 1 }} step{{ paths[index].length === 2 ? '' : 's' }}
        <template v-if="cvssSum !== null"> · CVSS sum {{ cvssSum.toFixed(1) }}</template>
      </span>
      <button class="tb-btn" :disabled="index === paths.length - 1" title="Next path" @click="go(1)">›</button>
    </template>
    <span v-else-if="searched && !loading" class="summary">No path</span>
    <span v-if="error" class="error">{{ error }}</span>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { pathPairs } from '../../interactive/usv_interactive.js'

const props = defineProps({
  model: { type: Object, required: true },
  pathProvider: { type: Function, default: null }, // (source, target) => Promise<string[][]>
  // In-browser search (the interaction core's findPaths): any pair, follows the what-if scenario
  localSearch: { type: Function, default: null }, // (source, target) => string[][]
  scenarioKey: { type: String, default: '' } // changes with the scenario: search again
})

const emit = defineEmits(['path'])

const source = ref('')
const target = ref('')
const paths = ref([])
const index = ref(0)
const loading = ref(false)
const searched = ref(false)
const error = ref(null)

const precomputed = computed(() => pathPairs(props.model.views))
const attackPaths = computed(() => !!props.model.views?.attack_paths)

function option(id) {
  return { id, label: props.model.nodes[id]?.label || id }
}

const allNodes = computed(() => Object.keys(props.model.nodes).map(option).sort((a, b) => a.label.localeCompare(b.label)))

// Without a search (in the browser or the API), only the precomputed pairs can be shown
const anyPair = computed(() => !!(props.localSearch || props.pathProvider))
const sourceOptions = computed(() =>
  anyPair.value ? allNodes.value : [...new Set(precomputed.value.map((p) => p.source))].map(option)
)
const targetOptions = computed(() =>
  anyPair.value
    ? allNodes.value
    : precomputed.value.filter((p) => !source.value || p.source === source.value).map((p) => option(p.target))
)

const cvssSum = computed(() => {
  const path = paths.value[index.value] || []
  const scores = path.map((id) => props.model.nodes[id]?.cvss).filter((c) => typeof c === 'number')
  return scores.length ? scores.reduce((a, b) => a + b, 0) : null
})

async function find() {
  error.value = null
  searched.value = true
  if (props.localSearch) {
    show(props.localSearch(source.value, target.value) || [])
    return
  }
  const known = precomputed.value.find((p) => p.source === source.value && p.target === target.value)
  if (known) {
    show(known.paths)
    return
  }
  if (!props.pathProvider) {
    show([])
    return
  }
  loading.value = true
  try {
    show(((await props.pathProvider(source.value, target.value)) || []).filter((p) => p.every((id) => id in props.model.nodes)))
  } catch (err) {
    error.value = err.response?.data?.detail || err.message || 'Could not find paths'
    show([])
  } finally {
    loading.value = false
  }
}

function show(found) {
  paths.value = found
  index.value = 0
  emit('path', found.length ? found[0] : null)
}

function go(step) {
  index.value = Math.min(paths.value.length - 1, Math.max(0, index.value + step))
  emit('path', paths.value[index.value])
}

// A what-if change: the same pair, searched again
watch(
  () => props.scenarioKey,
  () => {
    if (searched.value && source.value && target.value && props.localSearch) find()
  }
)

// A new picture starts over
watch(
  () => props.model,
  () => {
    source.value = ''
    target.value = ''
    paths.value = []
    searched.value = false
    error.value = null
  }
)

defineExpose({ clear: () => show([]) })
</script>

<style scoped>
.path-picker {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
  padding: 0.35rem 1rem;
  background: #fafafa;
  border-bottom: 1px solid #e0e0e0;
  font-size: 0.82rem;
  color: #333;
}

.label {
  color: #666;
}

select {
  max-width: 200px;
  padding: 0.2rem 0.35rem;
  border: 1px solid #ccc;
  border-radius: 4px;
  font-size: 0.8rem;
}

.tb-btn {
  padding: 0.2rem 0.55rem;
  border: 1px solid #ccc;
  border-radius: 4px;
  background: white;
  cursor: pointer;
  font-size: 0.8rem;
}

.tb-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.summary {
  color: #444;
}

.error {
  color: #b91c1c;
}
</style>
