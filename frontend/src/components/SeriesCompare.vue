<!--
  VULNEX -Universal Security Visualization Library-

  File: SeriesCompare.vue
  Author: Simon Roses Femerling
  Created: 2026-12-02
  Last Modified: 2026-12-02
  Version: 0.7.1
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->

<!--
  File Compare, series: versions in order (oldest first), compared step by
  step (1 -> 2, 2 -> 3, ...) with the net change first -> last
  (POST /diff/series). A step can be opened as a two-file comparison, with
  its drift picture for attack graphs and privilege gradients:
  emits open-pair({oldFile, newFile}).
-->
<template>
  <div class="series-compare">
    <div
      class="upload-area small"
      :class="{ dragover: isDragging }"
      @dragover.prevent="isDragging = true"
      @dragleave.prevent="isDragging = false"
      @drop.prevent="handleDrop"
      @click="fileInput.click()"
    >
      <input ref="fileInput" type="file" multiple :accept="ACCEPT" hidden @change="handleSelect" />
      <p>Drop the versions here or click to add them (2 to {{ MAX_FILES }}, oldest first)</p>
    </div>

    <ol v-if="files.length" class="series-list">
      <li v-for="(file, i) in files" :key="file.key">
        <span class="version">v{{ i + 1 }}</span>
        <span class="name">{{ file.file.name }}</span>
        <button type="button" class="btn btn-small" :disabled="i === 0" title="Move up" @click="move(i, -1)">↑</button>
        <button type="button" class="btn btn-small" :disabled="i === files.length - 1" title="Move down" @click="move(i, 1)">↓</button>
        <button type="button" class="btn btn-small" title="Remove" @click="remove(i)">✕</button>
      </li>
    </ol>
    <p v-if="files.length" class="muted">Files are compared in this order; they were sorted by name when added.</p>

    <div class="actions">
      <button class="btn btn-primary" :disabled="files.length < 2 || loading" @click="compare">
        <span v-if="loading" class="spinner"></span>
        {{ loading ? 'Comparing...' : `Compare ${files.length || ''} Versions` }}
      </button>
      <button v-if="files.length" class="btn btn-secondary" :disabled="loading" @click="clear">Clear</button>
    </div>

    <div v-if="error" class="error-message">
      <span class="error-icon">&#x26A0;</span>
      {{ error }}
    </div>

    <div v-if="result" class="series-result">
      <h3>{{ result.sources.length }} versions, {{ result.steps.length }} step{{ result.steps.length === 1 ? '' : 's' }}</h3>
      <table>
        <thead>
          <tr>
            <th>Step</th>
            <th>From → to</th>
            <th class="num">Added</th>
            <th class="num">Removed</th>
            <th class="num">Modified</th>
            <th class="num">Total</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <template v-for="(step, i) in result.steps" :key="i">
            <tr :class="{ quiet: !step.has_changes }">
              <td>v{{ i + 1 }} → v{{ i + 2 }}</td>
              <td class="names">{{ step.old_source }} → {{ step.new_source }}</td>
              <td class="num added">+{{ step.summary.added }}</td>
              <td class="num removed">-{{ step.summary.removed }}</td>
              <td class="num modified">~{{ step.summary.modified }}</td>
              <td class="num">{{ step.summary.total }}</td>
              <td class="row-actions">
                <button v-if="step.changes.length" type="button" class="btn btn-small" @click="toggle(i)">
                  {{ open.has(i) ? 'Hide' : 'Changes' }}
                </button>
                <button type="button" class="btn btn-small" @click="openPair(i, i + 1)">Open</button>
              </td>
            </tr>
            <tr v-if="open.has(i)" class="details">
              <td colspan="7">
                <ul>
                  <li v-for="(change, j) in step.changes" :key="j" :class="change.change_type">
                    <span class="sign">{{ SIGNS[change.change_type] }}</span>
                    <code>{{ change.path }}</code>
                  </li>
                </ul>
              </td>
            </tr>
          </template>
          <tr class="net">
            <td>Net</td>
            <td class="names">{{ result.overall.old_source }} → {{ result.overall.new_source }}</td>
            <td class="num added">+{{ result.overall.summary.added }}</td>
            <td class="num removed">-{{ result.overall.summary.removed }}</td>
            <td class="num modified">~{{ result.overall.summary.modified }}</td>
            <td class="num">{{ result.overall.summary.total }}</td>
            <td class="row-actions">
              <button type="button" class="btn btn-small" @click="openPair(0, result.sources.length - 1)">Open</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p class="muted">
        The net change compares the first and last versions: something added in one step and removed in a later one
        shows in the steps only. <strong>Open</strong> compares that pair as two files (with the drift picture for attack
        graphs and privilege gradients).
      </p>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { compareSeries } from '../services/api.js'

const emit = defineEmits(['open-pair'])

const MAX_FILES = 20
const ACCEPT = '.toml,.tml,.json,.yaml,.yml'
const SIGNS = { added: '+', removed: '-', modified: '~' }

const files = ref([]) // [{key, file}]
const fileInput = ref(null)
const isDragging = ref(false)
const loading = ref(false)
const error = ref(null)
const result = ref(null)
const open = ref(new Set())
// The files of the last comparison, so Open uses what was compared even after the list changes
let compared = []
let nextKey = 0

function add (list) {
  const incoming = [...list].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }))
  const room = MAX_FILES - files.value.length
  if (incoming.length > room) error.value = `A series has at most ${MAX_FILES} files; ${incoming.length - room} not added`
  else error.value = null
  files.value = [...files.value, ...incoming.slice(0, Math.max(0, room)).map((file) => ({ key: nextKey++, file }))]
  result.value = null
}

function handleSelect (event) {
  add(event.target.files)
  event.target.value = '' // the same file can be added again
}

function handleDrop (event) {
  isDragging.value = false
  add(event.dataTransfer.files)
}

function move (i, delta) {
  const list = [...files.value]
  ;[list[i], list[i + delta]] = [list[i + delta], list[i]]
  files.value = list
  result.value = null
}

function remove (i) {
  files.value = files.value.filter((_, k) => k !== i)
  result.value = null
}

function clear () {
  files.value = []
  result.value = null
  error.value = null
}

function toggle (i) {
  const next = new Set(open.value)
  next.has(i) ? next.delete(i) : next.add(i)
  open.value = next
}

async function compare () {
  loading.value = true
  error.value = null
  result.value = null
  open.value = new Set()
  try {
    compared = files.value.map((f) => f.file)
    result.value = await compareSeries(compared)
  } catch (err) {
    error.value = err.response?.data?.detail || err.message || 'Failed to compare the series'
  } finally {
    loading.value = false
  }
}

function openPair (from, to) {
  emit('open-pair', { oldFile: compared[from], newFile: compared[to] })
}

defineExpose({ clear })
</script>

<style scoped>
.series-list {
  margin: 0.75rem 0;
  padding: 0;
  list-style: none;
}

.series-list li {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.35rem 0.5rem;
  border-bottom: 1px solid var(--border-color);
}

.series-list .version {
  min-width: 2.5rem;
  color: var(--text-secondary);
  font-size: 0.85rem;
}

.series-list .name {
  flex: 1;
  font-family: var(--font-mono, monospace);
  font-size: 0.85rem;
  overflow-wrap: anywhere;
}

.series-result {
  margin-top: 1.5rem;
}

.series-result h3 {
  margin: 0 0 0.75rem;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}

th,
td {
  padding: 0.45rem 0.6rem;
  border-bottom: 1px solid var(--border-color);
  text-align: left;
  vertical-align: top;
}

th {
  color: var(--text-secondary);
  font-weight: 500;
}

.num {
  text-align: right;
  white-space: nowrap;
}

.names {
  overflow-wrap: anywhere;
}

.added {
  color: #34d399;
}

.removed {
  color: #f87171;
}

.modified {
  color: #fbbf24;
}

tr.quiet td {
  color: var(--text-secondary);
}

tr.net td {
  font-weight: 600;
  border-top: 2px solid var(--border-color);
}

.row-actions {
  white-space: nowrap;
  text-align: right;
}

.row-actions .btn + .btn {
  margin-left: 0.35rem;
}

tr.details ul {
  margin: 0;
  padding-left: 0.5rem;
  list-style: none;
}

tr.details li {
  padding: 0.1rem 0;
}

tr.details .sign {
  display: inline-block;
  width: 1rem;
  font-weight: 700;
}

tr.details li.added .sign {
  color: #34d399;
}

tr.details li.removed .sign {
  color: #f87171;
}

tr.details li.modified .sign {
  color: #fbbf24;
}

.muted {
  color: var(--text-secondary);
  font-size: 0.85rem;
}
</style>
