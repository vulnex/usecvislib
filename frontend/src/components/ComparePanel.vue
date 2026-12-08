<!--
  VULNEX -Universal Security Visualization Library-

  File: ComparePanel.vue
  Author: Simon Roses Femerling
  Created: 2025-12-25
  Last Modified: 2025-12-25
  Version: 0.3.1
  License: Apache-2.0
  Copyright (c) 2025 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<template>
  <div class="panel">
    <div class="panel-header">
      <h2>Compare Configurations</h2>
      <p>Compare two configuration files, or a series of versions, to see what changed.</p>
    </div>

    <div class="panel-body">
      <div class="compare-mode" role="tablist" aria-label="Compare">
        <button
          type="button"
          role="tab"
          :aria-selected="compareMode === 'pair'"
          :class="['mode-btn', { active: compareMode === 'pair' }]"
          @click="compareMode = 'pair'"
        >
          Two versions
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="compareMode === 'series'"
          :class="['mode-btn', { active: compareMode === 'series' }]"
          @click="compareMode = 'series'"
        >
          Series
        </button>
      </div>

      <!-- Series: N versions in order; v-show keeps its list across a switch -->
      <SeriesCompare v-show="compareMode === 'series'" ref="series" @open-pair="openPair" />

      <template v-if="compareMode === 'pair'">
      <div class="form-section">
        <div class="compare-uploads">
          <!-- Old file upload -->
          <div class="upload-column">
            <h3>Original File</h3>
            <div
              v-if="!oldContent"
              class="upload-area small"
              :class="{ dragover: isDraggingOld }"
              @dragover.prevent="isDraggingOld = true"
              @dragleave="isDraggingOld = false"
              @drop.prevent="handleDropOld"
            >
              <input
                type="file"
                ref="oldFileInput"
                accept=".tml,.toml,.json,.yaml,.yml"
                @change="handleOldFileSelect"
                class="file-input"
              />
              <div class="upload-content" @click="$refs.oldFileInput.click()">
                <span class="upload-icon">&#x1F4C4;</span>
                <p>Drop original file here</p>
              </div>
            </div>
            <div v-else class="file-loaded">
              <span class="file-icon">&#x1F4C4;</span>
              <span class="file-name">{{ oldFileName }}</span>
              <button class="btn-remove" @click="clearOldFile">&#x2715;</button>
            </div>
          </div>

          <!-- Arrow -->
          <div class="compare-arrow">
            <span>&#x27A1;</span>
          </div>

          <!-- New file upload -->
          <div class="upload-column">
            <h3>Modified File</h3>
            <div
              v-if="!newContent"
              class="upload-area small"
              :class="{ dragover: isDraggingNew }"
              @dragover.prevent="isDraggingNew = true"
              @dragleave="isDraggingNew = false"
              @drop.prevent="handleDropNew"
            >
              <input
                type="file"
                ref="newFileInput"
                accept=".tml,.toml,.json,.yaml,.yml"
                @change="handleNewFileSelect"
                class="file-input"
              />
              <div class="upload-content" @click="$refs.newFileInput.click()">
                <span class="upload-icon">&#x1F4C4;</span>
                <p>Drop modified file here</p>
              </div>
            </div>
            <div v-else class="file-loaded">
              <span class="file-icon">&#x1F4C4;</span>
              <span class="file-name">{{ newFileName }}</span>
              <button class="btn-remove" @click="clearNewFile">&#x2715;</button>
            </div>
          </div>
        </div>

        <div class="options-row">
          <div class="option-group checkbox-group">
            <label>
              <input type="checkbox" v-model="generateReport" />
              Generate Markdown Report
            </label>
          </div>
        </div>

        <div class="actions">
          <button
            class="btn btn-primary"
            @click="compareConfigs"
            :disabled="!canCompare || loading"
          >
            <span v-if="loading" class="spinner"></span>
            {{ loading ? 'Comparing...' : 'Compare Files' }}
          </button>
        </div>
      </div>

      <div v-if="error" class="error-message">
        <span class="error-icon">&#x26A0;</span>
        {{ error }}
      </div>

      <!-- Drift picture: the changes drawn, interactive [IV7.2] -->
      <div v-if="driftMode && diffResult && diffResult.has_changes" class="drift-section">
        <div class="drift-header">
          <h3>Drift picture</h3>
          <label class="drift-option">
            <input v-model="onlyChanges" type="checkbox" @change="loadDrift" />
            Only changes and their neighbours
          </label>
        </div>
        <div v-if="driftMode === 'control_flow'" class="drift-option-row">
          <label for="drift-cf-view">View</label>
          <select id="drift-cf-view" v-model="cfView" @change="loadDrift">
            <option value="function">Function (blocks)</option>
            <option value="callgraph">Call graph</option>
          </select>
        </div>
        <GroupingControls
          v-else
          v-model="grouping"
          :groups="groups"
          :loading="groupsLoading"
          :expandable="expandable"
          :keep-option="driftMode === 'privilege_gradient'"
          id-prefix="drift-grouping"
          @expand="expandAndRedraw"
        />
        <div class="drift-actions">
          <button type="button" class="btn btn-small" :disabled="driftLoading" @click="loadDrift">Redraw</button>
        </div>
        <p v-if="driftError" class="error-message">{{ driftError }}</p>
        <p v-else-if="driftLoading" class="drift-loading">Drawing the drift picture…</p>
        <InteractiveSvg
          v-if="drift"
          :svg-text="drift.svg"
          :model="drift.model"
          :export-html="exportDrift"
          :reportable="false"
          :focus-ref="driftFocus"
          @select="onSelect"
        />
        <DriftInversions
          v-if="drift && hasInversions"
          :inversions="drift.inversions"
          :model="drift.model"
          @select="(r) => (driftFocus = r)"
        />
      </div>

      <!-- Diff Results -->
      <div v-if="diffResult" class="diff-section">
        <!-- Summary -->
        <div class="diff-summary">
          <h3>
            {{ diffResult.has_changes ? 'Changes Detected' : 'No Changes' }}
          </h3>
          <div v-if="diffResult.has_changes" class="summary-stats">
            <span class="stat added">+{{ diffResult.summary.added }} added</span>
            <span class="stat removed">-{{ diffResult.summary.removed }} removed</span>
            <span class="stat modified">~{{ diffResult.summary.modified }} modified</span>
            <span class="stat total">{{ diffResult.summary.total }} total changes</span>
          </div>
        </div>

        <!-- Changes list -->
        <div v-if="diffResult.has_changes" class="changes-list">
          <h4>Changes</h4>

          <!-- Additions -->
          <div v-if="addedChanges.length > 0" class="change-group">
            <h5 class="change-type added">Added ({{ addedChanges.length }})</h5>
            <div v-for="(change, index) in addedChanges" :key="'added-' + index" class="change-item added">
              <span class="change-icon">+</span>
              <span class="change-path">{{ change.path }}</span>
              <span class="change-value" v-if="change.new_value">{{ formatValue(change.new_value) }}</span>
            </div>
          </div>

          <!-- Removals -->
          <div v-if="removedChanges.length > 0" class="change-group">
            <h5 class="change-type removed">Removed ({{ removedChanges.length }})</h5>
            <div v-for="(change, index) in removedChanges" :key="'removed-' + index" class="change-item removed">
              <span class="change-icon">-</span>
              <span class="change-path">{{ change.path }}</span>
              <span class="change-value" v-if="change.old_value">{{ formatValue(change.old_value) }}</span>
            </div>
          </div>

          <!-- Modifications -->
          <div v-if="modifiedChanges.length > 0" class="change-group">
            <h5 class="change-type modified">Modified ({{ modifiedChanges.length }})</h5>
            <div v-for="(change, index) in modifiedChanges" :key="'modified-' + index" class="change-item modified">
              <span class="change-icon">~</span>
              <span class="change-path">{{ change.path }}</span>
              <div class="change-values">
                <span class="old-value">{{ formatValue(change.old_value) }}</span>
                <span class="arrow">&#x2192;</span>
                <span class="new-value">{{ formatValue(change.new_value) }}</span>
              </div>
            </div>
          </div>
        </div>

        <!-- Markdown report -->
        <div v-if="diffResult.report" class="report-section">
          <div class="report-header">
            <h4>Markdown Report</h4>
            <button class="btn btn-small" @click="downloadReport">Download Report</button>
          </div>
          <pre class="report-content">{{ diffResult.report }}</pre>
        </div>
      </div>
      </template>
    </div>
  </div>
</template>

<script setup>
import { ref, inject, watch, computed } from 'vue'
import {
  compareContents,
  downloadTextFile,
  analyzeAttackGraphFromContent,
  analyzePrivilegeGradientFromContent,
  exportDriftHtmlFromContent,
  getTimestamp,
  interactiveDriftFromContent
} from '../services/api.js'
import { detectTemplateType, TemplateType } from '../utils/template-detector.js'
import InteractiveSvg from './InteractiveSvg.vue'
import SeriesCompare from './SeriesCompare.vue'
import GroupingControls from './interactive/GroupingControls.vue'
import DriftInversions from './interactive/DriftInversions.vue'
import { useGrouping } from '../composables/useGrouping.js'

// Watch for clean trigger from parent
const cleanTrigger = inject('cleanTrigger')
watch(cleanTrigger, () => {
  resetPanel()
})

// State
const compareMode = ref('pair') // 'pair' (two versions) or 'series'
const series = ref(null)
const oldContent = ref(null)
const oldFileName = ref('')
const oldFormat = ref('toml')
const newContent = ref(null)
const newFileName = ref('')
const newFormat = ref('toml')
const generateReport = ref(true)
const loading = ref(false)
const error = ref(null)
const diffResult = ref(null)
const drift = ref(null)
const driftLoading = ref(false)
const driftError = ref(null)
const onlyChanges = ref(false)
// Control flow drift: the function view (entry function) or the call graph
const cfView = ref('function')
const isDraggingOld = ref(false)
const isDraggingNew = ref(false)
const oldFileInput = ref(null)
const newFileInput = ref(null)

// Computed
const canCompare = computed(() => {
  return oldContent.value && newContent.value
})

const addedChanges = computed(() => {
  if (!diffResult.value?.changes) return []
  return diffResult.value.changes.filter(c => c.change_type === 'added')
})

const removedChanges = computed(() => {
  if (!diffResult.value?.changes) return []
  return diffResult.value.changes.filter(c => c.change_type === 'removed')
})

const modifiedChanges = computed(() => {
  if (!diffResult.value?.changes) return []
  return diffResult.value.changes.filter(c => c.change_type === 'modified')
})

// Methods
function detectFormat(filename) {
  if (filename.endsWith('.json')) return 'json'
  if (filename.endsWith('.yaml') || filename.endsWith('.yml')) return 'yaml'
  return 'toml'
}

function formatValue(value) {
  if (value === null || value === undefined) return 'null'
  if (typeof value === 'object') {
    return JSON.stringify(value, null, 2).substring(0, 100)
  }
  return String(value).substring(0, 100)
}

async function loadFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = (e) => resolve(e.target.result)
    reader.onerror = () => reject(new Error('Failed to read file'))
    reader.readAsText(file)
  })
}

async function handleOldFileSelect(event) {
  const files = event.target.files
  if (files.length > 0) {
    try {
      oldContent.value = await loadFile(files[0])
      oldFileName.value = files[0].name
      oldFormat.value = detectFormat(files[0].name)
      error.value = null
      diffResult.value = null
    } catch (err) {
      error.value = 'Failed to read original file'
    }
  }
}

async function handleNewFileSelect(event) {
  const files = event.target.files
  if (files.length > 0) {
    try {
      newContent.value = await loadFile(files[0])
      newFileName.value = files[0].name
      newFormat.value = detectFormat(files[0].name)
      error.value = null
      diffResult.value = null
    } catch (err) {
      error.value = 'Failed to read modified file'
    }
  }
}

async function handleDropOld(event) {
  isDraggingOld.value = false
  const files = event.dataTransfer.files
  if (files.length > 0) {
    try {
      oldContent.value = await loadFile(files[0])
      oldFileName.value = files[0].name
      oldFormat.value = detectFormat(files[0].name)
      error.value = null
      diffResult.value = null
    } catch (err) {
      error.value = 'Failed to read original file'
    }
  }
}

async function handleDropNew(event) {
  isDraggingNew.value = false
  const files = event.dataTransfer.files
  if (files.length > 0) {
    try {
      newContent.value = await loadFile(files[0])
      newFileName.value = files[0].name
      newFormat.value = detectFormat(files[0].name)
      error.value = null
      diffResult.value = null
    } catch (err) {
      error.value = 'Failed to read modified file'
    }
  }
}

function clearOldFile() {
  oldContent.value = null
  oldFileName.value = ''
  oldFormat.value = 'toml'
  diffResult.value = null
  if (oldFileInput.value) {
    oldFileInput.value.value = ''
  }
}

function clearNewFile() {
  newContent.value = null
  newFileName.value = ''
  newFormat.value = 'toml'
  diffResult.value = null
  if (newFileInput.value) {
    newFileInput.value.value = ''
  }
}

// A series step opened as two versions: load both and compare (with the drift picture where there is one)
async function openPair({ oldFile, newFile }) {
  try {
    const [oldText, newText] = await Promise.all([loadFile(oldFile), loadFile(newFile)])
    oldContent.value = oldText
    oldFileName.value = oldFile.name
    oldFormat.value = detectFormat(oldFile.name)
    newContent.value = newText
    newFileName.value = newFile.name
    newFormat.value = detectFormat(newFile.name)
    compareMode.value = 'pair'
    await compareConfigs()
  } catch (err) {
    error.value = err.message || 'Failed to read the files'
  }
}

function resetPanel() {
  oldContent.value = null
  oldFileName.value = ''
  oldFormat.value = 'toml'
  newContent.value = null
  newFileName.value = ''
  newFormat.value = 'toml'
  generateReport.value = true
  loading.value = false
  error.value = null
  diffResult.value = null
  drift.value = null
  driftFocus.value = null
  resetGrouping()
  cfView.value = 'function'
  compareMode.value = 'pair'
  if (series.value) series.value.clear()
}

// The drift picture exists for attack graphs, privilege gradients and control flow graphs
const DRIFT_MODES = {
  [TemplateType.ATTACK_GRAPH]: 'attack_graph',
  [TemplateType.PRIVILEGE_GRADIENT]: 'privilege_gradient',
  [TemplateType.CONTROL_FLOW]: 'control_flow'
}
const driftMode = computed(() => {
  if (!oldContent.value) return null
  return DRIFT_MODES[detectTemplateType(oldContent.value, oldFormat.value).type] || null
})

// Grouping of the drift picture: the groups of the new version
const driftSvg = computed(() => (drift.value ? drift.value.svg : null))
const {
  grouping, groups, groupsLoading, expandable, params: groupingParams, onSelect, expand, reset: resetGrouping
} = useGrouping({
  content: newContent,
  fileFormat: newFormat,
  svgText: driftSvg,
  analyze: (content, configFormat, params) =>
    driftMode.value === 'privilege_gradient'
      ? analyzePrivilegeGradientFromContent(content, configFormat, params)
      : driftMode.value === 'attack_graph'
        ? analyzeAttackGraphFromContent(content, configFormat, params)
        : Promise.resolve({})
})
const driftFocus = ref(null)
const hasInversions = computed(() => {
  const inv = drift.value && drift.value.inversions
  return !!inv && ['new', 'fixed', 'changed'].some((k) => (inv[k] || []).length)
})

function expandAndRedraw(groupId) {
  expand(groupId)
  loadDrift()
}

function driftParams() {
  const base = { mode: driftMode.value, show_unchanged: !onlyChanges.value }
  return driftMode.value === 'control_flow' ? { ...base, view: cfView.value } : { ...base, ...groupingParams() }
}

async function loadDrift() {
  if (!driftMode.value) return
  driftLoading.value = true
  driftError.value = null
  try {
    drift.value = await interactiveDriftFromContent(oldContent.value, newContent.value, oldFormat.value, driftParams())
  } catch (err) {
    drift.value = null
    driftError.value = err.response?.data?.detail || err.message || 'Failed to draw the drift picture'
  } finally {
    driftLoading.value = false
  }
}

function exportDrift(details = 'full') {
  return exportDriftHtmlFromContent(oldContent.value, newContent.value, oldFormat.value, driftParams(), details)
}

async function compareConfigs() {
  if (!canCompare.value) return

  loading.value = true
  error.value = null
  diffResult.value = null

  try {
    // Use the format of the original file
    diffResult.value = await compareContents(
      oldContent.value,
      newContent.value,
      oldFormat.value,
      [],
      generateReport.value
    )
    drift.value = null
    if (diffResult.value.has_changes && driftMode.value) loadDrift()
  } catch (err) {
    error.value = err.response?.data?.detail || err.message || 'Failed to compare files'
  } finally {
    loading.value = false
  }
}

function downloadReport() {
  if (diffResult.value?.report) {
    downloadTextFile(diffResult.value.report, `diff_report_${getTimestamp()}.md`)
  }
}
</script>

<style scoped>
.compare-uploads {
  display: flex;
  gap: 1rem;
  align-items: flex-start;
  margin-bottom: 1.5rem;
}

.upload-column {
  flex: 1;
}

.upload-column h3 {
  margin: 0 0 0.75rem 0;
  font-size: 0.9rem;
  color: var(--text-secondary);
}

.upload-area.small {
  min-height: 100px;
  padding: 1rem;
}

.upload-area.small .upload-icon {
  font-size: 1.5rem;
}

.upload-area.small p {
  font-size: 0.85rem;
  margin: 0.5rem 0 0 0;
}

.compare-arrow {
  display: flex;
  align-items: center;
  justify-content: center;
  padding-top: 2rem;
  font-size: 1.5rem;
  color: var(--text-tertiary);
}

.file-loaded {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 1rem;
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: 8px;
}

.file-loaded .file-icon {
  font-size: 1.25rem;
}

.file-loaded .file-name {
  flex: 1;
  font-family: monospace;
  font-size: 0.85rem;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.btn-remove {
  background: none;
  border: none;
  color: var(--text-tertiary);
  cursor: pointer;
  padding: 0.25rem;
  font-size: 0.9rem;
}

.btn-remove:hover {
  color: var(--error-color);
}

.checkbox-group label {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  cursor: pointer;
}

.diff-section {
  margin-top: 1.5rem;
  border: 1px solid var(--border-color);
  border-radius: 8px;
  overflow: hidden;
}

.diff-summary {
  padding: 1rem;
  background: var(--bg-secondary);
  border-bottom: 1px solid var(--border-color);
}

.diff-summary h3 {
  margin: 0 0 0.5rem 0;
}

.summary-stats {
  display: flex;
  gap: 1rem;
  flex-wrap: wrap;
}

.summary-stats .stat {
  font-size: 0.85rem;
  padding: 0.25rem 0.5rem;
  border-radius: 4px;
}

.summary-stats .stat.added {
  background: rgba(var(--success-rgb), 0.1);
  color: var(--success-color);
}

.summary-stats .stat.removed {
  background: rgba(var(--error-rgb), 0.1);
  color: var(--error-color);
}

.summary-stats .stat.modified {
  background: rgba(var(--warning-rgb), 0.1);
  color: var(--warning-color);
}

.summary-stats .stat.total {
  background: var(--bg-tertiary);
  color: var(--text-secondary);
}

.changes-list {
  padding: 1rem;
}

.changes-list h4 {
  margin: 0 0 1rem 0;
}

.change-group {
  margin-bottom: 1.5rem;
}

.change-group:last-child {
  margin-bottom: 0;
}

.change-type {
  margin: 0 0 0.5rem 0;
  font-size: 0.85rem;
  font-weight: 600;
}

.change-type.added {
  color: var(--success-color);
}

.change-type.removed {
  color: var(--error-color);
}

.change-type.modified {
  color: var(--warning-color);
}

.change-item {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  padding: 0.5rem;
  margin-bottom: 0.25rem;
  border-radius: 4px;
  font-family: monospace;
  font-size: 0.85rem;
}

.change-item.added {
  background: rgba(var(--success-rgb), 0.05);
}

.change-item.removed {
  background: rgba(var(--error-rgb), 0.05);
}

.change-item.modified {
  background: rgba(var(--warning-rgb), 0.05);
}

.change-icon {
  font-weight: bold;
  width: 1rem;
  text-align: center;
}

.change-item.added .change-icon {
  color: var(--success-color);
}

.change-item.removed .change-icon {
  color: var(--error-color);
}

.change-item.modified .change-icon {
  color: var(--warning-color);
}

.change-path {
  font-weight: 500;
  color: var(--text-primary);
}

.change-value {
  color: var(--text-secondary);
  margin-left: auto;
  max-width: 200px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.change-values {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin-left: auto;
  font-size: 0.8rem;
}

.old-value {
  color: var(--error-color);
  text-decoration: line-through;
}

.new-value {
  color: var(--success-color);
}

.arrow {
  color: var(--text-tertiary);
}

.report-section {
  border-top: 1px solid var(--border-color);
}

.report-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0.75rem 1rem;
  background: var(--bg-secondary);
  border-bottom: 1px solid var(--border-color);
}

.report-header h4 {
  margin: 0;
  font-size: 0.9rem;
}

.report-content {
  margin: 0;
  padding: 1rem;
  background: var(--bg-tertiary);
  font-family: monospace;
  font-size: 0.8rem;
  overflow-x: auto;
  max-height: 300px;
  overflow-y: auto;
  white-space: pre-wrap;
}
.drift-section {
  margin-bottom: 1.5rem;
}

.drift-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 0.5rem;
}

.drift-header h3 {
  margin: 0;
}

.drift-option-row {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0.5rem 0;
  font-size: 0.85rem;
  color: var(--text-secondary);
}

.drift-option {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.85rem;
  color: var(--text-secondary);
}

.compare-mode {
  display: inline-flex;
  gap: 0.25rem;
  padding: 0.25rem;
  margin-bottom: 1.25rem;
  border: 1px solid var(--border-color);
  border-radius: var(--border-radius);
  background: var(--bg-secondary);
}

.mode-btn {
  padding: 0.45rem 1rem;
  border: none;
  border-radius: calc(var(--border-radius) - 2px);
  background: transparent;
  color: var(--text-secondary);
  font: inherit;
  cursor: pointer;
}

.mode-btn.active {
  background: var(--primary);
  color: #fff;
}

.drift-actions {
  margin-bottom: 0.75rem;
}

.drift-loading {
  color: var(--text-secondary);
}
</style>
