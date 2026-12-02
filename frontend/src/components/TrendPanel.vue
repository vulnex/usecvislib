<!--
  VULNEX -Universal Security Visualization Library-

  File: TrendPanel.vue
  Author: Simon Roses Femerling
  Created: 2026-12-02
  Last Modified: 2026-12-02
  Version: 0.7.1
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->

<!--
  Trend chart: how metrics evolve across snapshots, one panel
  per metric on a shared time axis (Matplotlib; png, svg, pdf; tr_* presets).
-->
<template>
  <div class="panel">
    <div class="panel-header">
      <h2>Trend Chart</h2>
      <p>Upload a configuration file (TOML, JSON, or YAML) with metrics over time: hosts, findings by severity, exploitable paths...</p>
    </div>

    <div class="panel-body">
      <div class="form-section">
        <div
          v-if="!editorContent"
          class="upload-area"
          :class="{ dragover: isDragging }"
          @dragover.prevent="isDragging = true"
          @dragleave="isDragging = false"
          @drop.prevent="handleDrop"
        >
          <input type="file" ref="fileInput" accept=".tml,.toml,.json,.yaml,.yml" @change="handleFileSelect" class="file-input" />
          <div class="upload-content" @click="$refs.fileInput.click()">
            <span class="upload-icon">&#x1F4C1;</span>
            <p>Drop config file here or click to browse</p>
            <span class="file-types">Supports: TOML, JSON, YAML</span>
          </div>
        </div>

        <ConfigEditor
          v-if="editorContent"
          v-model="editorContent"
          :fileName="fileName"
          title="Trend Chart Definition"
          validationType="trend"
          minHeight="250px"
          maxHeight="400px"
          @validation-change="handleValidationChange"
          @format-detected="handleFormatDetected"
          ref="configEditor"
        />

        <div v-if="editorContent" class="file-actions">
          <button class="btn btn-small btn-secondary" @click="changeFile">Change File</button>
          <button class="btn btn-small btn-secondary" @click="saveTemplate">Save Template</button>
        </div>

        <div v-if="templateMismatch" class="template-warning">
          <div class="warning-content">
            <span class="warning-icon">&#x26A0;</span>
            <div class="warning-text">
              <strong>Template type mismatch:</strong> This appears to be a <strong>{{ templateMismatch.detectedTypeName }}</strong> template.
              You're in the Trend panel.
              <span v-if="templateMismatch.suggestedPanel">Consider switching to <strong>{{ templateMismatch.suggestedPanel }}</strong>.</span>
            </div>
          </div>
          <button class="btn btn-small btn-warning-dismiss" @click="dismissMismatchWarning">Dismiss</button>
        </div>

        <div class="options-row">
          <div class="option-group">
            <label>Output Format</label>
            <select v-model="format">
              <option v-for="f in trendFormats" :key="f" :value="f">{{ f.toUpperCase() }}</option>
            </select>
          </div>
          <div class="option-group">
            <label>Style</label>
            <select v-model="style">
              <option v-for="s in availableStyles" :key="s" :value="s">{{ formatStyleName(s) }}</option>
            </select>
          </div>
        </div>

        <div class="actions">
          <button class="btn btn-primary" @click="generateVisualization" :disabled="!canGenerate || loading">
            <span v-if="loading" class="spinner"></span>
            {{ loading ? 'Generating...' : 'Generate Visualization' }}
          </button>
          <button class="btn btn-secondary" @click="analyzeTrend" :disabled="!canGenerate || loading">
            Analyze
          </button>
          <button class="btn btn-secondary" @click="validateTrend" :disabled="!canGenerate || loading">
            Validate
          </button>
        </div>
      </div>

      <div v-if="error" class="error-message">
        <span class="error-icon">&#x26A0;</span>
        {{ error }}
      </div>

      <div v-if="imageUrl || imageBlob" class="result-section">
        <div class="result-header">
          <h3>Generated Chart</h3>
          <button class="btn btn-small" @click="downloadImage">Download</button>
        </div>
        <div v-if="format === 'pdf'" class="pdf-notice">
          <div class="pdf-icon">&#x1F4C4;</div>
          <p>PDF generated successfully</p>
          <p class="pdf-hint">Click "Download" to save the PDF file</p>
        </div>
        <ZoomableImage v-else :src="imageUrl" alt="Trend Chart" />
      </div>

      <div v-if="stats" class="stats-section">
        <h3>Trend Statistics</h3>
        <div class="stats-grid">
          <div class="stat-item">
            <span class="stat-value">{{ stats.total_series }}</span>
            <span class="stat-label">Series</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.total_panels }}</span>
            <span class="stat-label">Panels</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.total_points }}</span>
            <span class="stat-label">Points</span>
          </div>
          <div class="stat-item">
            <span class="stat-value stat-small">{{ span || '—' }}</span>
            <span class="stat-label">Time Span</span>
          </div>
        </div>

        <div v-if="seriesRows.length" class="series-table">
          <h4>Series</h4>
          <table>
            <thead>
              <tr>
                <th>Series</th>
                <th>Panel</th>
                <th class="num">First</th>
                <th class="num">Last</th>
                <th class="num">Min</th>
                <th class="num">Max</th>
                <th class="num">Change</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in seriesRows" :key="s.name">
                <td>{{ s.name }}<span v-if="s.unit" class="unit"> ({{ s.unit }})</span></td>
                <td>{{ s.panel }}</td>
                <td class="num">{{ fmt(s.first) }}</td>
                <td class="num">{{ fmt(s.last) }}</td>
                <td class="num">{{ fmt(s.min) }}</td>
                <td class="num">{{ fmt(s.max) }}</td>
                <td class="num">{{ signed(s.change) }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="stats.warnings && stats.warnings.length" class="warnings-list">
          <h4>Warnings</h4>
          <ul>
            <li v-for="(w, i) in stats.warnings" :key="i">{{ w }}</li>
          </ul>
        </div>

        <TemplateMetadata v-if="stats.metadata" :metadata="stats.metadata" />
      </div>

      <div v-if="validation" class="validation-section">
        <h3>Validation Result</h3>
        <div :class="['validation-result', validation.valid ? 'valid' : 'invalid']">
          <span class="validation-icon">{{ validation.valid ? '&#x2705;' : '&#x274C;' }}</span>
          {{ validation.valid ? 'Valid trend chart structure' : 'Validation issues found' }}
        </div>
        <ul v-if="validation.errors && validation.errors.length" class="error-list">
          <li v-for="(err, i) in validation.errors" :key="i">{{ err }}</li>
        </ul>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useVisualization } from '../composables/useVisualization.js'
import ConfigEditor from './ConfigEditor.vue'
import ZoomableImage from './ZoomableImage.vue'
import TemplateMetadata from './TemplateMetadata.vue'
import { visualizeTrendFromContent, analyzeTrendFromContent, validateTrendFromContent } from '../services/api.js'
import { TemplateType } from '../utils/template-detector.js'

const props = defineProps({
  styles: { type: Array, default: () => [] },
  formats: { type: Array, default: () => ['png'] }
})

const TREND_STYLES = ['tr_default', 'tr_light', 'tr_dark', 'tr_print', 'tr_minimal', 'tr_corporate']

const {
  editorContent, fileName, fileFormat, format, style, loading, error, imageUrl, imageBlob, stats, validation,
  isDragging, fileInput, configEditor, templateMismatch, canGenerate, handleFileSelect, handleDrop, changeFile,
  handleValidationChange, handleFormatDetected, dismissMismatchWarning, run, generateVisualization, downloadImage,
  saveTemplate
} = useVisualization({
  route: 'trend',
  fetchPicture: (p) => visualizeTrendFromContent(p.content, p.format, p.style, p.fileFormat),
  templateType: TemplateType.TREND,
  downloadName: 'trend',
  defaultEngine: 'graphviz', // Matplotlib only: no SVG engine, no interactive view
  defaultStyle: 'tr_default'
})

// Matplotlib draws png, svg and pdf
const trendFormats = computed(() => (props.formats || ['png']).filter((f) => ['png', 'svg', 'pdf'].includes(f)))

const availableStyles = computed(() => {
  const fromProps = (props.styles || []).filter((s) => s.startsWith('tr_'))
  return fromProps.length ? fromProps : TREND_STYLES
})

const seriesRows = computed(() =>
  Object.entries((stats.value && stats.value.series) || {}).map(([name, s]) => ({ name, ...s }))
)

const span = computed(() => {
  if (!stats.value || !stats.value.start_time) return ''
  const day = (iso) => iso.slice(0, 10)
  return stats.value.start_time === stats.value.end_time ? day(stats.value.start_time) : `${day(stats.value.start_time)} → ${day(stats.value.end_time)}`
})

function fmt(value) {
  if (value === null || value === undefined) return '—'
  return Number.isInteger(value) ? String(value) : value.toFixed(2)
}

function signed(value) {
  if (value === null || value === undefined) return '—'
  return value > 0 ? `+${fmt(value)}` : fmt(value)
}

function formatStyleName(s) {
  return s.replace(/^tr_/, '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

async function analyzeTrend() {
  await run(async () => {
    validation.value = null
    stats.value = await analyzeTrendFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to analyze the trend chart')
}

async function validateTrend() {
  await run(async () => {
    stats.value = null
    validation.value = await validateTrendFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to validate the trend chart')
}
</script>

<style scoped>
.file-actions {
  display: flex;
  gap: 0.5rem;
  margin: 0.75rem 0 1rem;
}

.file-types {
  display: block;
  margin-top: 0.5rem;
  font-size: 0.75rem;
  color: var(--text-tertiary);
}

/* Template mismatch warning */
.template-warning {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  padding: 0.75rem 1rem;
  margin: 0.75rem 0;
  background: #fef3c7;
  border: 1px solid #f59e0b;
  border-radius: 8px;
  color: #92400e;
}

.warning-content {
  display: flex;
  align-items: flex-start;
  gap: 0.75rem;
}

.warning-icon {
  font-size: 1.25rem;
  flex-shrink: 0;
}

.warning-text {
  font-size: 0.9rem;
  line-height: 1.5;
}

.btn-warning-dismiss {
  flex-shrink: 0;
  background: transparent;
  border: 1px solid #d97706;
  color: #92400e;
  font-size: 0.8rem;
  padding: 0.25rem 0.75rem;
}

.btn-warning-dismiss:hover {
  background: #fde68a;
}

.stat-small {
  font-size: 1.1rem;
}

/* Warnings list */
.warnings-list {
  margin-top: 1.25rem;
}

.warnings-list ul {
  margin: 0;
  padding-left: 1.25rem;
}

.warnings-list li {
  font-size: 0.85rem;
  color: #92400e;
  line-height: 1.5;
}

/* PDF Notice */
.pdf-notice {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 3rem 2rem;
  background: var(--bg-secondary);
  border: 2px dashed var(--border-color);
  border-radius: 8px;
  text-align: center;
}

.pdf-notice .pdf-icon {
  font-size: 4rem;
  margin-bottom: 1rem;
  opacity: 0.8;
}

.pdf-notice p {
  margin: 0.25rem 0;
  color: var(--text-primary);
  font-size: 1.1rem;
}

.pdf-notice .pdf-hint {
  color: var(--text-secondary);
  font-size: 0.9rem;
}

.series-table {
  margin-top: 1.25rem;
}

.series-table table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}

.series-table th,
.series-table td {
  padding: 0.4rem 0.6rem;
  border-bottom: 1px solid var(--border-color);
  text-align: left;
}

.series-table th {
  color: var(--text-secondary);
  font-weight: 500;
}

.series-table .num {
  text-align: right;
  white-space: nowrap;
}

.series-table .unit {
  color: var(--text-secondary);
}

</style>
