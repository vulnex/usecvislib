<!--
  VULNEX -Universal Security Visualization Library-

  File: MatrixPanel.vue
  Author: Simon Roses Femerling
  Created: 2026-12-01
  Last Modified: 2026-12-01
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<template>
  <div class="panel">
    <div class="panel-header">
      <h2>Matrix / Scorecard</h2>
      <p>Upload a configuration file (TOML, JSON, or YAML) with rows, columns and cell states: a hardening scorecard, control coverage or any grid of states</p>
    </div>

    <div class="panel-body">
      <div class="form-section">
        <!-- Upload area - only shown when no content -->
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

        <!-- Config Editor - shown after file upload -->
        <ConfigEditor
          v-if="editorContent"
          v-model="editorContent"
          :fileName="fileName"
          title="Matrix Definition"
          validationType="matrix"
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

        <!-- Template type mismatch warning -->
        <div v-if="templateMismatch" class="template-warning">
          <div class="warning-content">
            <span class="warning-icon">&#x26A0;</span>
            <div class="warning-text">
              <strong>Template type mismatch:</strong> This appears to be a <strong>{{ templateMismatch.detectedTypeName }}</strong> template.
              You're in the Matrix panel.
              <span v-if="templateMismatch.suggestedPanel">Consider switching to <strong>{{ templateMismatch.suggestedPanel }}</strong>.</span>
            </div>
          </div>
          <button class="btn btn-small btn-warning-dismiss" @click="dismissMismatchWarning">Dismiss</button>
        </div>

        <div class="options-row">
          <div class="option-group">
            <label>Output Format</label>
            <select v-model="format">
              <option v-for="f in matrixFormats" :key="f" :value="f">{{ f.toUpperCase() }}</option>
            </select>
          </div>
          <div class="option-group">
            <label title="The matrix is drawn by the SVG engine only">Engine</label>
            <select disabled>
              <option>SVG (modern)</option>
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
          <button class="btn btn-secondary" @click="analyzeMatrix" :disabled="!canGenerate || loading">
            Analyze
          </button>
          <button class="btn btn-secondary" @click="validateMatrix" :disabled="!canGenerate || loading">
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
          <h3>Generated Visualization</h3>
          <button class="btn btn-small" @click="downloadImage">Download</button>
        </div>
        <!-- SVG engine: interactive preview, whatever the download format -->
        <InteractiveSvg v-if="svgText" :svg-text="svgText" :model="svgModel" :export-html="svgExport" />
        <div v-else-if="format === 'pdf'" class="pdf-notice">
          <div class="pdf-icon">&#x1F4C4;</div>
          <p>PDF generated successfully</p>
          <p class="pdf-hint">Click "Download" to save the PDF file</p>
        </div>
        <ZoomableImage v-else :src="imageUrl" alt="Matrix" />
      </div>

      <div v-if="stats" class="stats-section">
        <h3>Matrix Statistics</h3>
        <div class="stats-grid">
          <div class="stat-item">
            <span class="stat-value">{{ stats.rows }}</span>
            <span class="stat-label">Rows</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.columns }}</span>
            <span class="stat-label">Columns</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.cells }}</span>
            <span class="stat-label">Cells</span>
          </div>
          <div class="stat-item" :class="{ 'cov-gap': stats.worst_cells > 0, 'cov-good': stats.worst_state && !stats.worst_cells }">
            <span class="stat-value">{{ stats.worst_cells }}</span>
            <span class="stat-label">{{ stats.worst_state ? `Cells ${stats.worst_state}` : 'Worst state' }}</span>
          </div>
        </div>

        <div v-if="stateBreakdown.length" class="severity-breakdown">
          <h4>Cells per State</h4>
          <div class="severity-bars">
            <div v-for="s in stateBreakdown" :key="s.name" class="severity-bar-row">
              <span class="severity-name">{{ s.name }}</span>
              <div class="severity-bar-track">
                <div class="severity-bar-fill" :style="{ width: s.pct + '%', background: '#64748b' }"></div>
              </div>
              <span class="severity-count">{{ s.count }}</span>
            </div>
          </div>
        </div>

        <div v-if="stats.weakest_columns && stats.weakest_columns.length" class="impacted-roots">
          <h4>Columns with the most '{{ stats.worst_state }}' cells</h4>
          <div class="chip-row">
            <span v-for="c in stats.weakest_columns" :key="c.column" class="root-chip">{{ c.column }} ({{ c.count }})</span>
          </div>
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
          {{ validation.valid ? 'Valid matrix structure' : 'Validation issues found' }}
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
import InteractiveSvg from './InteractiveSvg.vue'
import ZoomableImage from './ZoomableImage.vue'
import TemplateMetadata from './TemplateMetadata.vue'
import {
  visualizeMatrixFromContent,
  analyzeMatrixFromContent,
  validateMatrixFromContent,
} from '../services/api.js'
import { TemplateType } from '../utils/template-detector.js'

const props = defineProps({
  styles: { type: Array, default: () => [] },
  formats: { type: Array, default: () => ['png'] }
})

const {
  editorContent, fileName, fileFormat, format, style, loading, error, imageUrl,
  imageBlob, svgText, svgModel, svgExport, stats, validation, isDragging, fileInput, configEditor,
  templateMismatch, canGenerate, handleFileSelect, handleDrop, changeFile,
  handleValidationChange, handleFormatDetected, dismissMismatchWarning,
  run, generateVisualization, downloadImage, saveTemplate
} = useVisualization({
  route: 'matrix',
  fetchPicture: (p) => visualizeMatrixFromContent(p.content, p.format, p.style, p.fileFormat),
  templateType: TemplateType.MATRIX,
  downloadName: 'matrix'
})

const SVG_ENGINE_STYLES = ['sv_default', 'sv_dark', 'sv_print', 'sv_corporate', 'sv_minimal']

// Drawn by the SVG engine only: its sv_* presets, and no Graphviz 'dot' output
const availableStyles = computed(() => {
  const fromProps = (props.styles || []).filter((s) => s.startsWith('sv_'))
  return fromProps.length ? fromProps : SVG_ENGINE_STYLES
})
const matrixFormats = computed(() => (props.formats || ['png']).filter((f) => f !== 'dot'))

const stateBreakdown = computed(() => {
  if (!stats.value || !stats.value.state_counts) return []
  const entries = Object.entries(stats.value.state_counts).filter(([, c]) => c > 0)
  const max = Math.max(1, ...entries.map(([, c]) => c))
  return entries.map(([name, count]) => ({ name, count, pct: Math.round((count / max) * 100) }))
})

function formatStyleName(s) {
  return s.replace(/^sv_/, '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

async function analyzeMatrix() {
  await run(async () => {
    validation.value = null
    stats.value = await analyzeMatrixFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to analyze matrix')
}

async function validateMatrix() {
  await run(async () => {
    stats.value = null
    validation.value = await validateMatrixFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to validate matrix')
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

/* Risk coloring on stat cards */
.cov-good .stat-value {
  color: #27ae60;
}

.cov-partial .stat-value {
  color: #e0a53f;
}

.cov-gap .stat-value {
  color: #e74c3c;
}

.coverage-sub {
  display: block;
  margin-top: 0.15rem;
  font-size: 0.7rem;
  color: var(--text-tertiary);
}

/* Severity breakdown */
.severity-breakdown {
  margin-top: 1.5rem;
}

.severity-breakdown h4,
.impacted-roots h4,
.warnings-list h4 {
  margin: 0 0 0.75rem;
  font-size: 0.95rem;
  color: var(--text-primary);
}

.severity-bars {
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}

.severity-bar-row {
  display: grid;
  grid-template-columns: 90px 1fr 2rem;
  align-items: center;
  gap: 0.75rem;
}

.severity-name {
  font-size: 0.8rem;
  text-transform: capitalize;
  text-align: right;
  font-weight: 600;
}

.severity-bar-track {
  height: 14px;
  background: var(--bg-tertiary);
  border-radius: 7px;
  overflow: hidden;
}

.severity-bar-fill {
  height: 100%;
  border-radius: 7px;
  transition: width 0.3s ease;
}

.severity-count {
  font-size: 0.8rem;
  font-weight: 600;
  color: var(--text-primary);
  text-align: center;
}

/* Impacted roots */
.impacted-roots {
  margin-top: 1.5rem;
}

.chip-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.root-chip {
  padding: 0.3rem 0.75rem;
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: 999px;
  font-size: 0.8rem;
  color: var(--text-primary);
  font-family: monospace;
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
</style>
