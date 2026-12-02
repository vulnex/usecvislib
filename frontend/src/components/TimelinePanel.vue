<!--
  VULNEX -Universal Security Visualization Library-

  File: TimelinePanel.vue
  Author: Simon Roses Femerling
  Created: 2026-08-27
  Last Modified: 2026-08-27
  Version: 0.4.1
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<template>
  <div class="panel">
    <div class="panel-header">
      <h2>Incident Timeline</h2>
      <p>Upload a configuration file (TOML, JSON, or YAML) describing incident events, response phases and swimlanes</p>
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
          title="Incident Timeline Definition"
          validationType="timeline"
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
              You're in the Timeline panel.
              <span v-if="templateMismatch.suggestedPanel">Consider switching to <strong>{{ templateMismatch.suggestedPanel }}</strong>.</span>
            </div>
          </div>
          <button class="btn btn-small btn-warning-dismiss" @click="dismissMismatchWarning">Dismiss</button>
        </div>

        <div class="options-row">
          <div class="option-group">
            <label>Output Format</label>
            <select v-model="format">
              <option v-for="f in formats" :key="f" :value="f">{{ f.toUpperCase() }}</option>
            </select>
          </div>
          <div class="option-group">
            <label>Engine</label>
            <select v-model="renderEngine">
              <option value="graphviz">Matplotlib</option>
              <option value="svg">SVG (modern)</option>
            </select>
          </div>
          <div class="option-group">
            <label>Mode</label>
            <select v-model="mode">
              <option value="swimlane">Swimlane</option>
              <option value="gantt">Gantt</option>
              <option value="vertical">Vertical</option>
              <option value="compact">Compact</option>
            </select>
          </div>
          <div class="option-group">
            <label title="Relative: offsets from the first event, for runs of milliseconds to minutes. Ordinal: one slot per event in order, for bursts in a long run (SVG engine)">Time axis</label>
            <select v-model="axis">
              <option value="">From file</option>
              <option value="time">Clock time</option>
              <option value="relative">Relative (offsets)</option>
              <option value="ordinal">Ordinal (one slot per event)</option>
            </select>
          </div>
          <div class="option-group">
            <label>Time labels</label>
            <select v-model="timeFormat">
              <option value="">From file</option>
              <option value="clock">Clock</option>
              <option value="relative">Relative (+0.42 s)</option>
              <option value="none">None</option>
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
          <button class="btn btn-secondary" @click="analyzeTimeline" :disabled="!canGenerate || loading">
            Analyze
          </button>
          <button class="btn btn-secondary" @click="validateTimeline" :disabled="!canGenerate || loading">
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
        <ZoomableImage v-else :src="imageUrl" alt="Incident Timeline Visualization" />
        <p v-if="renderEngine !== 'svg' && imageUrl && format !== 'pdf'" class="interactive-hint">
          Tip: choose Engine <strong>SVG (modern)</strong> for an interactive view (details on click, search, filters, export).
        </p>
      </div>

      <div v-if="stats" class="stats-section">
        <h3>Timeline Statistics</h3>
        <div class="stats-grid">
          <div class="stat-item">
            <span class="stat-value">{{ stats.total_events }}</span>
            <span class="stat-label">Events</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.total_phases }}</span>
            <span class="stat-label">Phases</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.lanes.length }}</span>
            <span class="stat-label">Lanes</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.tagged_events }}</span>
            <span class="stat-label">ATT&CK Tagged</span>
          </div>
          <div class="stat-item">
            <span class="stat-value stat-small">{{ stats.time_span || '—' }}</span>
            <span class="stat-label">Time Span</span>
          </div>
        </div>

        <div v-if="responseMetrics.length" class="response-metrics">
          <h4>Response Metrics</h4>
          <div class="metric-chips">
            <div v-for="m in responseMetrics" :key="m.label" class="metric-chip">
              <span class="metric-label">{{ m.label }}</span>
              <span class="metric-value">{{ m.value }}</span>
            </div>
          </div>
        </div>

        <div v-if="severityBreakdown.length" class="severity-breakdown">
          <h4>Severity Distribution</h4>
          <div class="severity-bars">
            <div v-for="s in severityBreakdown" :key="s.name" class="severity-bar-row">
              <span class="severity-name" :style="{ color: s.color }">{{ s.name }}</span>
              <div class="severity-bar-track">
                <div class="severity-bar-fill" :style="{ width: s.pct + '%', background: s.color }"></div>
              </div>
              <span class="severity-count">{{ s.count }}</span>
            </div>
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
          {{ validation.valid ? 'Valid timeline structure' : 'Validation issues found' }}
        </div>
        <ul v-if="validation.errors && validation.errors.length" class="error-list">
          <li v-for="(err, i) in validation.errors" :key="i">{{ err }}</li>
        </ul>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, watch, computed } from 'vue'
import { useVisualization } from '../composables/useVisualization.js'
import ConfigEditor from './ConfigEditor.vue'
import InteractiveSvg from './InteractiveSvg.vue'
import ZoomableImage from './ZoomableImage.vue'
import TemplateMetadata from './TemplateMetadata.vue'
import {
  visualizeTimelineFromContent,
  analyzeTimelineFromContent,
  validateTimelineFromContent,
} from '../services/api.js'
import { TemplateType } from '../utils/template-detector.js'
import { defaultSvgStyle } from '../utils/color-scheme.js'

const props = defineProps({
  styles: { type: Array, default: () => [] },
  formats: { type: Array, default: () => ['png'] }
})

const mode = ref('swimlane')
// '' = the file's [incident] axis / time_format
const axis = ref('')
const timeFormat = ref('')
const timeOptions = () => ({ axis: axis.value || null, time_format: timeFormat.value || null })

const {
  editorContent, fileName, fileFormat, format, style, renderEngine, loading, error, imageUrl,
  imageBlob, svgText, svgModel, svgExport, stats, validation, isDragging, fileInput, configEditor,
  isConfigValid, templateMismatch, canGenerate, handleFileSelect, handleDrop, changeFile,
  handleValidationChange, handleFormatDetected, dismissMismatchWarning, clearResults, resetPanel,
  run, generateVisualization, downloadImage, saveTemplate
} = useVisualization({
  route: 'timeline',
  fetchPicture: (p) =>
    visualizeTimelineFromContent(p.content, p.format, p.style, p.fileFormat, mode.value, p.renderEngine, timeOptions()),
  interactiveParams: () => ({ mode: mode.value, ...timeOptions() }),
  templateType: TemplateType.TIMELINE,
  downloadName: 'timeline',
  onReset: () => {
    mode.value = 'swimlane'
    axis.value = ''
    timeFormat.value = ''
  }
})

const TIMELINE_STYLES = ['tl_default', 'tl_light', 'tl_dark', 'tl_print', 'tl_minimal', 'tl_corporate']
const SVG_ENGINE_STYLES = ['sv_default', 'sv_dark', 'sv_print', 'sv_corporate', 'sv_minimal']
const SEVERITY_COLORS = {
  critical: '#c0392b',
  high: '#e74c3c',
  medium: '#e0a53f',
  low: '#27ae60',
  info: '#3498db'
}

// SVG-engine presets (sv_*) and Matplotlib presets (tl_*) are not interchangeable
const availableStyles = computed(() => {
  if (renderEngine.value === 'svg') return SVG_ENGINE_STYLES
  const fromProps = (props.styles || []).filter((s) => s.startsWith('tl_'))
  return fromProps.length ? fromProps : TIMELINE_STYLES
})

watch(renderEngine, (engine) => {
  style.value = engine === 'svg' ? defaultSvgStyle() : 'tl_default'
})

const severityBreakdown = computed(() => {
  if (!stats.value || !stats.value.severity_distribution) return []
  const entries = Object.entries(stats.value.severity_distribution).filter(([, c]) => c > 0)
  const max = Math.max(1, ...entries.map(([, c]) => c))
  return entries.map(([name, count]) => ({
    name,
    count,
    pct: Math.round((count / max) * 100),
    color: SEVERITY_COLORS[name] || '#64748b'
  }))
})

const responseMetrics = computed(() => {
  if (!stats.value || !stats.value.response_metrics) return []
  const rm = stats.value.response_metrics
  const labels = { time_to_detect: 'Time to Detect', time_to_contain: 'Time to Contain', time_to_resolve: 'Time to Resolve' }
  return Object.entries(labels)
    .filter(([k]) => rm[k])
    .map(([k, label]) => ({ label, value: rm[k] }))
})

function formatStyleName(s) {
  return s.replace(/^(tl_|sv_)/, '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

async function analyzeTimeline() {
  await run(async () => {
    validation.value = null
    stats.value = await analyzeTimelineFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to analyze timeline')
}

async function validateTimeline() {
  await run(async () => {
    stats.value = null
    validation.value = await validateTimelineFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to validate timeline')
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

/* Response metrics */
.response-metrics {
  margin-top: 1.5rem;
}

.response-metrics h4,
.severity-breakdown h4,
.warnings-list h4 {
  margin: 0 0 0.75rem;
  font-size: 0.95rem;
  color: var(--text-primary);
}

.metric-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
}

.metric-chip {
  display: flex;
  flex-direction: column;
  padding: 0.6rem 1rem;
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: 8px;
}

.metric-label {
  font-size: 0.7rem;
  color: var(--text-tertiary);
  text-transform: uppercase;
  letter-spacing: 0.03em;
}

.metric-value {
  font-size: 1.1rem;
  font-weight: 600;
  color: var(--text-primary);
}

/* Severity breakdown */
.severity-breakdown {
  margin-top: 1.5rem;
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
