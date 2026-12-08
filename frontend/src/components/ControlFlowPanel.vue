<!--
  VULNEX -Universal Security Visualization Library-

  File: ControlFlowPanel.vue
  Author: Simon Roses Femerling
  Created: 2026-12-02
  Last Modified: 2026-12-02
  Version: 0.7.2
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<template>
  <div class="panel">
    <div class="panel-header">
      <h2>Control Flow Graph</h2>
      <p>Upload a control flow graph (TOML, JSON, or YAML, e.g. exported from radare2) to draw a function's basic blocks or the call graph, with dangerous and input calls marked</p>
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
          title="Control Flow Graph Definition"
          validationType="control-flow"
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
              You're in the Control Flow panel.
              <span v-if="templateMismatch.suggestedPanel">Consider switching to <strong>{{ templateMismatch.suggestedPanel }}</strong>.</span>
            </div>
          </div>
          <button class="btn btn-small btn-warning-dismiss" @click="dismissMismatchWarning">Dismiss</button>
        </div>

        <div class="options-row">
          <div class="option-group">
            <label for="cf-format">Output Format</label>
            <select id="cf-format" v-model="format">
              <option v-for="f in formats" :key="f" :value="f">{{ f.toUpperCase() }}</option>
            </select>
          </div>
          <div class="option-group">
            <label for="cf-engine">Engine</label>
            <select id="cf-engine" v-model="renderEngine">
              <option value="graphviz">Graphviz</option>
              <option value="svg">SVG (modern)</option>
            </select>
          </div>
          <div class="option-group">
            <label for="cf-style">Style</label>
            <select id="cf-style" v-model="style">
              <option v-for="s in availableStyles" :key="s" :value="s">{{ formatStyleName(s) }}</option>
            </select>
          </div>
          <div class="option-group">
            <label for="cf-view">View</label>
            <select id="cf-view" v-model="view">
              <option value="function">Function (blocks)</option>
              <option value="callgraph">Call graph</option>
            </select>
          </div>
        </div>

        <div class="options-row">
          <template v-if="view === 'function'">
            <div class="option-group">
              <label for="cf-function">Function</label>
              <select id="cf-function" v-model="fn">
                <option value="">Entry ({{ entryFunction || 'first' }})</option>
                <option v-for="f in drawableFunctions" :key="f" :value="f">{{ f }}</option>
              </select>
            </div>
            <div class="option-group">
              <label for="cf-code">Code</label>
              <select id="cf-code" v-model="code">
                <option value="auto">Auto (by size)</option>
                <option value="full">Full instructions</option>
                <option value="short">First / last line</option>
                <option value="none">None</option>
              </select>
            </div>
            <div class="option-group">
              <label for="cf-focus">Blocks</label>
              <select id="cf-focus" v-model="focus">
                <option value="all">All</option>
                <option value="sinks">Paths to dangerous calls</option>
              </select>
            </div>
          </template>
          <template v-else>
            <div class="option-group">
              <label for="cf-group">Group functions</label>
              <select id="cf-group" v-model="groupBy">
                <option value="">Imports by library</option>
                <option value="library">By library</option>
                <option value="section">By section</option>
                <option value="prefix">By name prefix</option>
              </select>
            </div>
            <div class="option-group">
              <label for="cf-collapse">Groups</label>
              <select id="cf-collapse" v-model="collapse">
                <option value="">Expanded</option>
                <option value="all">Collapsed (one card each)</option>
              </select>
            </div>
          </template>
        </div>

        <div class="actions">
          <button class="btn btn-primary" @click="generateVisualization" :disabled="!canGenerate || loading">
            <span v-if="loading" class="spinner"></span>
            {{ loading ? 'Generating...' : 'Generate Visualization' }}
          </button>
          <button class="btn btn-secondary" @click="analyzeCfg" :disabled="!canGenerate || loading">Analyze</button>
          <button class="btn btn-secondary" @click="validateCfg" :disabled="!canGenerate || loading">Validate</button>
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
        <InteractiveSvg v-if="svgText" :svg-text="svgText" :model="svgModel" :export-html="svgExport" />
        <div v-else-if="format === 'pdf'" class="pdf-notice">
          <div class="pdf-icon">&#x1F4C4;</div>
          <p>PDF generated successfully</p>
          <p class="pdf-hint">Click "Download" to save the PDF file</p>
        </div>
        <ZoomableImage v-else :src="imageUrl" alt="Control Flow Graph" />
        <p v-if="renderEngine !== 'svg' && imageUrl && format !== 'pdf'" class="interactive-hint">
          Tip: choose Engine <strong>SVG (modern)</strong> for an interactive view (details on click, overlays, paths, what-if).
        </p>
      </div>

      <!-- Path search on the server: bounded, shortest first, with blocks to avoid -->
      <div v-if="editorContent" class="paths-section">
        <h3>Find paths</h3>
        <p class="paths-note">
          {{ view === 'function' ? `Blocks of ${fn || entryFunction || 'the entry function'} (id or address)` : 'Functions of the call graph' }}.
          Control-flow reachability, not data flow.
        </p>
        <div class="options-row">
          <div class="option-group">
            <label for="cf-path-source">From</label>
            <input id="cf-path-source" v-model.trim="pathSource" type="text" :placeholder="view === 'function' ? 'b0' : 'main'" />
          </div>
          <div class="option-group">
            <label for="cf-path-target">To</label>
            <input id="cf-path-target" v-model.trim="pathTarget" type="text" :placeholder="view === 'function' ? 'b3' : 'system'" />
          </div>
          <div class="option-group">
            <label for="cf-path-avoid">Avoid (comma-separated)</label>
            <input id="cf-path-avoid" v-model.trim="pathAvoid" type="text" />
          </div>
          <div class="option-group">
            <label>&nbsp;</label>
            <button class="btn btn-secondary" :disabled="!pathSource || !pathTarget || loading" @click="findPaths">Find</button>
          </div>
        </div>
        <div v-if="pathResult" class="paths-result">
          <p v-if="!pathResult.paths.length">No path from {{ pathResult.source }} to {{ pathResult.target }}.</p>
          <ol v-else>
            <li v-for="(p, i) in pathResult.paths" :key="i"><code>{{ p.join(' → ') }}</code></li>
          </ol>
          <p v-if="pathResult.truncated" class="paths-note">The search stopped at a bound; more paths may exist.</p>
        </div>
      </div>

      <div v-if="stats" class="stats-section">
        <h3>Control Flow Statistics</h3>
        <div class="stats-grid">
          <div class="stat-item">
            <span class="stat-value">{{ stats.internal_functions }}</span>
            <span class="stat-label">Functions</span>
            <span class="coverage-sub">{{ stats.external_functions }} imported</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.total_blocks }}</span>
            <span class="stat-label">Blocks</span>
            <span class="coverage-sub">{{ stats.total_edges }} edges</span>
          </div>
          <div class="stat-item" :class="{ 'cov-partial': stats.max_complexity > 10 }">
            <span class="stat-value">{{ stats.max_complexity }}</span>
            <span class="stat-label">Max complexity</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.loops.length }}</span>
            <span class="stat-label">Loops</span>
          </div>
          <div class="stat-item" :class="{ 'cov-gap': stats.sinks.length > 0 }">
            <span class="stat-value">{{ stats.sinks.length }}</span>
            <span class="stat-label">Dangerous calls</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ stats.sources.length }}</span>
            <span class="stat-label">Input calls</span>
          </div>
        </div>

        <div v-if="stats.exposure && stats.exposure.reach_both && stats.exposure.reach_both.length" class="chip-block">
          <h4>Read input and reach a dangerous call</h4>
          <div class="chip-row">
            <span v-for="f in stats.exposure.reach_both" :key="f" class="root-chip">{{ f }}</span>
          </div>
        </div>

        <div v-if="stats.sinks.length" class="table-block">
          <h4>Dangerous calls</h4>
          <table class="cf-table">
            <thead><tr><th>Function</th><th>Block</th><th>API</th><th>Category</th><th>CWE</th></tr></thead>
            <tbody>
              <tr v-for="(h, i) in stats.sinks" :key="i">
                <td>{{ h.function }}</td>
                <td><code>{{ h.address || h.block }}</code></td>
                <td><code>{{ h.api }}</code></td>
                <td>{{ h.label }}</td>
                <td>{{ (h.cwe || []).join(', ') }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="functionRows.length" class="table-block">
          <h4>Functions</h4>
          <table class="cf-table">
            <thead>
              <tr><th>Function</th><th>Blocks</th><th>Complexity</th><th>Loops</th><th>Dangerous</th><th>Input</th></tr>
            </thead>
            <tbody>
              <tr v-for="f in functionRows" :key="f.id">
                <td>{{ f.name }}</td>
                <td>{{ f.blocks }}</td>
                <td :class="{ 'cell-warn': f.complexity > 10 }">{{ f.complexity }}</td>
                <td>{{ f.loops }}<span v-if="f.irreducible" title="Irreducible cycle"> ⚠</span></td>
                <td :class="{ 'cell-bad': f.sinks > 0 }">{{ f.sinks }}</td>
                <td>{{ f.sources }}</td>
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
          {{ validation.valid ? 'Valid control flow graph' : 'Validation issues found' }}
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
  visualizeControlFlowFromContent,
  analyzeControlFlowFromContent,
  validateControlFlowFromContent,
  controlFlowPathsFromContent,
} from '../services/api.js'
import { TemplateType, parseContent } from '../utils/template-detector.js'
import { defaultSvgStyle } from '../utils/color-scheme.js'

const props = defineProps({
  styles: { type: Array, default: () => [] },
  formats: { type: Array, default: () => ['png'] }
})

const view = ref('function')
const fn = ref('')
const code = ref('auto')
const focus = ref('all')
const groupBy = ref('')
const collapse = ref('')
const pathSource = ref('')
const pathTarget = ref('')
const pathAvoid = ref('')
const pathResult = ref(null)

// The module's own options, for the picture and the interactive view
function viewOptions() {
  return view.value === 'function'
    ? { view: 'function', function: fn.value, code: code.value, focus: focus.value }
    : { view: 'callgraph', group_by: groupBy.value, collapse: collapse.value }
}

const {
  editorContent, fileName, fileFormat, format, style, renderEngine, loading, error, imageUrl,
  imageBlob, svgText, svgModel, svgExport, stats, validation, isDragging, fileInput, configEditor,
  templateMismatch, canGenerate, handleFileSelect, handleDrop, changeFile,
  handleValidationChange, handleFormatDetected, dismissMismatchWarning, run, generateVisualization,
  downloadImage, saveTemplate
} = useVisualization({
  route: 'control-flow',
  fetchPicture: (p) =>
    visualizeControlFlowFromContent(p.content, p.fileFormat, {
      format: p.format,
      style: p.style,
      render_engine: p.renderEngine,
      ...viewOptions()
    }),
  interactiveParams: viewOptions,
  templateType: TemplateType.CONTROL_FLOW,
  downloadName: 'control_flow',
  onClear: () => {
    pathResult.value = null
  },
  onReset: () => {
    view.value = 'function'
    fn.value = ''
    code.value = 'auto'
    focus.value = 'all'
    groupBy.value = ''
    collapse.value = ''
    pathSource.value = ''
    pathTarget.value = ''
    pathAvoid.value = ''
    pathResult.value = null
  }
})

const CF_STYLES = ['cf_default', 'cf_dark', 'cf_print', 'cf_minimal', 'cf_ida']
const SVG_ENGINE_STYLES = ['sv_default', 'sv_dark', 'sv_print', 'sv_corporate', 'sv_minimal']

// SVG-engine presets (sv_*) and Graphviz presets (cf_*) are not interchangeable
const availableStyles = computed(() => {
  if (renderEngine.value === 'svg') return SVG_ENGINE_STYLES
  const fromProps = (props.styles || []).filter((s) => s.startsWith('cf_'))
  return fromProps.length ? fromProps : CF_STYLES
})

watch(renderEngine, (engine) => {
  style.value = engine === 'svg' ? defaultSvgStyle() : 'cf_default'
})

// The functions of the loaded file (parsed in the browser): the picker and the entry
const parsed = computed(() => (editorContent.value ? parseContent(editorContent.value, fileFormat.value) : null))
const drawableFunctions = computed(() => {
  const raw = parsed.value && parsed.value.functions
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object'
      ? Object.entries(raw).map(([id, v]) => ({ id, ...(v || {}) }))
      : []
  return list.filter((f) => f && f.id && !f.external && Array.isArray(f.blocks) && f.blocks.length).map((f) => String(f.id))
})
const entryFunction = computed(() => (parsed.value && parsed.value.cfg && parsed.value.cfg.entry) || drawableFunctions.value[0] || '')

// A function that is not in the new file falls back to the entry
watch(drawableFunctions, (list) => {
  if (fn.value && !list.includes(fn.value)) fn.value = ''
})

const functionRows = computed(() => {
  const fns = (stats.value && stats.value.functions) || {}
  return Object.entries(fns).map(([id, f]) => ({ id, ...f }))
})

function formatStyleName(s) {
  return s.replace(/^(cf_|sv_)/, '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

async function analyzeCfg() {
  await run(async () => {
    validation.value = null
    stats.value = await analyzeControlFlowFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to analyze control flow graph')
}

async function validateCfg() {
  await run(async () => {
    stats.value = null
    validation.value = await validateControlFlowFromContent(editorContent.value, fileFormat.value)
  }, 'Failed to validate control flow graph')
}

async function findPaths() {
  await run(async () => {
    pathResult.value = null
    pathResult.value = await controlFlowPathsFromContent(editorContent.value, fileFormat.value, {
      source: pathSource.value,
      target: pathTarget.value,
      avoid: pathAvoid.value,
      function: view.value === 'function' ? fn.value || entryFunction.value : null
    })
  }, 'Failed to find paths')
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

.option-group input[type='text'] {
  padding: 0.45rem 0.6rem;
  border: 1px solid var(--border-color);
  border-radius: 6px;
  background: var(--bg-primary);
  color: var(--text-primary);
}

.paths-section {
  margin-top: 1.5rem;
}

.paths-note {
  margin: 0.25rem 0 0.75rem;
  font-size: 0.8rem;
  color: var(--text-secondary);
}

.paths-result ol {
  margin: 0.5rem 0;
  padding-left: 1.5rem;
}

.paths-result li {
  margin: 0.2rem 0;
  font-size: 0.85rem;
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

.chip-block,
.table-block {
  margin-top: 1.5rem;
}

.chip-block h4,
.table-block h4,
.warnings-list h4 {
  margin: 0 0 0.75rem;
  font-size: 0.95rem;
  color: var(--text-primary);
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

.cf-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}

.cf-table th,
.cf-table td {
  padding: 0.35rem 0.6rem;
  border-bottom: 1px solid var(--border-color);
  text-align: left;
  color: var(--text-primary);
}

.cf-table th {
  font-weight: 600;
  color: var(--text-secondary);
}

.cell-warn {
  color: #e0a53f;
  font-weight: 600;
}

.cell-bad {
  color: #e74c3c;
  font-weight: 600;
}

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
