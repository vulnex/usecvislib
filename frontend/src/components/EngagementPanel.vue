<!--
  VULNEX -Universal Security Visualization Library-

  File: EngagementPanel.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Engagement tool [IV7.11]: the pictures of one assessment from an
  engagement manifest and its config files, one tab per picture, each
  interactive. An element's details list where else it appears ("Also in":
  the same CVE, CWE, ATT&CK / ATLAS id or name in another picture); a click
  opens that picture on it.
-->
<template>
  <div class="panel">
    <div class="panel-header">
      <h2>Engagement</h2>
      <p>
        The pictures of one assessment, linked: upload an engagement manifest and the config files it names (for example
        templates/engagements/log4shell_response).
      </p>
    </div>

    <div class="panel-body">
      <div
        class="upload-area small"
        :class="{ dragover: dragging }"
        @dragover.prevent="dragging = true"
        @dragleave="dragging = false"
        @drop.prevent="onDrop"
      >
        <input ref="fileInput" type="file" multiple accept=".tml,.toml,.json,.yaml,.yml" class="file-input" @change="onPick" />
        <div class="upload-content" @click="$refs.fileInput.click()">
          <span class="upload-icon">&#x1F4C1;</span>
          <p>Drop the manifest and its config files here, or click to choose them</p>
        </div>
      </div>

      <div v-if="manifest || configs.length" class="file-list">
        <span v-if="manifest" class="file-chip manifest" title="Engagement manifest">&#x1F4CB; {{ manifest.name }}</span>
        <span v-for="file in configs" :key="file.name" class="file-chip">{{ file.name }}</span>
        <button class="btn-link" @click="clearFiles">Clear</button>
      </div>
      <p v-if="manifest === null && configs.length" class="hint">
        No manifest found: name it engagement.toml (or .json / .yaml), or give it a pictures list.
      </p>

      <div class="actions-row">
        <label class="details-choice">
          <input v-model="minimal" type="checkbox" />
          Minimal details (labels, kinds, severity and structure)
        </label>
        <button class="btn btn-primary" :disabled="!manifest || !configs.length || loading" @click="build">
          {{ loading ? 'Building…' : 'Build engagement' }}
        </button>
      </div>

      <div v-if="error" class="error-banner">{{ error }}</div>

      <section v-if="result" class="engagement">
        <header class="engagement-head">
          <h3>{{ result.name }}</h3>
          <p v-if="result.description">{{ result.description }}</p>
          <p class="link-count">
            {{ result.pictures.length }} pictures ·
            {{ result.links.length }} shared {{ result.links.length === 1 ? 'reference' : 'references' }}
            <button class="btn-link" :disabled="exporting" title="One offline page: a tab per picture, Also-in links" @click="exportHtml">
              {{ exporting ? 'Exporting…' : 'Export HTML' }}
            </button>
          </p>
        </header>
        <nav class="picture-tabs" role="tablist">
          <button
            v-for="picture in result.pictures"
            :key="picture.id"
            role="tab"
            :aria-selected="picture.id === active"
            :class="['picture-tab', { active: picture.id === active }]"
            @click="open(picture.id)"
          >
            {{ picture.title }}
            <span class="module">{{ moduleLabel(picture.module) }}</span>
          </button>
        </nav>
        <InteractiveSvg
          v-if="current"
          :key="current.id"
          :svg-text="current.svg"
          :model="current.model"
          :also-in="alsoIn"
          :focus-ref="focus"
          @also-in="follow"
        />
      </section>
    </div>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue'
import InteractiveSvg from './InteractiveSvg.vue'
import { crossReferences } from '../interactive/usv_interactive.js'
import { exportEngagementHtml, interactiveEngagement } from '../services/api.js'

// Passed to every panel by App.vue (unused here)
defineProps({
  apiConnected: { type: Boolean, default: false },
  apiVersion: { type: String, default: '' },
  modules: { type: [Array, Object], default: () => [] }
})

const MODULE_LABELS = {
  attack_tree: 'Attack tree',
  threat_model: 'Threat model',
  attack_graph: 'Attack graph',
  privilege_gradient: 'Privilege gradient',
  component_diagram: 'Components',
  dependency_graph: 'Dependencies',
  kill_chain: 'Kill chain',
  incident_timeline: 'Timeline',
  vuln_tree: 'Vulnerability tree',
  maestro: 'MAESTRO',
  matrix: 'Matrix',
  control_flow: 'Control flow'
}

const fileInput = ref(null)
const dragging = ref(false)
const manifest = ref(null) // File, null when none of the files is one
const configs = ref([])
const minimal = ref(false)
const loading = ref(false)
const error = ref(null)
const result = ref(null)
const active = ref(null)
const focus = ref(null)

const current = computed(() => (result.value ? result.value.pictures.find((p) => p.id === active.value) : null))

function moduleLabel(key) {
  return MODULE_LABELS[key] || key
}

// The manifest: named engagement.*, else the file that lists pictures
async function sortFiles(files) {
  const list = [...files]
  let found = list.find((f) => /^engagement\.(toml|tml|json|ya?ml)$/i.test(f.name)) || null
  result.value = null
  error.value = null
  if (!found) {
    for (const f of list) {
      let text
      try {
        text = await f.text()
      } catch (e) {
        error.value = `Could not read ${f.name}: ${e?.message || e}`
        return
      }
      if (/^\s*\[\[pictures\]\]|^\s*\[pictures\.|"pictures"\s*:|^pictures\s*:/m.test(text)) {
        found = f
        break
      }
    }
  }
  manifest.value = found
  configs.value = list.filter((f) => f !== found)
}

function onPick(event) {
  sortFiles(event.target.files || [])
}

function onDrop(event) {
  dragging.value = false
  sortFiles(event.dataTransfer.files || [])
}

function clearFiles() {
  manifest.value = null
  configs.value = []
  result.value = null
  error.value = null
  if (fileInput.value) fileInput.value.value = ''
}

async function build() {
  loading.value = true
  error.value = null
  try {
    result.value = await interactiveEngagement(manifest.value, configs.value, minimal.value ? 'minimal' : 'full')
    active.value = result.value.pictures.length ? result.value.pictures[0].id : null
    focus.value = null
  } catch (err) {
    const detail = err.response?.data?.detail
    error.value = typeof detail === 'string' ? detail : err.message || 'Could not build the engagement'
    result.value = null
  } finally {
    loading.value = false
  }
}

const exporting = ref(false)
async function exportHtml() {
  exporting.value = true
  error.value = null
  try {
    const blob = await exportEngagementHtml(manifest.value, configs.value, minimal.value ? 'minimal' : 'full')
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${(result.value.name || 'engagement').replace(/[^\w.-]+/g, '_')}.html`
    link.click()
    URL.revokeObjectURL(url)
  } catch (err) {
    error.value = err.message || 'Export failed'
  } finally {
    exporting.value = false
  }
}

function open(id) {
  active.value = id
  focus.value = null
}

// "Also in" entries for an element of the current picture, with the other picture's names
function alsoIn(r) {
  if (!result.value || !current.value) return []
  return crossReferences(result.value.links, current.value.id, r).map((x) => {
    const picture = result.value.pictures.find((p) => p.id === x.picture)
    const entry = x.type === 'node' ? picture?.model.nodes[x.id] : picture?.model.edges.find((e) => e.id === x.id)
    return {
      ...x,
      title: picture ? picture.title : x.picture,
      label: (entry && entry.label) || x.id,
      nameOnly: x.reasons.length === 1 && x.reasons[0] === 'same name', // say so: not an identifier match
      reason: `Shares ${x.reasons.join(', ')}`
    }
  })
}

function follow(item) {
  active.value = item.picture
  focus.value = { type: item.type, id: item.id } // a new object: the picture selects it once shown
}
</script>

<style scoped>
.file-list {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
  margin: 0.6rem 0;
}

.file-chip {
  padding: 0.15rem 0.55rem;
  border-radius: 999px;
  background: var(--bg-tertiary);
  color: var(--text-primary);
  font-size: 0.8rem;
}

.file-chip.manifest {
  border: 1px solid var(--accent-color, #6366f1);
}

.btn-link {
  border: none;
  background: none;
  color: var(--accent-color, #6366f1);
  cursor: pointer;
}

.hint {
  color: var(--text-secondary);
  font-size: 0.85rem;
}

.actions-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin: 0.75rem 0;
}

.details-choice {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.85rem;
  color: var(--text-secondary);
}

.error-banner {
  padding: 0.6rem 0.8rem;
  border-radius: 6px;
  background: rgba(220, 38, 38, 0.12);
  color: #fca5a5;
}

.engagement-head h3 {
  margin: 0.5rem 0 0.2rem;
}

.engagement-head p {
  margin: 0.1rem 0;
  color: var(--text-secondary);
}

.link-count {
  font-size: 0.8rem;
}

.picture-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin: 0.75rem 0;
}

.picture-tab {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  padding: 0.4rem 0.75rem;
  border: 1px solid var(--border-color);
  border-radius: 6px;
  background: var(--bg-tertiary);
  color: var(--text-primary);
  cursor: pointer;
  text-align: left;
}

.picture-tab.active {
  border-color: var(--accent-color, #6366f1);
  box-shadow: inset 0 -2px 0 var(--accent-color, #6366f1);
}

.picture-tab .module {
  font-size: 0.7rem;
  color: var(--text-secondary);
}
</style>
