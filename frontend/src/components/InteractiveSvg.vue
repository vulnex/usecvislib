<!--
  VULNEX -Universal Security Visualization Library-

  File: InteractiveSvg.vue
  Author: Simon Roses Femerling
  Created: 2026-08-08
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Inline renderer for SVG-engine output (render_engine=svg).

  Sanitizes the SVG text with DOMPurify (defense in depth - the engine
  already guarantees no active content) before injecting it into the DOM,
  adds zoom/pan, and drives the shared interaction core
  (../interactive/usv_interactive.js) with the picture's interactive model:
  hover tooltips and a details panel for nodes, edges and groups [IV1.7];
  search, filters, neighbour focus and attack paths [IV2.4, IV2.5];
  module overlays and attack-tree folding [IV3.2-IV3.7]; reachability
  with hop counts [IV7.3]; what-if scenarios with their summary [IV7.5].
  Without a model (older API) it still selects through the SVG contract.
  Raster formats and Graphviz-engine SVG keep using ZoomableImage.
-->
<template>
  <div class="interactive-svg-wrapper" tabindex="0" @keydown.esc="clearSelection" @keydown="onKey">
    <div class="zoom-controls">
      <button class="zoom-btn" @click="zoomOut" :disabled="zoom <= minZoom" title="Zoom Out">
        <span>−</span>
      </button>
      <span class="zoom-level">{{ Math.round(zoom * 100) }}%</span>
      <button class="zoom-btn" @click="zoomIn" :disabled="zoom >= maxZoom" title="Zoom In">
        <span>+</span>
      </button>
      <button class="zoom-btn reset-btn" @click="resetZoom" :disabled="zoom === fitZoom && !isPanned" title="Fit to view">
        <span>⟲</span>
      </button>
      <!-- One row: search, Filters, View, Paths; their rows open on demand -->
      <GraphToolbar
        v-if="viewState"
        ref="toolbar"
        :model="model"
        :state="viewState"
        :cursor="cursor"
        :has-view="overlayList.length > 0 || canFold || !!(model && model.views && model.views.metrics)"
        :has-paths="!!(model && (model.views?.attack_paths || model.views?.paths || pathProvider))"
        :open="openPanel"
        @toggle="(name) => (openPanel = openPanel === name ? null : name)"
        @search="onSearch"
        @filter="onFilter"
        @cycle="onCycle"
        @neighbours="(depth) => focusNeighbours(depth)"
        @reach="showReach"
        @path="onPath"
        @reset="onReset"
      />
      <span v-if="!model" class="view-only" title="This API returned no interactive model">view only</span>
      <span v-if="exportHtml" class="export">
        <button class="export-btn" :disabled="exporting" title="One offline HTML file with this view" @click="downloadHtml('full')">
          {{ exporting ? 'Exporting…' : 'Export HTML' }}
        </button>
        <button
          class="export-btn"
          :disabled="exporting"
          title="Labels, kinds, severity and structure only: for sharing outside the team"
          @click="downloadHtml('minimal')"
        >
          minimal
        </button>
        <button
          v-if="reportable"
          class="export-btn"
          :class="{ active: showReport }"
          title="The page as a report: findings, title, classification banner, footer, logo"
          @click="showReport = !showReport"
        >
          Report ▾
        </button>
      </span>
    </div>
    <OverlayToggles
      v-if="viewState"
      v-show="openPanel === 'view'"
      :overlays="overlayList"
      :state="viewState"
      :metrics="model && model.views ? model.views.metrics : null"
      :can-fold="canFold"
      @overlay="onOverlay"
      @fold="onFold"
    />
    <PathPicker
      v-if="model && (model.views?.attack_paths || model.views?.paths || pathProvider)"
      v-show="openPanel === 'paths'"
      ref="pathPicker"
      :model="model"
      :path-provider="pathProvider"
      :local-search="localSearch"
      :scenario-key="scenarioKey"
      @path="onPath"
    />
    <ReportForm v-if="exportHtml && reportable" v-show="showReport" :busy="exporting" :error="reportError" @export="downloadReport" />
    <ScenarioBar v-if="viewState && viewState.whatIf" :state="viewState.whatIf" :model="model" @reset="controllerRef && controllerRef.whatIf(null)" />
    <div class="interactive-body">
      <div
        class="svg-viewport"
        ref="viewport"
        @wheel.prevent="handleWheel"
        @mousedown="startDrag"
        @mousemove="drag"
        @mouseup="endDrag"
        @mouseleave="endDrag"
        @click.capture="swallowDragClick"
        :class="{ dragging: isDragging, 'can-drag': zoom > 1 }"
      >
        <div class="svg-stage" ref="stage" :style="stageStyle" v-html="sanitizedSvg"></div>
        <NodeTooltip v-if="tooltip" :details="tooltip.details" :x="tooltip.x" :y="tooltip.y" />
        <!-- Screen readers hear the node the arrow keys move to -->
        <div class="sr-only" aria-live="polite">{{ announcement }}</div>
      </div>
      <NodeDetailsPanel
        v-if="details"
        :details="details"
        @close="clearSelection"
        @neighbours="(depth) => focusNeighbours(depth)"
        @reach="showReach"
        :reach="reachable"
        :what-if="whatIfInfo"
        :threats="threatList"
        :also-in="alsoInList"
        @also-in="(item) => emit('also-in', item)"
        @mitigate="(id) => controllerRef && controllerRef.toggleMitigated(id)"
        @what-if="controllerRef && controllerRef.toggleWhatIf({ type: details.type, id: details.id })"
        @navigate="navigateTo"
        :can-fold="canFold && details.type === 'node' && !!controllerRef && controllerRef.canCollapse(details.id)"
        :folded="viewState && viewState.collapsed.includes(details.id)"
        @toggle-fold="controllerRef && controllerRef.toggleCollapse(details.id)"
      />
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import DOMPurify from 'dompurify'
import { attach } from '../interactive/usv_interactive.js'
import '../interactive/usv_interactive.css'
import GraphToolbar from './interactive/GraphToolbar.vue'
import NodeDetailsPanel from './interactive/NodeDetailsPanel.vue'
import ScenarioBar from './interactive/ScenarioBar.vue'
import ReportForm from './interactive/ReportForm.vue'
import NodeTooltip from './interactive/NodeTooltip.vue'
import OverlayToggles from './interactive/OverlayToggles.vue'
import PathPicker from './interactive/PathPicker.vue'

const props = defineProps({
  svgText: { type: String, required: true },
  model: { type: Object, default: null }, // interactive model from /interactive/<module>
  pathProvider: { type: Function, default: null }, // (source, target) => Promise<node-id paths> (attack graphs)
  exportHtml: { type: Function, default: null }, // (details) => Promise<Blob>: the interactive HTML page
  // Engagements [IV7.11]: the same thing in other pictures, (ref) => [{picture, title, id, type, label, kind}]
  alsoIn: { type: Function, default: null },
  reportable: { type: Boolean, default: true }, // exportHtml(details, report) can make a report
  focusRef: { type: Object, default: null } // select and show this element once the picture is ready
})

const emit = defineEmits(['node-click', 'select', 'also-in'])

// Zoom/pan state (same model as ZoomableImage)
const zoom = ref(1)
const minZoom = 0.25
const maxZoom = 5
const zoomStep = 0.25
const panX = ref(0)
const panY = ref(0)
const isDragging = ref(false)
const dragStart = ref({ x: 0, y: 0 })
const panStart = ref({ x: 0, y: 0 })
const viewport = ref(null)
const stage = ref(null)

// Interaction state, fed by the core's events
const details = ref(null)
const tooltip = ref(null)
const viewState = ref(null)
const cursor = ref(-1)
const toolbar = ref(null)
const pathPicker = ref(null)
const overlayList = ref([])
const exporting = ref(false)
const announcement = ref('')
const openPanel = ref(null) // 'view' | 'paths' | null
const fitZoom = ref(1)
const canFold = ref(false)
// shallowRef: the template reads controller.canCollapse(), the controller itself isn't reactive state
const controllerRef = shallowRef(null)
let controller = null
let dragMoved = false

const isPanned = computed(() => panX.value !== 0 || panY.value !== 0)

const sanitizedSvg = computed(() =>
  DOMPurify.sanitize(props.svgText, {
    USE_PROFILES: { svg: true, svgFilters: true },
    ADD_TAGS: ['style'],
    FORBID_TAGS: ['script', 'foreignObject'],
    FORBID_ATTR: ['onerror', 'onload', 'onclick']
  })
)

const stageStyle = computed(() => ({
  transform: `scale(${zoom.value}) translate(${panX.value / zoom.value}px, ${panY.value / zoom.value}px)`,
  transformOrigin: 'center center',
  cursor: zoom.value > 1 ? (isDragging.value ? 'grabbing' : 'grab') : 'default'
}))

function zoomIn() {
  zoom.value = Math.round(Math.min(zoom.value + zoomStep, maxZoom) * 100) / 100
}

function zoomOut() {
  zoom.value = Math.round(Math.max(zoom.value - zoomStep, minZoom) * 100) / 100
}

// Back to the whole picture
function resetZoom() {
  zoom.value = fitZoom.value
  panX.value = 0
  panY.value = 0
}

// Open showing the whole picture: shrink a picture taller than the viewport [IV6.2]
async function fitView() {
  zoom.value = 1
  panX.value = 0
  panY.value = 0
  await nextTick()
  const svg = stage.value && stage.value.querySelector('svg')
  if (!svg || !viewport.value) return
  const height = svg.getBoundingClientRect().height
  const room = viewport.value.clientHeight - 32
  fitZoom.value = height > room && room > 0 ? Math.max(minZoom, Math.floor((room / height) * 100) / 100) : 1
  zoom.value = fitZoom.value
}

function handleWheel(event) {
  const delta = event.deltaY > 0 ? -zoomStep : zoomStep
  zoom.value = Math.round(Math.max(minZoom, Math.min(maxZoom, zoom.value + delta)) * 100) / 100
  if (zoom.value <= 1) {
    panX.value = 0
    panY.value = 0
  }
}

function startDrag(event) {
  dragMoved = false
  if (zoom.value <= 1) return
  isDragging.value = true
  dragStart.value = { x: event.clientX, y: event.clientY }
  panStart.value = { x: panX.value, y: panY.value }
}

function drag(event) {
  if (!isDragging.value) return
  const dx = event.clientX - dragStart.value.x
  const dy = event.clientY - dragStart.value.y
  if (Math.abs(dx) + Math.abs(dy) > 3) dragMoved = true
  panX.value = panStart.value.x + dx
  panY.value = panStart.value.y + dy
}

function endDrag() {
  isDragging.value = false
}

// The click that ends a pan is not a selection
function swallowDragClick(event) {
  if (dragMoved) {
    event.stopPropagation()
    dragMoved = false
  }
}

function clearSelection() {
  if (controller) controller.clear()
}

function detach() {
  if (controller) controller.destroy()
  controller = null
  details.value = null
  tooltip.value = null
  viewState.value = null
  cursor.value = -1
  overlayList.value = []
  canFold.value = false
  controllerRef.value = null
}

// Centre a node in the viewport (Enter on a search match, a new path)
function panTo(id) {
  const el = controller && controller.element({ type: 'node', id })
  if (!el || !viewport.value) return
  const box = el.getBoundingClientRect()
  const view = viewport.value.getBoundingClientRect()
  panX.value += view.left + view.width / 2 - (box.left + box.width / 2)
  panY.value += view.top + view.height / 2 - (box.top + box.height / 2)
}

function onSearch(text) {
  cursor.value = -1
  controller.search(text)
}

function onFilter(name, values) {
  cursor.value = -1
  controller.filter(name, values)
}

function onCycle(step) {
  const matches = viewState.value && viewState.value.matches
  if (!matches || !matches.length) return
  cursor.value = (cursor.value + step + matches.length) % matches.length
  const id = matches[cursor.value]
  controller.select({ type: 'node', id })
  panTo(id)
}

function focusNeighbours(depth) {
  if (!controller) return
  const selected = controller.selected
  controller.neighbours(depth && selected && selected.type === 'node' ? selected.id : null, { depth: depth || 1 })
}

// Reachability is for directed graphs; attack trees fold instead
const reachable = computed(() => {
  const d = details.value
  const c = controllerRef.value
  if (!c || !d || d.type !== 'node' || canFold.value) return { out: false, in: false }
  return { out: c.canReach(d.id, 'out'), in: c.canReach(d.id, 'in') }
})

// What-if action on the selected element (viewState: re-read after each change)
const whatIfInfo = computed(() => {
  const d = details.value
  const c = controllerRef.value
  if (!c || !d || !viewState.value) return null
  const r = { type: d.type, id: d.id }
  return { label: c.whatIfAction(r), state: c.whatIfState(r) }
})

// Attack paths are searched in the browser, so they follow the what-if scenario
const localSearch = computed(() => {
  const c = controllerRef.value
  const searchable = props.model && (props.model.module === 'attackgraph' || props.model.views?.path_search)
  return c && searchable ? (s, t) => c.findPaths(s, t) : null
})
const scenarioKey = computed(() => {
  const w = viewState.value && viewState.value.whatIf
  return w ? JSON.stringify([w.removeNodes, w.removeEdges]) : ''
})

const threatList = computed(() => {
  const d = details.value
  const c = controllerRef.value
  return c && d && viewState.value ? c.threatsOf({ type: d.type, id: d.id }) : []
})

function showReach(direction) {
  if (!controller) return
  const selected = controller.selected
  controller.reach(direction && selected && selected.type === 'node' ? selected.id : null, { direction: direction || 'out' })
}

function onPath(ids) {
  if (!controller) return
  controller.showPath(ids)
  if (ids && ids.length) panTo(ids[0])
}

function onOverlay(name, keys) {
  cursor.value = -1
  controller.overlay(name, keys)
}

// depth: fold everything below that depth; null: expand all
function onFold(depth) {
  if (depth) controller.collapseToDepth(depth)
  else controller.expandAll()
}

// The interactive page of this picture, as one offline file
async function downloadHtml(details, report = null) {
  exporting.value = true
  try {
    const blob = await props.exportHtml(details, report)
    const name = (props.model && props.model.title ? props.model.title : 'visualization').replace(/[^\w.-]+/g, '_')
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${name}${report ? '-report' : details === 'minimal' ? '-minimal' : ''}.html`
    link.click()
    URL.revokeObjectURL(url)
  } finally {
    exporting.value = false
  }
}

// Report export [IV7.13]: the API's message when it refuses (a bad logo, too large...)
const showReport = ref(false)
const reportError = ref('')
async function downloadReport(report) {
  reportError.value = ''
  try {
    await downloadHtml('full', report)
  } catch (err) {
    let detail = err.response && err.response.data
    if (detail instanceof Blob) {
      try {
        detail = JSON.parse(await detail.text())
      } catch {
        detail = null
      }
    }
    reportError.value = (detail && typeof detail.detail === 'string' && detail.detail) || err.message || 'Export failed'
  }
}

// Follow a cross-reference from the details panel: select it and bring it into view
function navigateTo(ref) {
  if (!controller || !ref) return
  controller.select(ref)
  if (ref.type === 'node') panTo(ref.id)
}

function onReset() {
  cursor.value = -1
  controller.reset()
  if (pathPicker.value) pathPicker.value.clear()
}

// "/" jumps to the search box, as in most search UIs
function onKey(event) {
  if (event.key === '/' && !/^(INPUT|SELECT|TEXTAREA)$/.test(event.target.tagName) && toolbar.value) {
    event.preventDefault()
    toolbar.value.focusSearch()
  }
}

async function connect() {
  detach()
  await nextTick()
  const svg = stage.value && stage.value.querySelector('svg')
  if (!svg || svg.getAttribute('data-usv-engine') !== 'svg') return
  controller = attach(svg, props.model)
  controllerRef.value = controller
  openPanel.value = null
  await fitView()
  viewState.value = controller.state()
  overlayList.value = controller.overlays()
  // Folding suits trees: parent -> child edges with nothing drawn sideways
  canFold.value = svg.getAttribute('data-usv-module') === 'attacktrees'
  controller.on('view', (state) => {
    viewState.value = state
  })
  controller.on('focus', (_ref, label) => {
    announcement.value = label || ''
  })
  controller.on('select', (selected) => {
    details.value = selected ? controller.describe(selected) : null
    // Without a model, still show what the SVG contract names
    if (selected && !details.value) {
      const el = controller.element(selected)
      details.value = {
        type: selected.type,
        id: selected.id,
        title: (el && el.getAttribute('data-label')) || selected.id,
        kind: (el && el.getAttribute('data-kind')) || '',
        severity: null,
        cvss: null,
        group: null,
        description: null,
        fields: [],
        lists: [],
        tags: [],
        facets: {},
        members: null
      }
    }
    emit('select', selected)
    if (selected && selected.type === 'node') {
      const el = controller.element(selected)
      emit('node-click', {
        nodeId: selected.id,
        label: el && el.getAttribute('data-label'),
        cvss: el && el.getAttribute('data-cvss')
      })
    }
  })
  controller.on('hover', (hovered, at) => {
    const info = hovered && at ? controller.describe(hovered) : null
    if (!info || !viewport.value) {
      tooltip.value = null
      return
    }
    const box = viewport.value.getBoundingClientRect()
    tooltip.value = { details: info, x: at.clientX - box.left, y: at.clientY - box.top }
  })
  if (props.focusRef) navigateTo(props.focusRef)
}

// A cross-picture link landing on this picture while it is already shown
watch(
  () => props.focusRef,
  (r) => {
    if (r && controller) navigateTo(r)
  }
)

const alsoInList = computed(() => (props.alsoIn && details.value ? props.alsoIn({ type: details.value.type, id: details.value.id }) : []))

watch(
  () => [props.svgText, props.model],
  () => {
    connect()
  },
  { immediate: true }
)

onBeforeUnmount(detach)
</script>

<style scoped>
.interactive-svg-wrapper {
  background: white;
  border-radius: var(--border-radius);
  overflow: hidden;
}

.zoom-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 1rem;
  background: #f5f5f5;
  border-bottom: 1px solid #e0e0e0;
}

.zoom-btn {
  width: 28px;
  height: 28px;
  border: 1px solid #ccc;
  border-radius: 4px;
  background: white;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 16px;
  font-weight: bold;
  color: #333;
  transition: all 0.15s ease;
}

.zoom-btn:hover:not(:disabled) {
  background: #e8e8e8;
  border-color: #999;
}

.zoom-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.zoom-btn span {
  line-height: 1;
}

.reset-btn span {
  font-size: 14px;
}

.zoom-level {
  min-width: 50px;
  text-align: center;
  font-size: 0.85rem;
  font-weight: 500;
  color: #555;
  font-family: monospace;
}

.svg-viewport {
  padding: 1rem;
  overflow: hidden;
  max-height: 550px;
  min-height: 200px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: white;
}

.svg-viewport.can-drag {
  cursor: grab;
}

.svg-viewport.dragging {
  cursor: grabbing;
}

.svg-stage {
  transition: transform 0.1s ease-out;
  max-width: 100%;
}

.svg-viewport.dragging .svg-stage {
  transition: none;
}

.svg-stage :deep(svg) {
  max-width: 100%;
  height: auto;
  display: block;
}

.interactive-svg-wrapper:focus {
  outline: none;
}

.interactive-body {
  display: flex;
  align-items: stretch;
  max-height: 600px;
}

.interactive-body .svg-viewport {
  position: relative;
  flex: 1;
  min-width: 0;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
}

.export {
  display: inline-flex;
  gap: 0.25rem;
  margin-left: 0.5rem;
}

.export-btn {
  padding: 0.2rem 0.55rem;
  border: 1px solid #ccc;
  border-radius: 4px;
  background: white;
  cursor: pointer;
  font-size: 0.78rem;
}

.export-btn:disabled {
  opacity: 0.5;
  cursor: wait;
}

.view-only {
  margin-left: auto;
  font-size: 0.8rem;
  color: #666;
}

.view-only {
  padding: 0.1rem 0.5rem;
  border-radius: 999px;
  background: #eef2f7;
}
</style>
