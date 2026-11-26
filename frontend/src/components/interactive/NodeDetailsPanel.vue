<!--
  VULNEX -Universal Security Visualization Library-

  File: NodeDetailsPanel.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Details of the selected node, edge or group [IV1.8]. Generic: it renders
  the display-ready data from usv_interactive's describe() (fields, lists,
  facets), so no module needs its own panel. Text only: model strings are
  interpolated, never v-html, and only http(s) values become links.
-->
<template>
  <aside class="details-panel" aria-live="polite">
    <header class="details-header">
      <div class="details-title">
        <span class="details-type">{{ typeLabel }}</span>
        <h4>{{ details.title }}</h4>
      </div>
      <button class="close-btn" title="Close (Esc)" @click="$emit('close')">×</button>
    </header>

    <div class="chips">
      <span v-if="details.kind" class="chip">{{ details.kind }}</span>
      <span v-if="details.severity" class="chip" :class="`sev-${details.severity}`">{{ details.severity }}</span>
      <span v-if="details.cvss !== null" class="chip">CVSS {{ details.cvss.toFixed(1) }}</span>
      <span v-if="details.group" class="chip chip-muted">in {{ details.group }}</span>
      <span v-if="details.members !== null" class="chip chip-muted">{{ details.members }} members</span>
    </div>

    <div v-if="details.type === 'node' && (canFocus || canFold)" class="actions">
      <button v-if="canFocus" class="action-btn" @click="$emit('neighbours', 1)">Neighbours</button>
      <button v-if="canFocus" class="action-btn" @click="$emit('neighbours', 2)">2 hops</button>
      <button v-if="canFold" class="action-btn" @click="$emit('toggle-fold')">{{ folded ? 'Expand' : 'Collapse' }}</button>
    </div>

    <p v-if="showEnds" class="edge-ends">{{ details.from }} → {{ details.to }}</p>
    <p v-if="details.description" class="description">{{ details.description }}</p>

    <dl v-if="details.fields.length" class="fields">
      <template v-for="(field, i) in details.fields" :key="`f${i}`">
        <dt>{{ field.label }}</dt>
        <dd>
          <a v-if="safeHref(field.value)" :href="safeHref(field.value)" target="_blank" rel="noopener noreferrer">{{
            field.value
          }}</a>
          <template v-else>{{ field.value }}</template>
        </dd>
      </template>
    </dl>

    <section v-for="(list, i) in details.lists" :key="`l${i}`" class="list">
      <h5>{{ list.label }} <span class="count">{{ list.items.length }}</span></h5>
      <ul>
        <li v-for="(item, j) in list.items" :key="j">{{ item }}</li>
      </ul>
    </section>

    <div v-if="facetEntries.length || details.tags.length" class="chips facets">
      <span v-for="[name, value] in facetEntries" :key="name" class="chip chip-muted">{{ name }}: {{ value }}</span>
      <span v-for="tag in details.tags" :key="tag" class="chip chip-muted">#{{ tag }}</span>
    </div>

    <p v-if="!hasDetails" class="empty">No further details in the model.</p>
  </aside>
</template>

<script setup>
import { computed } from 'vue'
import { safeHref } from '../../interactive/usv_interactive.js'

const props = defineProps({
  details: { type: Object, required: true }, // describe() result
  canFocus: { type: Boolean, default: true },
  canFold: { type: Boolean, default: false },
  folded: { type: Boolean, default: false }
})
defineEmits(['close', 'neighbours', 'toggle-fold'])

const typeLabel = computed(() => ({ node: 'Node', edge: 'Connection', group: 'Group' })[props.details.type] || '')

// An unlabelled edge is already titled "from → to"
const showEnds = computed(
  () => props.details.type === 'edge' && props.details.title !== `${props.details.from} → ${props.details.to}`
)

const facetEntries = computed(() =>
  Object.entries(props.details.facets || {}).map(([name, value]) => [name, Array.isArray(value) ? value.join(', ') : value])
)

const hasDetails = computed(
  () =>
    props.details.description ||
    props.details.fields.length ||
    props.details.lists.length ||
    props.details.tags.length ||
    facetEntries.value.length
)
</script>

<style scoped>
.details-panel {
  width: 320px;
  max-height: 100%;
  overflow-y: auto;
  padding: 0.75rem 1rem;
  background: var(--bg-secondary);
  color: var(--text-primary);
  border-left: 1px solid var(--border-color);
  font-size: 0.85rem;
}

.details-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 0.5rem;
}

.details-type {
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}

.details-title h4 {
  margin: 0.1rem 0 0;
  font-size: 1rem;
  word-break: break-word;
}

.close-btn {
  border: none;
  background: transparent;
  color: var(--text-secondary);
  font-size: 1.3rem;
  line-height: 1;
  cursor: pointer;
}

.chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.3rem;
  margin: 0.5rem 0;
}

.chip {
  padding: 0.1rem 0.45rem;
  border-radius: 999px;
  background: var(--bg-tertiary);
  font-size: 0.72rem;
}

.chip-muted {
  color: var(--text-secondary);
}

.sev-critical {
  background: #7c3aed;
}
.sev-high {
  background: var(--danger);
}
.sev-medium {
  background: var(--warning);
  color: #111827;
}
.sev-low {
  background: #ca8a04;
  color: #111827;
}

.actions {
  display: flex;
  gap: 0.4rem;
  margin: 0.4rem 0;
}

.action-btn {
  padding: 0.2rem 0.6rem;
  border: 1px solid var(--border-color);
  border-radius: 4px;
  background: var(--bg-tertiary);
  color: var(--text-primary);
  cursor: pointer;
  font-size: 0.75rem;
}

.edge-ends,
.description {
  margin: 0.4rem 0;
  color: var(--text-secondary);
  white-space: pre-wrap;
}

.fields {
  display: grid;
  grid-template-columns: max-content 1fr;
  gap: 0.25rem 0.75rem;
  margin: 0.5rem 0;
}

.fields dt {
  color: var(--text-muted);
}

.fields dd {
  margin: 0;
  word-break: break-word;
}

.fields a {
  color: var(--primary);
}

.list h5 {
  margin: 0.6rem 0 0.2rem;
  font-size: 0.8rem;
}

.list .count {
  color: var(--text-muted);
  font-weight: normal;
}

.list ul {
  margin: 0;
  padding-left: 1.1rem;
}

.list li {
  margin: 0.15rem 0;
  word-break: break-word;
}

.empty {
  color: var(--text-muted);
  font-style: italic;
}
</style>
