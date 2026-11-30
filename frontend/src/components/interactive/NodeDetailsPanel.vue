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
      <button
        v-if="details.group"
        class="chip chip-muted chip-link"
        title="Show this group"
        @click="$emit('navigate', { type: 'group', id: details.groupId })"
      >
        in {{ details.group }}
      </button>
      <span v-if="details.members !== null" class="chip chip-muted">{{ details.members }} members</span>
    </div>

    <div v-if="details.type === 'node' && (canFocus || canFold || reach.out || reach.in)" class="actions">
      <button v-if="canFocus" class="action-btn" @click="$emit('neighbours', 1)">Neighbours</button>
      <button v-if="canFocus" class="action-btn" @click="$emit('neighbours', 2)">2 hops</button>
      <button v-if="reach.out" class="action-btn" title="Everything this node leads to, with hop counts" @click="$emit('reach', 'out')">
        Reaches →
      </button>
      <button v-if="reach.in" class="action-btn" title="Everything that leads to this node, with hop counts" @click="$emit('reach', 'in')">
        ← Reached from
      </button>
      <button v-if="canFold" class="action-btn" @click="$emit('toggle-fold')">{{ folded ? 'Expand' : 'Collapse' }}</button>
    </div>

    <!-- What-if: take this element out of the scenario's picture [IV7.5] -->
    <div v-if="whatIf && (whatIf.label || whatIf.state)" class="actions">
      <button
        v-if="whatIf.label"
        class="action-btn"
        :class="{ 'whatif-on': whatIf.state === 'removed' }"
        title="What if: recompute attack paths and reachability without it"
        @click="$emit('what-if')"
      >
        {{ whatIf.state === 'removed' ? `Undo: ${whatIf.label}` : whatIf.label }}
      </button>
      <span v-if="whatIf.state === 'dependent'" class="chip chip-muted">Out: needs a removed element</span>
    </div>

    <p v-if="details.type === 'edge'" class="edge-ends">
      <button class="ref" @click="$emit('navigate', { type: 'node', id: details.fromId })">{{ details.from }}</button>
      →
      <button class="ref" @click="$emit('navigate', { type: 'node', id: details.toId })">{{ details.to }}</button>
    </p>
    <p v-if="details.description" class="description">
      <template v-for="(part, i) in linkify(details.description)" :key="i">
        <a v-if="part.href" :href="part.href" target="_blank" rel="noopener noreferrer">{{ part.text }}</a>
        <template v-else>{{ part.text }}</template>
      </template>
    </p>

    <dl v-if="details.fields.length" class="fields">
      <template v-for="(field, i) in details.fields" :key="`f${i}`">
        <dt>{{ field.label }}</dt>
        <dd>
          <a v-if="safeHref(field.value)" :href="safeHref(field.value)" target="_blank" rel="noopener noreferrer">{{
            field.value
          }}</a>
          <template v-for="(part, k) in linkify(field.value)" v-else :key="k">
            <a v-if="part.href" :href="part.href" target="_blank" rel="noopener noreferrer">{{ part.text }}</a>
            <template v-else>{{ part.text }}</template>
          </template>
        </dd>
      </template>
    </dl>

    <section v-for="(list, i) in details.lists" :key="`l${i}`" class="list">
      <h5>{{ list.label }} <span class="count">{{ list.items.length }}</span></h5>
      <ul>
        <li v-for="(item, j) in list.items" :key="j" :class="{ mitigated: threatAt(list, j)?.mitigated }">
          <template v-for="(part, k) in linkify(item)" :key="k">
            <a v-if="part.href" :href="part.href" target="_blank" rel="noopener noreferrer">{{ part.text }}</a>
            <template v-else>{{ part.text }}</template>
          </template>
          <button v-if="threatAt(list, j)" class="mitigate-btn" @click="$emit('mitigate', threatAt(list, j).id)">
            {{ threatAt(list, j).mitigated ? 'Undo' : 'Mitigate' }}
          </button>
        </li>
      </ul>
    </section>

    <!-- What-if on threat models: without the threat texts (minimal model), the ids [IV7.7] -->
    <section v-if="threats.length && !details.lists.some((l) => l.label === 'Threats')" class="list">
      <h5>Threats <span class="count">{{ threats.length }}</span></h5>
      <ul>
        <li v-for="t in threats" :key="t.id" :class="{ mitigated: t.mitigated }">
          {{ t.category }} · {{ t.id }}<template v-if="t.cvss !== null"> (CVSS {{ t.cvss.toFixed(1) }})</template>
          <button class="mitigate-btn" @click="$emit('mitigate', t.id)">{{ t.mitigated ? 'Undo' : 'Mitigate' }}</button>
        </li>
      </ul>
    </section>

    <!-- Engagements: the same identifier or name in other pictures [IV7.11] -->
    <section v-if="alsoIn.length" class="list">
      <h5>Also in <span class="count">{{ alsoIn.length }}</span></h5>
      <ul class="refs">
        <li v-for="item in alsoIn" :key="`${item.picture}/${item.id}`">
          <button class="ref" :title="item.reason" @click="$emit('also-in', item)">{{ item.title }} · {{ item.label }}<span v-if="item.nameOnly" class="name-only"> (same name)</span></button>
        </li>
      </ul>
    </section>

    <!-- Cross-references: follow a connection or a member [IV6.4] -->
    <section v-for="block in refBlocks" :key="block.title" class="list">
      <h5>{{ block.title }} <span class="count">{{ block.items.length }}</span></h5>
      <ul class="refs">
        <li v-for="item in block.items" :key="item.id">
          <button class="ref" @click="$emit('navigate', { type: 'node', id: item.id })">{{ item.label }}</button>
        </li>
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
import { linkify, safeHref } from '../../interactive/usv_interactive.js'

const props = defineProps({
  details: { type: Object, required: true }, // describe() result
  canFocus: { type: Boolean, default: true },
  canFold: { type: Boolean, default: false },
  folded: { type: Boolean, default: false },
  reach: { type: Object, default: () => ({ out: false, in: false }) }, // directions reach() can follow
  whatIf: { type: Object, default: null }, // {label, state} from whatIfAction() / whatIfState()
  threats: { type: Array, default: () => [] }, // threatsOf(): same order as the "Threats" list
  alsoIn: { type: Array, default: () => [] } // [{picture, title, type, id, label, nameOnly, reason}] in other pictures
})
defineEmits(['close', 'neighbours', 'reach', 'what-if', 'mitigate', 'also-in', 'toggle-fold', 'navigate'])

// The threat behind a "Threats" line, when the model lists one per line
function threatAt(list, index) {
  return list.label === 'Threats' && props.threats.length === list.items.length ? props.threats[index] : null
}

const refBlocks = computed(() =>
  [
    { title: 'Connects to', items: (props.details.connections || {}).to || [] },
    { title: 'Connected from', items: (props.details.connections || {}).from || [] },
    { title: 'Members', items: props.details.memberList || [] }
  ].filter((block) => block.items.length)
)

const typeLabel = computed(() => ({ node: 'Node', edge: 'Connection', group: 'Group' })[props.details.type] || '')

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
  flex-wrap: wrap;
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

.list li.mitigated {
  text-decoration: line-through;
  opacity: 0.6;
}

.mitigate-btn {
  margin-left: 0.4rem;
  padding: 0 0.4rem;
  border: 1px solid var(--border-color);
  border-radius: 4px;
  background: var(--bg-tertiary);
  color: var(--text-primary);
  font-size: 0.7rem;
  cursor: pointer;
  text-decoration: none;
}

.action-btn.whatif-on {
  border-color: #dc2626;
  color: #dc2626;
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

.list a,
.description a {
  color: var(--primary);
}

.refs {
  list-style: none;
  padding-left: 0 !important;
}

.ref,
.chip-link {
  border: none;
  background: transparent;
  color: var(--primary);
  cursor: pointer;
  padding: 0;
  font: inherit;
  text-align: left;
}

.ref .name-only {
  color: var(--text-secondary);
  font-style: italic;
}

.ref:hover,
.chip-link:hover {
  text-decoration: underline;
}

.chip-link {
  padding: 0.1rem 0.45rem;
  background: var(--bg-tertiary);
}

.empty {
  color: var(--text-muted);
  font-style: italic;
}
</style>
