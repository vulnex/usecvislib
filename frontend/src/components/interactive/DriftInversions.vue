<!--
  VULNEX -Universal Security Visualization Library-

  File: DriftInversions.vue
  Author: Simon Roses Femerling
  Created: 2026-12-02
  Last Modified: 2026-12-02
  Version: 0.7.1
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->

<!--
  Privilege-gradient drift: the inversions the new version adds, fixes and
  changes (the /interactive/drift "inversions" object). A row selects its
  connection in the drift picture: emits select({type: 'edge', id}).
-->
<template>
  <div class="drift-inversions">
    <h4>Privilege inversions</h4>
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Connection</th>
          <th>Zones</th>
          <th>Trust gap</th>
          <th>Severity</th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="row in rows"
          :key="`${row.status}:${row.from}>${row.to}:${row.label}`"
          :class="['status-' + row.status, { clickable: row.edgeId }]"
          :tabindex="row.edgeId ? 0 : -1"
          @click="pick(row)"
          @keydown.enter="pick(row)"
        >
          <td><span class="status">{{ STATUS_LABELS[row.status] }}</span></td>
          <td>
            {{ row.fromLabel }} → {{ row.toLabel }}
            <span v-if="row.label" class="muted"> ({{ row.label }})</span>
          </td>
          <td>{{ row.fromZone }} → {{ row.toZone }}</td>
          <td>{{ row.gap }}</td>
          <td>{{ row.severity }}</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  inversions: { type: Object, required: true }, // {new: [...], fixed: [...], changed: [...]}
  model: { type: Object, default: null } // the drift picture's interactive model (edge ids, labels)
})

const emit = defineEmits(['select'])

const STATUS_LABELS = { new: 'New', changed: 'Changed', fixed: 'Fixed' }
const ORDER = ['new', 'changed', 'fixed']

function nodeLabel (id) {
  return (props.model && props.model.nodes && props.model.nodes[id] && props.model.nodes[id].label) || id
}

function edgeId (from, to) {
  const edges = (props.model && props.model.edges) || []
  const edge = edges.find((e) => e.from === from && e.to === to)
  return edge ? edge.id : null
}

const rows = computed(() =>
  ORDER.flatMap((status) =>
    (props.inversions[status] || []).map((inv) => ({
      status,
      from: inv.from,
      to: inv.to,
      fromLabel: nodeLabel(inv.from),
      toLabel: nodeLabel(inv.to),
      label: inv.label || '',
      fromZone: inv.from_zone || '',
      toZone: inv.to_zone || '',
      gap: status === 'changed' ? `${inv.old_trust_gap} → ${inv.new_trust_gap}` : inv.trust_gap,
      severity: status === 'changed' ? `${inv.old_severity} → ${inv.new_severity}` : inv.severity,
      edgeId: edgeId(inv.from, inv.to)
    }))
  )
)

function pick (row) {
  if (row.edgeId) emit('select', { type: 'edge', id: row.edgeId })
}
</script>

<style scoped>
.drift-inversions {
  margin-top: 1rem;
}

h4 {
  margin: 0 0 0.5rem;
  font-size: 0.95rem;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}

th,
td {
  padding: 0.4rem 0.6rem;
  border-bottom: 1px solid var(--border-color);
  text-align: left;
}

th {
  color: var(--text-secondary);
  font-weight: 500;
}

tr.clickable {
  cursor: pointer;
}

tr.clickable:hover,
tr.clickable:focus {
  background: var(--bg-tertiary);
  outline: none;
}

.status {
  padding: 0.1rem 0.5rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 600;
}

.status-new .status {
  background: rgba(239, 68, 68, 0.2);
  color: #fca5a5;
}

.status-changed .status {
  background: rgba(245, 158, 11, 0.2);
  color: #fcd34d;
}

.status-fixed .status {
  background: rgba(16, 185, 129, 0.2);
  color: #6ee7b7;
}

.muted {
  color: var(--text-secondary);
}
</style>
