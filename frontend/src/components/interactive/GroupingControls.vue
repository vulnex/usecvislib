<!--
  VULNEX -Universal Security Visualization Library-

  File: GroupingControls.vue
  Author: Simon Roses Femerling
  Created: 2026-12-02
  Last Modified: 2026-12-02
  Version: 0.7.1
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->

<!--
  Grouping options of attack graphs and privilege gradients: group by,
  collapse (as in the file, none, all, auto up to a node count, or picked
  groups), and for privilege gradients keeping inversions drawn next to a
  collapsed group. Empty choices leave the file's own settings. v-model is
  an emptyGrouping() object (utils/grouping.js).
-->
<template>
  <div class="grouping-controls">
    <div class="options-row grouping-row">
      <div class="option-group">
        <label :for="`${idPrefix}-group-by`">Group by</label>
        <input
          :id="`${idPrefix}-group-by`"
          class="text-input"
          type="text"
          :value="modelValue.groupBy"
          :placeholder="groupByPlaceholder"
          :list="`${idPrefix}-group-by-hints`"
          @change="update({ groupBy: $event.target.value })"
        />
        <datalist :id="`${idPrefix}-group-by-hints`">
          <option v-for="hint in groupByHints" :key="hint" :value="hint" />
        </datalist>
      </div>
      <div class="option-group">
        <label :for="`${idPrefix}-collapse`">Collapse</label>
        <select :id="`${idPrefix}-collapse`" :value="modelValue.collapse" @change="update({ collapse: $event.target.value })">
          <option value="">As in the file</option>
          <option value="none">None</option>
          <option value="all">All groups</option>
          <option value="auto">Largest first, up to a node count</option>
          <option value="pick">Chosen groups</option>
        </select>
      </div>
      <div v-if="modelValue.collapse === 'auto'" class="option-group">
        <label :for="`${idPrefix}-max-nodes`">Node target</label>
        <input
          :id="`${idPrefix}-max-nodes`"
          class="text-input"
          type="number"
          min="1"
          max="10000"
          :value="modelValue.maxNodes"
          @change="update({ maxNodes: Number($event.target.value) })"
        />
      </div>
      <div v-if="keepOption" class="option-group keep-option">
        <label class="check">
          <input type="checkbox" :checked="modelValue.keepInversions" @change="update({ keepInversions: $event.target.checked })" />
          Keep components in an inversion drawn next to their group
        </label>
      </div>
    </div>

    <div v-if="modelValue.collapse === 'pick'" class="group-picker">
      <p v-if="loading" class="muted">Reading the groups…</p>
      <p v-else-if="!groups.length" class="muted">No groups: set <em>Group by</em> or load a file that groups.</p>
      <label
        v-for="group in groups"
        v-else
        :key="group.id"
        :class="['check', 'group-choice', { fixed: isFixed(group) }]"
        :title="isFixed(group) ? FIXED_TITLE : ''"
      >
        <input
          type="checkbox"
          :checked="isFixed(group) ? group.fixed : modelValue.picked.includes(group.id)"
          :disabled="isFixed(group)"
          @change="toggle(group.id, $event.target.checked)"
        />
        {{ group.label }}<span v-if="group.label !== group.id" class="muted"> ({{ group.id }})</span>
        <span v-if="group.count !== null" class="count">{{ group.count }}</span>
        <span v-if="isFixed(group)" class="muted"> · set in the file</span>
      </label>
    </div>

    <div v-if="expandable" class="expand-hint">
      <span>Selected: the collapsed group <strong>{{ expandable.label }}</strong></span>
      <span v-if="expandable.fixed === true" class="muted">
        The file collapses it (<code>[groups."{{ expandable.id }}"] collapsed = true</code>), which the options cannot override.
      </span>
      <button v-else type="button" class="btn btn-small" @click="emit('expand', expandable.id)">Expand this group</button>
    </div>
  </div>
</template>

<script setup>
const props = defineProps({
  modelValue: { type: Object, required: true },
  groups: { type: Array, default: () => [] }, // [{id, label, count}]
  loading: { type: Boolean, default: false },
  keepOption: { type: Boolean, default: false }, // privilege gradients: keep = inversions
  groupByPlaceholder: { type: String, default: 'as in the file' },
  groupByHints: { type: Array, default: () => [] },
  expandable: { type: Object, default: null }, // {id, label}: the selected collapsed group
  idPrefix: { type: String, default: 'grouping' }
})

const emit = defineEmits(['update:modelValue', 'expand'])

const FIXED_TITLE = 'The file sets this group\'s collapsed setting ([groups."<id>"] collapsed), which wins over the options'

/** The file decides this group (its own collapsed setting), not the options */
function isFixed (group) {
  return group.fixed === true || group.fixed === false
}

function update (change) {
  emit('update:modelValue', { ...props.modelValue, ...change })
}

function toggle (id, on) {
  const picked = props.modelValue.picked.filter((p) => p !== id)
  update({ picked: on ? [...picked, id] : picked })
}
</script>

<style scoped>
.grouping-controls {
  margin-bottom: 1rem;
}

.grouping-row {
  margin-bottom: 0.75rem;
}

.text-input {
  width: 100%;
  padding: 0.6rem 0.8rem;
  background: var(--bg-tertiary);
  border: 1px solid var(--border-color);
  border-radius: var(--border-radius);
  color: var(--text-primary);
  font: inherit;
}

.text-input:focus {
  outline: none;
  border-color: var(--primary);
}

.keep-option {
  display: flex;
  align-items: flex-end;
}

.check {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.85rem;
  color: var(--text-secondary);
  cursor: pointer;
}

.group-picker {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem 1rem;
  padding: 0.6rem 0.8rem;
  border: 1px solid var(--border-color);
  border-radius: var(--border-radius);
  background: var(--bg-secondary);
  margin-bottom: 0.75rem;
}

.group-choice.fixed {
  cursor: default;
  opacity: 0.75;
}

.group-choice .count {
  margin-left: 0.25rem;
  padding: 0 0.4rem;
  border-radius: 999px;
  background: var(--bg-tertiary);
  font-size: 0.75rem;
}

.muted {
  color: var(--text-secondary);
  font-size: 0.85rem;
  margin: 0;
}

.expand-hint {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
  font-size: 0.85rem;
  color: var(--text-secondary);
}
</style>
