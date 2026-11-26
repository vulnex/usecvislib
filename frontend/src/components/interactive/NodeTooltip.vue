<!--
  VULNEX -Universal Security Visualization Library-

  File: NodeTooltip.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!-- Hover summary of a node, edge or group [IV1.8]: title, kind, severity, CVSS. Text only. -->
<template>
  <div class="usv-tooltip" role="tooltip" :style="{ left: `${x}px`, top: `${y}px` }">
    <strong>{{ details.title }}</strong>
    <span v-if="summary" class="summary">{{ summary }}</span>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  details: { type: Object, required: true }, // describe() result
  x: { type: Number, required: true },
  y: { type: Number, required: true }
})

const summary = computed(() =>
  [
    props.details.kind,
    props.details.severity,
    props.details.cvss !== null ? `CVSS ${props.details.cvss.toFixed(1)}` : null,
    props.details.type === 'edge' && props.details.from ? `${props.details.from} → ${props.details.to}` : null
  ]
    .filter(Boolean)
    .join(' · ')
)
</script>

<style scoped>
.usv-tooltip {
  position: absolute;
  z-index: 5;
  max-width: 280px;
  padding: 0.35rem 0.55rem;
  border-radius: 6px;
  background: rgba(15, 23, 42, 0.95);
  color: #f8fafc;
  font-size: 0.78rem;
  line-height: 1.35;
  pointer-events: none;
  box-shadow: 0 4px 10px rgba(0, 0, 0, 0.35);
  transform: translate(12px, 12px);
}

.usv-tooltip strong {
  display: block;
  word-break: break-word;
}

.summary {
  color: #94a3b8;
}
</style>
