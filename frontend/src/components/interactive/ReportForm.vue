<!--
  VULNEX -Universal Security Visualization Library-

  File: ReportForm.vue
  Author: Simon Roses Femerling
  Created: 2026-11-26
  Last Modified: 2026-11-26
  Version: 0.7.0
  License: Apache-2.0
  Copyright (c) 2026 VULNEX. All rights reserved.
  https://www.vulnex.com
-->
<!--
  Report export options [IV7.13]: the interactive page as a report, with
  the picture's findings, a title, a classification banner, a footer, a
  logo, and field labels left out (redacted). Emits the options; the
  picture's own export makes the file.
-->
<template>
  <form class="report-form" @submit.prevent="submit">
    <span class="label">Report</span>
    <input v-model.trim="title" type="text" maxlength="200" placeholder="Title (default: the picture's)" aria-label="Report title" />
    <input
      v-model.trim="classification"
      type="text"
      maxlength="64"
      placeholder="Classification (e.g. CONFIDENTIAL)"
      aria-label="Classification banner"
    />
    <input v-model.trim="footer" type="text" maxlength="500" placeholder="Footer" aria-label="Report footer" />
    <input
      v-model.trim="redact"
      type="text"
      maxlength="1000"
      placeholder="Leave out fields (e.g. IP, Owner)"
      aria-label="Field labels to leave out, comma-separated"
    />
    <label class="file">
      Logo
      <input type="file" accept=".png,.jpg,.jpeg,.gif,.svg,.webp" @change="onLogo" />
    </label>
    <label class="check"><input v-model="findings" type="checkbox" /> Findings</label>
    <button class="tb-btn primary" type="submit" :disabled="busy">{{ busy ? 'Exporting…' : 'Download report' }}</button>
    <span v-if="error" class="error" role="alert">{{ error }}</span>
  </form>
</template>

<script setup>
import { ref } from 'vue'

defineProps({
  busy: { type: Boolean, default: false },
  error: { type: String, default: '' }
})
const emit = defineEmits(['export'])

const title = ref('')
const classification = ref('')
const footer = ref('')
const redact = ref('')
const findings = ref(true)
const logo = ref(null)

function onLogo(event) {
  logo.value = (event.target.files && event.target.files[0]) || null
}

function submit() {
  emit('export', {
    title: title.value,
    classification: classification.value,
    footer: footer.value,
    redact: redact.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .join(','),
    findings: findings.value,
    logo: logo.value
  })
}
</script>

<style scoped>
.report-form {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
  padding: 0.35rem 0.6rem;
  border-bottom: 1px solid #e2e8f0;
  background: #f8fafc;
  font-size: 0.8rem;
  color: #334155;
}

.label {
  font-weight: 600;
}

input[type='text'] {
  min-width: 10rem;
  padding: 0.2rem 0.4rem;
  border: 1px solid #cbd5e1;
  border-radius: 4px;
  font-size: 0.8rem;
}

.file,
.check {
  display: flex;
  align-items: center;
  gap: 0.3rem;
}

.file input {
  max-width: 12rem;
  font-size: 0.75rem;
}

.tb-btn {
  padding: 0.2rem 0.6rem;
  border: 1px solid #cbd5e1;
  border-radius: 4px;
  background: #fff;
  cursor: pointer;
}

.tb-btn.primary {
  border-color: #2563eb;
  background: #2563eb;
  color: #fff;
}

.error {
  color: #b91c1c;
}
</style>
