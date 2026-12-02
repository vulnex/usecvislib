/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: useVisualization.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * What every SVG-engine module panel shares: the configuration being edited
 * (file, editor, template-type check), the output choices (format, style,
 * engine), the picture (interactive preview with the SVG engine, plus the
 * file to download), the analyze / validate results, and resetting it all.
 * A panel adds its own controls and results through the options.
 */

import { computed, getCurrentInstance, inject, ref, watch } from 'vue'
import { createImageUrl, downloadBlob, downloadTextFile, getTimestamp, loadInteractive } from '../services/api.js'
import { TemplateType, validateTemplateType } from '../utils/template-detector.js'
import { useObjectUrl } from './useObjectUrl.js'
import { defaultSvgStyle } from '../utils/color-scheme.js'

const read = (value) => (typeof value === 'function' ? value() : value)

/**
 * @param {Object} options
 * @param {string|Function} options.route - the module's /interactive/<route> (e.g. 'kill-chain')
 * @param {Function} options.fetchPicture - ({ content, format, style, fileFormat, renderEngine }) => Promise<Blob>,
 *   the picture in the chosen format (the panel's visualize call)
 * @param {Function} [options.interactiveParams] - extra /interactive query parameters (e.g. { mode })
 * @param {string|Function|null} [options.templateType] - TemplateType the file should be; null skips the check
 * @param {string|Function} options.downloadName - file name prefix of the downloaded picture (e.g. 'kill_chain')
 * @param {string} [options.defaultEngine='svg'] - engine at start and after a reset; 'graphviz' is the
 *   module's own renderer (Graphviz or Matplotlib), the only one of modules without an SVG engine
 * @param {string|Function} [options.defaultStyle=defaultSvgStyle] - style at start and after a reset (sv_dark when the browser prefers dark)
 * @param {string} [options.templateName='template.toml'] - saved template name when the file had none
 * @param {Function} [options.onClear] - clear the panel's own results too
 * @param {Function} [options.onGenerate] - clear what a new picture makes stale
 * @param {Function} [options.onReset] - reset the panel's own controls
 */
export function useVisualization (options) {
  const {
    route,
    fetchPicture,
    interactiveParams = () => ({}),
    templateType = null,
    downloadName,
    defaultEngine = 'svg',
    defaultStyle = defaultSvgStyle,
    templateName = 'template.toml',
    onClear = () => {},
    onGenerate = () => {},
    onReset = () => {}
  } = options

  // The configuration
  const editorContent = ref(null)
  const fileName = ref('')
  const fileFormat = ref('toml')
  const isConfigValid = ref(false)
  const templateMismatch = ref(null)
  const isDragging = ref(false)
  const fileInput = ref(null)
  const configEditor = ref(null)

  // The output choices
  const format = ref('png')
  const style = ref(read(defaultStyle))
  const renderEngine = ref(defaultEngine) // interactive by default; Graphviz one click away

  // The results
  const loading = ref(false)
  const error = ref(null)
  const imageUrl = useObjectUrl()
  const imageBlob = ref(null)
  const svgText = ref(null)
  const svgModel = ref(null)
  const svgExport = ref(null)
  const stats = ref(null)
  const validation = ref(null)

  const canGenerate = computed(() => !!(editorContent.value && editorContent.value.trim() && isConfigValid.value))

  function clearResults () {
    error.value = null
    imageUrl.value = null
    imageBlob.value = null
    svgText.value = null
    svgModel.value = null
    svgExport.value = null
    stats.value = null
    validation.value = null
    onClear()
  }

  function checkTemplateType (content) {
    const expected = read(templateType)
    if (!expected) return
    const result = validateTemplateType(content, expected)
    templateMismatch.value =
      !result.matches && result.detectedType !== TemplateType.UNKNOWN
        ? { detectedTypeName: result.detectedTypeName, suggestedPanel: result.suggestedPanel }
        : null
  }

  function loadFileContent (file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader()
      reader.onload = (e) => {
        editorContent.value = e.target.result
        fileName.value = file.name
        clearResults()
        checkTemplateType(e.target.result)
        resolve()
      }
      reader.onerror = () => {
        error.value = 'Failed to read file'
        reject(new Error('Failed to read file'))
      }
      reader.readAsText(file)
    })
  }

  async function handleFileSelect (event) {
    const files = event.target.files
    if (files.length > 0) await loadFileContent(files[0])
  }

  async function handleDrop (event) {
    isDragging.value = false
    const files = event.dataTransfer.files
    if (files.length > 0) await loadFileContent(files[0])
  }

  function changeFile () {
    editorContent.value = null
    fileName.value = ''
    fileFormat.value = 'toml'
    isConfigValid.value = false
    templateMismatch.value = null
    clearResults()
    if (fileInput.value) fileInput.value.value = ''
  }

  function handleValidationChange ({ errors }) {
    isConfigValid.value = !errors.some((e) => e.severity === 'error')
  }

  function handleFormatDetected (detected) {
    fileFormat.value = detected
  }

  function dismissMismatchWarning () {
    templateMismatch.value = null
  }

  function resetPanel () {
    editorContent.value = null
    fileName.value = ''
    fileFormat.value = 'toml'
    format.value = 'png'
    renderEngine.value = defaultEngine
    isConfigValid.value = false
    templateMismatch.value = null
    onReset()
    style.value = read(defaultStyle) // after onReset: the default may follow the panel's controls
    clearResults()
  }

  /**
   * Run an action on the configuration (analyze, validate...) with the panel's
   * loading state and error message.
   */
  async function run (task, failure) {
    if (!editorContent.value) return
    loading.value = true
    error.value = null
    try {
      await task()
    } catch (err) {
      error.value = err.response?.data?.detail || err.message || failure
    } finally {
      loading.value = false
    }
  }

  async function generateVisualization () {
    if (!editorContent.value) return
    stats.value = null
    validation.value = null
    onGenerate()
    await run(async () => {
      // The SVG engine's picture comes with its interactive model (the preview); Download keeps the chosen format
      const state = {
        content: editorContent.value,
        format: format.value,
        style: style.value,
        fileFormat: fileFormat.value,
        renderEngine: renderEngine.value
      }
      const picture = () => fetchPicture(state)
      const result =
        renderEngine.value === 'svg'
          ? await loadInteractive(read(route), state.content, state.fileFormat, { style: state.style, ...interactiveParams() }, picture, state.format)
          : { blob: await picture(), svg: null, model: null, exportHtml: null }
      imageBlob.value = result.blob
      imageUrl.value = createImageUrl(result.blob)
      svgText.value = result.svg
      svgModel.value = result.model
      svgExport.value = result.exportHtml
    }, 'Failed to generate visualization')
  }

  function downloadImage () {
    if (imageBlob.value) downloadBlob(imageBlob.value, `${read(downloadName)}_${getTimestamp()}.${format.value}`)
  }

  function saveTemplate () {
    if (!editorContent.value) return
    const name = fileName.value || templateName
    const lastDot = name.lastIndexOf('.')
    const baseName = lastDot > 0 ? name.substring(0, lastDot) : name
    const extension = lastDot > 0 ? name.substring(lastDot) : '.toml'
    downloadTextFile(editorContent.value, `${baseName}_${getTimestamp()}${extension}`)
  }

  // The header's Clean button resets every panel
  const cleanTrigger = getCurrentInstance() ? inject('cleanTrigger', null) : null
  if (cleanTrigger) watch(cleanTrigger, () => resetPanel())

  return {
    editorContent,
    fileName,
    fileFormat,
    isConfigValid,
    templateMismatch,
    isDragging,
    fileInput,
    configEditor,
    format,
    style,
    renderEngine,
    loading,
    error,
    imageUrl,
    imageBlob,
    svgText,
    svgModel,
    svgExport,
    stats,
    validation,
    canGenerate,
    clearResults,
    checkTemplateType,
    loadFileContent,
    handleFileSelect,
    handleDrop,
    changeFile,
    handleValidationChange,
    handleFormatDetected,
    dismissMismatchWarning,
    resetPanel,
    run,
    generateVisualization,
    downloadImage,
    saveTemplate
  }
}
