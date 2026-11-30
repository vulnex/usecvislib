/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: useVisualization.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { TemplateType } from '../utils/template-detector.js'

vi.mock('../services/api.js', () => ({
  createImageUrl: vi.fn(() => 'blob:picture'),
  downloadBlob: vi.fn(),
  downloadTextFile: vi.fn(),
  getTimestamp: () => '20261130_120000',
  loadInteractive: vi.fn(async (route, content, fileFormat, params) => ({
    blob: new Blob(['png']),
    svg: '<svg/>',
    model: { route, params },
    exportHtml: null
  }))
}))

const api = await import('../services/api.js')
const { useVisualization } = await import('./useVisualization.js')

const KILL_CHAIN = '[killchain]\nname = "x"\nframework = "attack"\n\n[techniques.t1]\nname = "T"\nphase = "initial-access"\n'

function setup (extra = {}) {
  const fetchPicture = vi.fn(async () => new Blob(['picture']))
  const viz = useVisualization({
    route: 'kill-chain',
    fetchPicture,
    templateType: TemplateType.KILL_CHAIN,
    downloadName: 'kill_chain',
    ...extra
  })
  return { viz, fetchPicture }
}

async function load (viz, text = KILL_CHAIN, name = 'chain.toml') {
  await viz.loadFileContent(new File([text], name))
  viz.handleValidationChange({ errors: [] })
}

describe('useVisualization', () => {
  beforeEach(() => vi.clearAllMocks())

  it('loads a file, checks its template type and enables Generate', async () => {
    const { viz } = setup()
    expect(viz.canGenerate.value).toBe(false)
    await load(viz)
    expect(viz.fileName.value).toBe('chain.toml')
    expect(viz.templateMismatch.value).toBeNull()
    expect(viz.canGenerate.value).toBe(true)
    viz.handleValidationChange({ errors: [{ severity: 'error' }] })
    expect(viz.canGenerate.value).toBe(false)
  })

  it('flags a file meant for another panel', async () => {
    const { viz } = setup({ templateType: TemplateType.ATTACK_GRAPH })
    await load(viz)
    expect(viz.templateMismatch.value).toMatchObject({ detectedTypeName: expect.any(String) })
    viz.dismissMismatchWarning()
    expect(viz.templateMismatch.value).toBeNull()
  })

  it('with the SVG engine, fetches the interactive picture with the panel options', async () => {
    const onGenerate = vi.fn()
    const { viz } = setup({ interactiveParams: () => ({ mode: 'gantt' }), onGenerate })
    await load(viz)
    viz.stats.value = { old: true }
    await viz.generateVisualization()
    expect(onGenerate).toHaveBeenCalled()
    expect(viz.stats.value).toBeNull()
    expect(api.loadInteractive).toHaveBeenCalledWith(
      'kill-chain', KILL_CHAIN, 'toml', { style: 'sv_default', mode: 'gantt' }, expect.any(Function), 'png'
    )
    expect(viz.svgText.value).toBe('<svg/>')
    expect(viz.imageUrl.value).toBe('blob:picture')
    expect(viz.loading.value).toBe(false)
  })

  it('with Graphviz, fetches the picture only', async () => {
    const { viz, fetchPicture } = setup()
    await load(viz)
    viz.renderEngine.value = 'graphviz'
    viz.style.value = 'kc_default'
    await viz.generateVisualization()
    expect(api.loadInteractive).not.toHaveBeenCalled()
    expect(fetchPicture).toHaveBeenCalledWith({
      content: KILL_CHAIN, format: 'png', style: 'kc_default', fileFormat: 'toml', renderEngine: 'graphviz'
    })
    expect(viz.svgText.value).toBeNull()
  })

  it('shows the API error', async () => {
    const { viz } = setup({ fetchPicture: async () => { throw Object.assign(new Error('x'), { response: { data: { detail: 'Bad config' } } }) } })
    await load(viz)
    viz.renderEngine.value = 'graphviz'
    await viz.generateVisualization()
    expect(viz.error.value).toBe('Bad config')
    await viz.run(async () => { throw new Error('') }, 'Failed to validate')
    expect(viz.error.value).toBe('Failed to validate')
  })

  it('resets the panel and its own controls', async () => {
    const onReset = vi.fn()
    const onClear = vi.fn()
    let sub = 'component'
    const { viz } = setup({ onReset: () => { onReset(); sub = 'dependency' }, onClear, defaultStyle: () => `sv_${sub}` })
    await load(viz)
    viz.format.value = 'svg'
    viz.renderEngine.value = 'graphviz'
    viz.resetPanel()
    expect(onReset).toHaveBeenCalled()
    expect(onClear).toHaveBeenCalled()
    expect(viz.style.value).toBe('sv_dependency') // the default follows the reset controls
    expect([viz.editorContent.value, viz.format.value, viz.renderEngine.value]).toEqual([null, 'png', 'svg'])
  })

  it('downloads the picture and saves the template', async () => {
    const { viz } = setup({ downloadName: () => 'dependency_graph' })
    await load(viz)
    viz.renderEngine.value = 'graphviz'
    await viz.generateVisualization()
    viz.downloadImage()
    expect(api.downloadBlob).toHaveBeenCalledWith(expect.any(Blob), 'dependency_graph_20261130_120000.png')
    viz.saveTemplate()
    expect(api.downloadTextFile).toHaveBeenCalledWith(KILL_CHAIN, 'chain_20261130_120000.toml')
  })
})
