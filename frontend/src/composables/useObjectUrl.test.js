/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: useObjectUrl.test.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { effectScope } from 'vue'
import { useObjectUrl } from './useObjectUrl.js'

describe('useObjectUrl', () => {
  let revoked

  beforeEach(() => {
    revoked = []
    URL.revokeObjectURL = vi.fn((url) => revoked.push(url))
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('releases the previous URL when replaced or cleared', () => {
    const url = useObjectUrl()
    url.value = 'blob:a'
    expect(revoked).toEqual([])
    url.value = 'blob:b'
    expect(revoked).toEqual(['blob:a'])
    url.value = null
    expect(revoked).toEqual(['blob:a', 'blob:b'])
  })

  it('releases the current URL when its component goes away', () => {
    const scope = effectScope()
    const url = scope.run(() => useObjectUrl())
    url.value = 'blob:c'
    scope.stop()
    expect(revoked).toEqual(['blob:c'])
  })

  it('leaves URLs it did not create alone', () => {
    const url = useObjectUrl('data:image/png;base64,AAAA')
    url.value = 'https://example.com/x.png'
    url.value = null
    expect(revoked).toEqual([])
  })
})
