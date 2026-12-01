/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: useObjectUrl.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-30
 * Last Modified: 2026-11-30
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * A ref for an object URL (URL.createObjectURL) that releases the URL it
 * held when it is given another one, set to null, or its component
 * unmounts. Without this, each generated picture stayed in memory until
 * the page was reloaded.
 */

import { getCurrentScope, onScopeDispose, shallowRef, watch } from 'vue'

function revoke(url) {
  if (typeof url === 'string' && url.startsWith('blob:')) URL.revokeObjectURL(url)
}

export function useObjectUrl(initial = null) {
  const url = shallowRef(initial)
  watch(url, (_, old) => revoke(old), { flush: 'sync' })
  if (getCurrentScope()) onScopeDispose(() => revoke(url.value))
  return url
}
