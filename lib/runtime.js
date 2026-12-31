const DEFAULT_RUNTIME_TIMEOUT_MS = 45_000

export function runtimeMessage(message, { timeoutMs = DEFAULT_RUNTIME_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false
    let timer = null

    const done = (err, value) => {
      if (settled) return
      settled = true
      if (timer !== null) {
        clearTimeout(timer)
        timer = null
      }
      if (err) reject(err)
      else resolve(value)
    }

    const effectiveTimeout = Number(timeoutMs)
    if (Number.isFinite(effectiveTimeout) && effectiveTimeout > 0) {
      timer = setTimeout(() => {
        done(new Error("Extension timed out waiting for a response. Try again."))
      }, effectiveTimeout)
      timer?.unref?.()
    }

    try {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) {
          done(new Error(chrome.runtime.lastError.message))
          return
        }

        if (!response?.ok) {
          done(new Error(response?.error || "Extension request failed."))
          return
        }

        done(null, response)
      })
    } catch (error) {
      done(error instanceof Error ? error : new Error(String(error)))
    }
  })
}
