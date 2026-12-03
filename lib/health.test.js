import assert from "node:assert/strict"
import test from "node:test"
import { breachCount } from "./health.js"

// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
const PASSWORD_PREFIX = "5BAA6"
const PASSWORD_SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"

test("breachCount defaults to HIBP in Node and extension contexts and sends Add-Padding", async (t) => {
  const prevFetch = globalThis.fetch
  const prevWindow = globalThis.window
  const prevChrome = globalThis.chrome
  t.after(() => {
    globalThis.fetch = prevFetch
    if (prevWindow === undefined) delete globalThis.window
    else globalThis.window = prevWindow
    if (prevChrome === undefined) delete globalThis.chrome
    else globalThis.chrome = prevChrome
  })

  const calls = []
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, opts })
    return {
      ok: true,
      text: async () => `${PASSWORD_SUFFIX}:12345\n00000000000000000000000000000000000:0`
    }
  }

  // Node context
  delete globalThis.window
  delete globalThis.chrome
  const countNode = await breachCount("password")
  assert.equal(countNode, 12345)
  assert.equal(calls[0].url, `https://api.pwnedpasswords.com/range/${PASSWORD_PREFIX}`)
  assert.equal(calls[0].opts.headers["Add-Padding"], "true")

  // Extension popup context (window + chrome.runtime.id)
  globalThis.window = {}
  globalThis.chrome = { runtime: { id: "nerve-ext-id" } }
  const countExt = await breachCount("password")
  assert.equal(countExt, 12345)
  assert.equal(calls[1].url, `https://api.pwnedpasswords.com/range/${PASSWORD_PREFIX}`)
})

test("breachCount defaults to same-origin proxy in non-extension web browser context", async (t) => {
  const prevFetch = globalThis.fetch
  const prevWindow = globalThis.window
  const prevChrome = globalThis.chrome
  const prevBrowser = globalThis.browser
  const prevLocation = globalThis.location
  t.after(() => {
    globalThis.fetch = prevFetch
    if (prevWindow === undefined) delete globalThis.window
    else globalThis.window = prevWindow
    if (prevChrome === undefined) delete globalThis.chrome
    else globalThis.chrome = prevChrome
    if (prevBrowser === undefined) delete globalThis.browser
    else globalThis.browser = prevBrowser
    if (prevLocation === undefined) delete globalThis.location
    else globalThis.location = prevLocation
  })

  delete globalThis.chrome
  delete globalThis.browser
  globalThis.window = {}
  globalThis.location = { protocol: "https:" }

  const calls = []
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, opts })
    return { ok: true, text: async () => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:42" }
  }

  const count = await breachCount("password")
  assert.equal(count, 0)
  assert.equal(calls[0].url, `/api/nerve/pwned-range/${PASSWORD_PREFIX}`)
  assert.equal(calls[0].opts.headers["Add-Padding"], "true")
})

test("breachCount honors custom rangeBaseUrl with trailing-slash normalization and throws on !ok", async (t) => {
  const prevFetch = globalThis.fetch
  t.after(() => {
    globalThis.fetch = prevFetch
  })

  const calls = []
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, opts })
    return {
      ok: true,
      text: async () => `${PASSWORD_SUFFIX.toLowerCase()}:99`
    }
  }

  const count = await breachCount("password", { rangeBaseUrl: " /api/nerve/pwned-range/// " })
  assert.equal(count, 99)
  assert.equal(calls[0].url, `/api/nerve/pwned-range/${PASSWORD_PREFIX}`)
  assert.equal(calls[0].opts.headers["Add-Padding"], "true")

  globalThis.fetch = async () => ({ ok: false, status: 502 })
  await assert.rejects(
    breachCount("password", { rangeBaseUrl: "/api/nerve/pwned-range" }),
    /breach check service/
  )
})

test("breachCount aborts hanging fetch via AbortController timeoutMs", async (t) => {
  const prevFetch = globalThis.fetch
  t.after(() => {
    globalThis.fetch = prevFetch
  })

  let observedSignal = null
  globalThis.fetch = async (_url, opts) => {
    observedSignal = opts?.signal ?? null
    return new Promise((_resolve, reject) => {
      if (opts?.signal) {
        if (opts.signal.aborted) {
          reject(new Error("aborted"))
          return
        }
        opts.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true })
      }
    })
  }

  const outcome = await Promise.race([
    breachCount("password", { rangeBaseUrl: "/api/nerve/pwned-range", timeoutMs: 25 }).catch(
      (err) => ({ rejected: err.message })
    ),
    new Promise((resolve) => setTimeout(() => resolve("HUNG"), 150))
  ])

  assert.notEqual(outcome, "HUNG", "breachCount must abort via AbortController instead of hanging")
  assert.ok(observedSignal instanceof AbortSignal, "breachCount must pass AbortSignal to fetch")
  assert.equal(observedSignal.aborted, true)
})
