import assert from "node:assert/strict"
import test from "node:test"
import { getAuthMe } from "./api.js"

test("api request aborts hanging fetch via AbortController timeoutMs", async (t) => {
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
    getAuthMe({ serverUrl: "https://elektrine.example", apiToken: "tok-1" }, { timeoutMs: 25 }).catch(
      (err) => ({ rejected: err.message })
    ),
    new Promise((resolve) => setTimeout(() => resolve("HUNG"), 150))
  ])

  assert.notEqual(outcome, "HUNG", "api request must abort via AbortController instead of hanging")
  assert.ok(observedSignal instanceof AbortSignal, "api request must pass AbortSignal to fetch")
  assert.equal(observedSignal.aborted, true)
  assert.match(outcome.rejected, /Could not reach the Elektrine server/)
})
