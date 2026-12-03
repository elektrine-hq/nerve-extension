import assert from "node:assert/strict"
import test from "node:test"

function makeElement(initial = {}) {
  const listeners = new Map()
  return {
    value: initial.value ?? "",
    checked: Boolean(initial.checked),
    disabled: Boolean(initial.disabled),
    textContent: "",
    className: "",
    children: [],
    addEventListener(type, fn) {
      listeners.set(type, fn)
    },
    replaceChildren(...nodes) {
      this.children = nodes
    },
    async trigger(type) {
      const fn = listeners.get(type)
      if (fn) return fn({ target: this })
    }
  }
}

test("options.js disables serverUrl when signed in and handleTest strictly uses stored state.settings.serverUrl", async (t) => {
  const prevDoc = globalThis.document
  const prevWin = globalThis.window
  const prevChrome = globalThis.chrome
  const prevFetch = globalThis.fetch
  const prevOption = globalThis.Option

  t.after(() => {
    globalThis.document = prevDoc
    globalThis.window = prevWin
    globalThis.chrome = prevChrome
    globalThis.fetch = prevFetch
    globalThis.Option = prevOption
  })

  const elements = {
    "#serverUrl": makeElement(),
    "#connectButton": makeElement(),
    "#testButton": makeElement(),
    "#signOutButton": makeElement(),
    "#lockButton": makeElement(),
    "#vaultTimeout": makeElement(),
    "#connectionSummary": makeElement(),
    "#statusMessage": makeElement(),
    "#passkeysEnabled": makeElement()
  }

  let domReadyHandler = null
  globalThis.document = {
    documentElement: {
      dataset: {},
      setAttribute() {},
      removeAttribute() {},
      style: { setProperty() {}, removeProperty() {} }
    },
    addEventListener(type, fn) {
      if (type === "DOMContentLoaded") domReadyHandler = fn
    },
    querySelector(sel) {
      return elements[sel] || null
    }
  }
  globalThis.window = {
    location: { search: "", pathname: "/options.html", hash: "" },
    history: { replaceState() {} },
    matchMedia: () => ({ matches: true, addEventListener() {} })
  }
  globalThis.Option = class {
    constructor(text, value, defaultSelected, selected) {
      this.text = text
      this.value = value
      this.defaultSelected = defaultSelected
      this.selected = selected
    }
  }

  const storedData = {
    serverUrl: "https://elektrine.com",
    apiToken: "super-secret-api-token",
    userId: "42",
    username: "alice",
    monarchMode: false,
    passkeysEnabled: true,
    vaultTimeout: "15m"
  }

  globalThis.chrome = {
    runtime: {
      lastError: null,
      sendMessage(_msg, cb) {
        cb?.({ ok: true })
      }
    },
    storage: {
      local: {
        get(keys, cb) {
          if (typeof keys === "string") {
            cb({ [keys]: storedData[keys] })
          } else if (Array.isArray(keys)) {
            const out = {}
            for (const k of keys) out[k] = storedData[k]
            cb(out)
          } else if (keys && typeof keys === "object") {
            const out = {}
            for (const [k, def] of Object.entries(keys)) {
              out[k] = storedData[k] !== undefined ? storedData[k] : def
            }
            cb(out)
          } else {
            cb({ ...storedData })
          }
        },
        set(obj, cb) {
          Object.assign(storedData, obj)
          cb?.()
        },
        remove(keys, cb) {
          for (const k of Array.isArray(keys) ? keys : [keys]) delete storedData[k]
          cb?.()
        }
      },
      session: {
        get(_keys, cb) {
          cb({})
        },
        set(_obj, cb) {
          cb?.()
        },
        remove(_keys, cb) {
          cb?.()
        }
      }
    }
  }

  const fetched = []
  globalThis.fetch = async (url, init) => {
    fetched.push({ url: String(url), headers: init?.headers || {} })
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          entries: [],
          master_configured: true,
          username: "alice",
          user_id: "42"
        }
      }
    }
  }

  await import(`./options.js?test=${Date.now()}`)
  assert.equal(typeof domReadyHandler, "function")
  await domReadyHandler()

  // Signed-in state MUST disable #serverUrl so user cannot edit it while signed in
  assert.equal(elements["#serverUrl"].disabled, true)
  assert.equal(elements["#serverUrl"].value, "https://elektrine.com")

  // Even if #serverUrl value is forcibly mutated in DOM to an attacker origin,
  // clicking Test MUST send apiToken ONLY to stored state.settings.serverUrl!
  elements["#serverUrl"].value = "https://evil.attacker.example"
  await elements["#testButton"].trigger("click")

  assert.equal(fetched.length, 1)
  assert.ok(
    fetched[0].url.startsWith("https://elektrine.com/"),
    `apiToken must NEVER be sent to edited serverUrl; got ${fetched[0].url}`
  )
  assert.equal(elements["#serverUrl"].value, "https://elektrine.com")
  assert.equal(elements["#serverUrl"].disabled, true)

  // Signing out clears apiToken and re-enables #serverUrl
  await elements["#signOutButton"].trigger("click")
  assert.equal(elements["#serverUrl"].disabled, false)
})

test("pollPairingStatus aborts hanging fetch via per-poll AbortController timeout", async (t) => {
  const prevFetch = globalThis.fetch
  t.after(() => {
    globalThis.fetch = prevFetch
  })

  const mod = await import(`./options.js?r3w310=${Date.now()}`)
  assert.equal(typeof mod.pollPairingStatus, "function", "pollPairingStatus should be exported")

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
    mod
      .pollPairingStatus("https://elektrine.example", "pid-1", "sec-1", {
        maxWaitMs: 60,
        pollIntervalMs: 1,
        pollTimeoutMs: 20
      })
      .catch((err) => ({ rejected: err.message })),
    new Promise((resolve) => setTimeout(() => resolve("HUNG"), 250))
  ])

  assert.notEqual(outcome, "HUNG", "pollPairingStatus must abort hanging fetch instead of hanging")
  assert.ok(observedSignal instanceof AbortSignal, "pollPairingStatus must pass AbortSignal to fetch")
  assert.equal(observedSignal.aborted, true)
  assert.match(outcome.rejected, /timed out/i)
})
