import assert from "node:assert/strict"
import test from "node:test"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import { listPasskeyEntries } from "./lib/api.js"
import {
  clearVaultCache,
  getCachedPasskeyCount,
  setCachedPasskeyCount
} from "./lib/cache.js"
import {
  bytesToBase64,
  deriveFeatureKey,
  resolveFeatureKey
} from "./lib/crypto.js"
import { createPasskeyFlow } from "./lib/passkey_flow.js"
import { isValidTotp, parseTotp } from "./lib/totp.js"
import { openMetadata, sealItem } from "./lib/vault.js"

const __dirname = dirname(fileURLToPath(import.meta.url))

function setupFakeChrome() {
  const localValues = {}
  const sessionValues = {}
  const makeArea = (values) => ({
    values,
    get(keys, cb) {
      const list = Array.isArray(keys) ? keys : [keys]
      const res = Object.fromEntries(
        list.filter((k) => k in values).map((k) => [k, structuredClone(values[k])])
      )
      if (cb) cb(res)
      return Promise.resolve(res)
    },
    set(next, cb) {
      Object.assign(values, structuredClone(next))
      if (cb) cb()
      return Promise.resolve()
    },
    remove(keys, cb) {
      for (const k of [keys].flat()) delete values[k]
      if (cb) cb()
      return Promise.resolve()
    }
  })

  const openedWindows = []
  globalThis.chrome = {
    runtime: {
      getURL: (p) => `chrome-extension://nerve/${p}`,
      lastError: null,
      sendMessage(_msg, cb) {
        cb?.({ ok: true })
      }
    },
    storage: {
      local: makeArea(localValues),
      session: makeArea(sessionValues)
    },
    windows: {
      create: (opts, cb) => {
        openedWindows.push(opts)
        cb({ id: 500 + openedWindows.length, url: opts.url })
      },
      remove: (_id, cb) => cb?.(),
      update: (_id, _opts, cb) => cb?.()
    },
    tabs: {
      get: (_id, cb) => cb({ id: 1, windowId: 1 }),
      update: (_id, _opts, cb) => cb?.()
    }
  }

  return { localValues, sessionValues, openedWindows }
}

test("Bug 2: sealItem stores boolean has_passkey in v3 metadata and listPasskeyEntries paginates all pages", async (t) => {
  const prevChrome = globalThis.chrome
  const prevFetch = globalThis.fetch
  setupFakeChrome()
  t.after(() => {
    globalThis.chrome = prevChrome
    globalThis.fetch = prevFetch
  })

  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const settings = { serverUrl: "https://elektrine.test", apiToken: "ekt_test" }

  const withoutPasskey = await sealItem(key, {
    metadata: { type: "login", title: "No Passkey", website: "https://a.example" },
    password: "pw1",
    passkeys: [],
    user_id: 77
  })
  const openedWithout = await openMetadata({ ...withoutPasskey, user_id: 77 }, key, 77)
  assert.equal(openedWithout.meta.has_passkey, false)
  assert.equal(openedWithout.has_passkey, false)

  const withPasskey = await sealItem(key, {
    metadata: { type: "login", title: "Has Passkey", website: "https://b.example" },
    password: "pw2",
    passkeys: [{ credentialId: "cred-1", rpId: "b.example" }],
    user_id: 77
  })
  const openedWith = await openMetadata({ ...withPasskey, user_id: 77 }, key, 77)
  assert.equal(openedWith.meta.has_passkey, true)
  assert.equal(openedWith.has_passkey, true)

  // Paginate > 1000 rows via listAllEntries instead of ?passkeys=true&limit=1000
  const requestedPaths = []
  globalThis.fetch = async (url) => {
    const parsed = new URL(url)
    requestedPaths.push(parsed.pathname + parsed.search)
    const offset = Number(parsed.searchParams.get("offset") || 0)
    const limit = Number(parsed.searchParams.get("limit") || 100)
    const total = 1050
    const remaining = Math.max(0, total - offset)
    const count = Math.min(limit, remaining)
    const batch = Array.from({ length: count }, (_, idx) => ({ id: offset + idx + 1 }))
    return {
      ok: true,
      status: 200,
      json: async () => ({ data: { entries: batch, user_id: 77 } })
    }
  }

  const all = await listPasskeyEntries(settings)
  assert.equal(all.entries.length, 1050)
  assert.equal(requestedPaths.length, 11)
  assert.ok(requestedPaths.every((p) => !p.includes("passkeys=true")))
})

test("Bug 2: locked passkey_flow skips arbitrary site interception when cached/decrypted passkey count is zero", async (t) => {
  const prevChrome = globalThis.chrome
  const { openedWindows } = setupFakeChrome()
  t.after(() => {
    globalThis.chrome = prevChrome
  })

  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const settings = { serverUrl: "https://elektrine.test", apiToken: "ekt_test", userId: 77 }

  const v3NoPasskey = await sealItem(key, {
    metadata: { type: "login", title: "Regular Login", website: "https://example.com" },
    password: "secret",
    passkeys: [],
    user_id: 77
  })

  await setCachedPasskeyCount(settings, 0)
  assert.equal(await getCachedPasskeyCount(settings), 0)

  const flowZero = createPasskeyFlow({
    getNerveSession: async () => ({ status: "locked", settings, entries: [v3NoPasskey] }),
    unlockSession: async () => {},
    getSettings: async () => settings,
    passkeysEnabled: async () => true,
    passkeyEntries: async () => [v3NoPasskey],
    hasSavedPasskeys: async (session) => ((await getCachedPasskeyCount(session.settings)) ?? 0) > 0
  })

  const replyZero = await flowZero.request(
    { url: "https://arbitrary.example/login", tab: { id: 1 } },
    { id: "req-1", kind: "get", options: { rpId: "arbitrary.example", challenge: "abc" } }
  )
  assert.deepEqual(replyZero, { action: "fallback" })
  assert.equal(openedWindows.length, 0)

  // Even without hasSavedPasskeys callback, default fallback ignores v3 rows when locked
  const flowDefault = createPasskeyFlow({
    getNerveSession: async () => ({ status: "locked", settings, entries: [v3NoPasskey] }),
    unlockSession: async () => {},
    getSettings: async () => settings,
    passkeysEnabled: async () => true,
    passkeyEntries: async () => [v3NoPasskey]
  })
  const replyDefault = await flowDefault.request(
    { url: "https://arbitrary.example/login", tab: { id: 1 } },
    { id: "req-2", kind: "get", options: { rpId: "arbitrary.example", challenge: "abc" } }
  )
  assert.deepEqual(replyDefault, { action: "fallback" })
  assert.equal(openedWindows.length, 0)

  await clearVaultCache()
  assert.equal(await getCachedPasskeyCount(settings), null)
})

test("Bug 3: options_data.js uses resolveFeatureKey with nerve scope (no double derivation after website pairing)", async (t) => {
  const src = readFileSync(join(__dirname, "options_data.js"), "utf8")
  assert.match(src, /import\s+\{[^}]*resolveFeatureKey[^}]*\}\s+from\s+"\.\/lib\/crypto\.js"/)
  assert.doesNotMatch(src, /deriveFeatureKey/)
  assert.match(src, /resolveFeatureKey\(mdkBytes,\s*"nerve",\s*keyScope\)/)

  // Runtime test: website-paired keyScope "nerve" key bytes must decrypt a Nerve entry directly
  const prevDoc = globalThis.document
  const prevLoc = globalThis.location
  const prevChrome = globalThis.chrome
  const prevFetch = globalThis.fetch
  const prevURLCreate = URL.createObjectURL
  const prevURLRevoke = URL.revokeObjectURL
  const prevBlob = globalThis.Blob

  setupFakeChrome()
  const rawMdk = crypto.getRandomValues(new Uint8Array(32))
  const nerveSubkeyRaw = new Uint8Array(
    await crypto.subtle.exportKey(
      "raw",
      await crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: new Uint8Array(0),
          info: new TextEncoder().encode("elektrine:vault:nerve")
        },
        await crypto.subtle.importKey("raw", rawMdk, "HKDF", false, ["deriveKey"]),
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
      )
    )
  )
  const nerveKey = await resolveFeatureKey(nerveSubkeyRaw, "nerve", "nerve")
  const sealed = await sealItem(nerveKey, {
    metadata: { type: "login", title: "Paired Export Entry", login_username: "alice", website: "https://paired.example" },
    password: "paired-secret-password",
    notes: "hello",
    user_id: 99
  })

  const elements = {}
  const makeBtn = () => {
    const listeners = {}
    return {
      disabled: false,
      textContent: "",
      className: "",
      files: [],
      value: "",
      classList: { add() {}, remove() {} },
      scrollIntoView() {},
      addEventListener(type, fn) {
        listeners[type] = fn
      },
      async click() {
        if (listeners.click) return listeners.click()
      }
    }
  }
  for (const id of ["importFile", "importSummary", "importButton", "exportBackupButton", "exportCsvButton", "statusMessage"]) {
    elements[`#${id}`] = makeBtn()
  }

  let domReady = null
  let exportedCsv = ""
  globalThis.document = {
    addEventListener(type, fn) {
      if (type === "DOMContentLoaded") domReady = fn
    },
    querySelector: (sel) => elements[sel] || null,
    createElement: () => ({ click() {} })
  }
  globalThis.location = { hash: "" }
  globalThis.Blob = class FakeBlob {
    constructor(parts) {
      exportedCsv = parts.join("")
    }
  }
  URL.createObjectURL = () => "blob:test"
  URL.revokeObjectURL = () => {}

  globalThis.chrome.storage.local.set({
    serverUrl: "https://elektrine.test",
    apiToken: "ekt_paired",
    userId: 99
  })
  globalThis.chrome.runtime.sendMessage = (msg, cb) => {
    if (msg.type === "nerve:get-vault-key") {
      cb({ ok: true, mdk: bytesToBase64(nerveSubkeyRaw), keyScope: "nerve" })
      return
    }
    cb({ ok: true })
  }
  globalThis.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ data: { user_id: 99, entries: [{ id: 1, user_id: 99, ...sealed }] } })
  })

  t.after(() => {
    globalThis.document = prevDoc
    globalThis.location = prevLoc
    globalThis.chrome = prevChrome
    globalThis.fetch = prevFetch
    URL.createObjectURL = prevURLCreate
    URL.revokeObjectURL = prevURLRevoke
    globalThis.Blob = prevBlob
  })

  await import(`./options_data.js?test=${Date.now()}`)
  domReady()
  // First click arms CSV download; second click executes export
  await elements["#exportCsvButton"].click()
  await elements["#exportCsvButton"].click()

  assert.match(exportedCsv, /Paired Export Entry/)
  assert.match(exportedCsv, /paired-secret-password/)
  assert.match(elements["#statusMessage"].textContent, /Exported 1 items/)
})

test("Bug 4: popup.js toggle-reveal preserves typed credentials on Sign-In and Unlock gates", async (t) => {
  const prevWindow = globalThis.window
  const prevDocument = globalThis.document
  const prevChrome = globalThis.chrome
  const prevFetch = globalThis.fetch
  const prevNavigator = globalThis.navigator
  const prevLocation = globalThis.location
  t.after(() => {
    globalThis.window = prevWindow
    globalThis.document = prevDocument
    globalThis.chrome = prevChrome
    globalThis.fetch = prevFetch
    globalThis.location = prevLocation
    if (prevNavigator !== undefined) {
      Object.defineProperty(globalThis, "navigator", { value: prevNavigator, configurable: true })
    }
  })

  const { localValues } = setupFakeChrome()
  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = ""

  let renderCount = 0
  let lastHtml = ""
  const appListeners = new Map()
  const docListeners = new Map()
  const signInUsername = { id: "signInUsername", value: "alice@elektrine.com", focus() {}, setSelectionRange() {} }
  const signInPassword = { id: "signInPassword", type: "password", value: "typed-secret-123", focus() {}, setSelectionRange() {} }
  const revealBtn = {
    dataset: { action: "toggle-reveal" },
    title: "Show",
    attrs: { "aria-label": "Show" },
    innerHTML: "",
    setAttribute(k, v) {
      this.attrs[k] = v
    },
    closest(sel) {
      if (sel === "[data-action]") return this
      if (sel === ".input-group") {
        return {
          querySelector: (q) => (q.includes("#signInPassword") ? signInPassword : null)
        }
      }
      return null
    }
  }

  const appEl = {
    get innerHTML() {
      return lastHtml
    },
    set innerHTML(val) {
      renderCount += 1
      lastHtml = String(val)
    },
    addEventListener(type, fn) {
      appListeners.set(type, fn)
    },
    querySelector(sel) {
      if (sel === "#signInPassword, #unlockPassword") return signInPassword
      if (sel === "#signInUsername") return signInUsername
      return null
    },
    querySelectorAll: () => []
  }

  globalThis.location = { search: "", hash: "", pathname: "/popup.html" }
  globalThis.window = {
    location: globalThis.location,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    close() {}
  }
  globalThis.document = {
    body: {
      classList: { toggle() {}, add() {}, remove() {} }
    },
    documentElement: {
      dataset: {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      removeAttribute() {},
      style: { setProperty() {}, removeProperty() {} }
    },
    addEventListener(type, fn) {
      docListeners.set(type, fn)
    },
    querySelector: (sel) => {
      if (sel === "#app") return appEl
      if (sel === "#toast" || sel === "#continuityBanner") {
        return {
          classList: { toggle() {}, add() {}, remove() {} },
          addEventListener() {},
          textContent: "",
          innerHTML: ""
        }
      }
      return null
    },
    querySelectorAll: () => []
  }
  globalThis.chrome.tabs.query = (_q, cb) => cb?.([{ id: 1, url: "https://example.com" }])
  globalThis.chrome.runtime.onMessage = { addListener() {} }

  await import(`./popup.js?reveal_test=${Date.now()}`)
  await docListeners.get("DOMContentLoaded")()
  assert.match(lastHtml, /id="signInPassword"/)

  const rendersBeforeToggle = renderCount
  await appListeners.get("click")({
    target: revealBtn,
    preventDefault() {}
  })

  assert.equal(renderCount, rendersBeforeToggle, "toggle-reveal on Sign-In gate must not re-render and wipe inputs")
  assert.equal(signInUsername.value, "alice@elektrine.com")
  assert.equal(signInPassword.value, "typed-secret-123")
  assert.equal(signInPassword.type, "text")
  assert.equal(revealBtn.attrs["aria-label"], "Hide")

  await appListeners.get("click")({
    target: revealBtn,
    preventDefault() {}
  })
  assert.equal(renderCount, rendersBeforeToggle)
  assert.equal(signInPassword.type, "password")
  assert.equal(signInPassword.value, "typed-secret-123")
  assert.equal(revealBtn.attrs["aria-label"], "Show")
})

test("Bug 5: totp.js handles unescaped % in otpauth:// pathname without throwing URIError", () => {
  const parsedWithPercent = parseTotp("otpauth://totp/100%Bank:alice?secret=JBSWY3DPEHPK3PXP")
  assert.ok(parsedWithPercent, "valid secret with unescaped % in label should parse safely")
  assert.equal(parsedWithPercent.issuer, "100%Bank")
  assert.equal(parsedWithPercent.account, "alice")
  assert.equal(isValidTotp("otpauth://totp/100%Bank:alice?secret=JBSWY3DPEHPK3PXP"), true)

  const malformedWithoutSecret = parseTotp("otpauth://totp/bad%ZZ")
  assert.equal(malformedWithoutSecret, null)
  assert.equal(isValidTotp("otpauth://totp/bad%ZZ"), false)
})
