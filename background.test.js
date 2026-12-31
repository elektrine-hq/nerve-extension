import assert from "node:assert/strict"
import test from "node:test"
import {
  bytesToBase64,
  deriveFeatureKey,
  TIER1_FLOOR,
  TIER2_FLOOR,
  base64ToBytes
} from "./lib/crypto.js"
import { normalizeServerUrl } from "./lib/api.js"
import { getStagedFill, setPendingPairing, setStagedFill } from "./lib/storage.js"
import {
  decryptMonarchIdentity,
  ENGRAM_SOURCE_AAD,
  openMetadata,
  openSecrets,
  sanitizeDisplayUsername,
  sealItem
} from "./lib/vault.js"
import { decryptValue } from "./lib/crypto.js"
import {
  canonicalContinuityPayload,
  computeRuntimeInvariantsDigestHex
} from "./lib/continuity.js"
import { keygen as mlDsaKeygen, sign as mlDsaSign } from "./lib/ml_dsa65.js"
import { ed25519 } from "./lib/vendor/noble-curves/ed25519.js"

const localValues = {}
const sessionValues = {}
const listeners = {
  onMessage: null,
  onUpdated: null,
  onRemoved: null,
  onContextClicked: null,
  onAlarm: null,
  onStorageChanged: null
}
const scheduledAlarms = new Map()
const badges = []

function makeArea(values) {
  return {
    values,
    setAccessLevel: async () => {},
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
  }
}

globalThis.chrome = {
  runtime: {
    lastError: null,
    getURL: (p = "") => `chrome-extension://nerve-ext/${p}`,
    onMessage: {
      addListener(fn) {
        listeners.onMessage = fn
      }
    },
    onInstalled: { addListener() {} },
    onStartup: { addListener() {} }
  },
  storage: {
    local: makeArea(localValues),
    session: makeArea(sessionValues),
    onChanged: {
      addListener(fn) {
        listeners.onStorageChanged = fn
      }
    }
  },
  tabs: {
    onUpdated: {
      addListener(fn) {
        listeners.onUpdated = fn
      }
    },
    onRemoved: {
      addListener(fn) {
        listeners.onRemoved = fn
      }
    },
    query(_q, cb) {
      cb?.([])
      return Promise.resolve([])
    },
    sendMessage(_id, _msg, cb) {
      cb?.({ ok: true })
    }
  },
  windows: {
    onRemoved: { addListener() {} }
  },
  contextMenus: {
    onClicked: {
      addListener(fn) {
        listeners.onContextClicked = fn
      }
    },
    removeAll(cb) {
      cb?.()
    },
    create(_opts, cb) {
      cb?.()
    }
  },
  commands: { onCommand: { addListener() {} } },
  alarms: {
    onAlarm: {
      addListener(fn) {
        listeners.onAlarm = fn
      }
    },
    create(name, info) {
      scheduledAlarms.set(name, info)
    },
    clear(name) {
      scheduledAlarms.delete(name)
    }
  },
  action: {
    async setBadgeText(details) {
      badges.push({ kind: "text", ...details })
    },
    async setBadgeBackgroundColor(details) {
      badges.push({ kind: "color", ...details })
    },
    async setTitle(details) {
      badges.push({ kind: "title", ...details })
    }
  }
}

await import("./background.js")

function sendBgMessage(message, sender) {
  return new Promise((resolve) => {
    listeners.onMessage(message, sender, (reply) => resolve(reply))
  })
}

const extSender = { url: "chrome-extension://nerve-ext/popup.html" }

function resetState() {
  for (const k of Object.keys(localValues)) delete localValues[k]
  for (const k of Object.keys(sessionValues)) delete sessionValues[k]
  badges.length = 0
}

test("background GET_SUGGESTIONS and FILL_ENTRY enforce sender.tab.url over spoofed message.pageUrl and decrypt v3 row-bound entries", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 314

  const bankEntry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 2,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Elektrine Bank",
      login_username: "ada",
      website: "https://bank.example.com"
    },
    password: "bank-secret-password",
    notes: "bank-note"
  })

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: userId,
            master_configured: true,
            encryption_enabled: true,
            entries: [{ id: 55, user_id: userId, ...bankEntry }]
          }
        })
      }
    }
    if (path === "/api/ext/v1/nerve/entries/55") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { entry: { id: 55, user_id: userId, ...bankEntry } } })
      }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  // Evil tab tries to spoof message.pageUrl = "https://bank.example.com/login"
  const evilSender = {
    url: "https://evil.example.org/phish",
    tab: { id: 9, url: "https://evil.example.org/phish" }
  }

  const spoofedSuggestions = await sendBgMessage(
    {
      type: "nerve:get-suggestions",
      pageUrl: "https://bank.example.com/login",
      query: ""
    },
    evilSender
  )
  assert.equal(spoofedSuggestions.ok, true)
  assert.deepEqual(spoofedSuggestions.entries, [])

  const spoofedFill = await sendBgMessage(
    {
      type: "nerve:fill-entry",
      entryId: 55,
      pageUrl: "https://bank.example.com/login"
    },
    evilSender
  )
  assert.equal(spoofedFill.ok, false)
  assert.match(spoofedFill.error, /not saved for the current site/)

  // Real bank tab succeeds and decrypts v3 row-bound entry!
  const bankSender = {
    url: "https://bank.example.com/login",
    tab: { id: 10, url: "https://bank.example.com/login" }
  }
  const realSuggestions = await sendBgMessage(
    {
      type: "nerve:get-suggestions",
      pageUrl: "https://bank.example.com/login",
      query: ""
    },
    bankSender
  )
  assert.equal(realSuggestions.ok, true)
  assert.equal(realSuggestions.entries.length, 1)
  assert.equal(realSuggestions.entries[0].title, "Elektrine Bank")

  const realFill = await sendBgMessage(
    {
      type: "nerve:fill-entry",
      entryId: 55,
      pageUrl: "https://bank.example.com/login"
    },
    bankSender
  )
  assert.equal(realFill.ok, true)
  assert.equal(realFill.credentials.username, "ada")
  assert.equal(realFill.credentials.password, "bank-secret-password")
})

test("background savePendingEntry preserves existing metadata/extras/passkeys and seals all 5 v3 columns at revision + 1", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 888

  const initial = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 4,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Acme Cloud",
      login_username: "ada",
      website: "https://acme.example.com",
      folder: "Infra",
      favorite: true,
      match: "subdomains",
      uris: [{ uri: "https://sso.acme.example.com", match: "host" }]
    },
    password: "old-password",
    notes: "production tenant",
    extras: { totp: "JBSWY3DPEHPK3PXP" },
    passkeys: [{ credentialId: "pk-acme", rpId: "acme.example.com" }]
  })

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  let putPayload = null
  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries" && (!options.method || options.method === "GET")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: userId,
            master_configured: true,
            encryption_enabled: true,
            entries: [{ id: 77, user_id: userId, ...initial }]
          }
        })
      }
    }
    if (path === "/api/ext/v1/nerve/entries/77" && options.method === "PUT") {
      putPayload = JSON.parse(options.body).entry
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { entry: { id: 77, user_id: userId, ...putPayload } } })
      }
    }
    throw new Error(`Unexpected request: ${options.method || "GET"} ${path}`)
  }

  const tabSender = {
    url: "https://acme.example.com/login",
    tab: { id: 21, url: "https://acme.example.com/login" }
  }

  const rec = await sendBgMessage(
    {
      type: "nerve:record-submission",
      payload: {
        submitUrl: "https://acme.example.com/login",
        website: "https://acme.example.com",
        username: "ada",
        password: "rotated-new-password"
      }
    },
    tabSender
  )
  assert.equal(rec.recorded, true)

  const dashboardSender = {
    url: "https://acme.example.com/dashboard",
    tab: { id: 21, url: "https://acme.example.com/dashboard" }
  }
  const resolved = await sendBgMessage(
    {
      type: "nerve:resolve-pending-save",
      page: { url: "https://acme.example.com/dashboard", hasVisiblePasswordField: false }
    },
    dashboardSender
  )
  assert.equal(resolved.ok, true)
  assert.equal(resolved.status, "prompt")
  assert.equal(resolved.pending.mode, "update")
  assert.equal(resolved.pending.entryId, 77)

  const saved = await sendBgMessage(
    {
      type: "nerve:save-pending",
      payload: { entryId: 77, title: "Acme Cloud", username: "ada", website: "https://acme.example.com" }
    },
    dashboardSender
  )
  assert.equal(saved.ok, true)
  assert.equal(saved.mode, "update")
  assert.ok(putPayload)
  assert.equal(putPayload.revision, 5)
  assert.equal(putPayload.expected_revision, 4)

  assert.equal(base64ToBytes(putPayload.encrypted_metadata.ciphertext).length, TIER1_FLOOR + 16)
  assert.equal(base64ToBytes(putPayload.encrypted_password.ciphertext).length, TIER1_FLOOR + 16)
  assert.equal(base64ToBytes(putPayload.encrypted_notes.ciphertext).length, TIER2_FLOOR + 16)
  assert.equal(base64ToBytes(putPayload.encrypted_passkeys.ciphertext).length, TIER2_FLOOR + 16)
  assert.equal(base64ToBytes(putPayload.encrypted_extras.ciphertext).length, TIER2_FLOOR + 16)

  const reopened = await openMetadata({ ...putPayload, user_id: userId }, key, userId)
  assert.equal(reopened.folder, "Infra")
  assert.equal(reopened.favorite, true)
  assert.equal(reopened.match, "subdomains")
  assert.equal(reopened.uris.length, 1)

  const reopenedSecrets = await openSecrets(reopened, key, userId)
  assert.equal(reopenedSecrets.password, "rotated-new-password")
  assert.equal(reopenedSecrets.notes, "production tenant")
  assert.equal(reopenedSecrets.extras.totp, "JBSWY3DPEHPK3PXP")
  assert.equal(reopenedSecrets.extras.history[0].password, "old-password")
  assert.equal(reopenedSecrets.passkeys[0].credentialId, "pk-acme")
})

test("background blocks plaintext Engram captures when vault is locked and makes code verification failures sticky per navigation", async () => {
  resetState()
  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  // Vault is LOCKED (sessionValues.vaultSession is absent)

  const apiRequests = []
  const releaseKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const ktKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const ktPubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", ktKeys.publicKey))
  const ktPubB64 = Buffer.from(ktPubBytes).toString("base64")

  const manifestObj = {
    format: "elektrine-frontend-manifest-v1",
    version: "1.0.0",
    algorithm: "sha384",
    assets: { "/assets/app.js": "sha384-GOOD" },
    inline: []
  }
  const manifestJson = JSON.stringify(manifestObj)
  const releaseSig = Buffer.from(
    await crypto.subtle.sign({ name: "Ed25519" }, releaseKeys.privateKey, new TextEncoder().encode(manifestJson))
  ).toString("base64")

  // Build valid 1-leaf KT proof for sticky badge test
  const canonDigest = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(
        JSON.stringify({
          format: "elektrine-frontend-manifest-v1",
          algorithm: "sha384",
          assets: { "/assets/app.js": "sha384-GOOD" }
        })
      )
    )
  )
  const fpHex = Buffer.from(canonDigest).toString("hex")
  const addrHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode("elektrine-kt:_frontend-manifest@elektrine.internal"))
  )
  const leaf = new Uint8Array(75)
  leaf[0] = 1
  leaf.set(addrHash, 1)
  leaf[33] = 4
  leaf[34] = 32
  leaf.set(canonDigest, 35)
  const rootBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array([0, ...leaf])))
  const rootB64 = Buffer.from(rootBytes).toString("base64")
  const headMsg = new Uint8Array(68)
  headMsg.set(new TextEncoder().encode("elektrine-kt-head-v1"), 0)
  new DataView(headMsg.buffer).setBigUint64(20, 1n, false)
  headMsg.set(rootBytes, 28)
  new DataView(headMsg.buffer).setBigUint64(60, 1_700_000_000_000n, false)
  const headSigB64 = Buffer.from(await crypto.subtle.sign({ name: "Ed25519" }, ktKeys.privateKey, headMsg)).toString("base64")

  globalThis.fetch = async (url, options = {}) => {
    const parsed = new URL(url)
    apiRequests.push({ url, method: options.method || "GET" })
    if (parsed.pathname === "/.well-known/elektrine-build.json") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: "1.0.0",
          algorithm: "sha384",
          assets: { "/assets/app.js": "sha384-GOOD" },
          inline: [],
          signed: { manifest: manifestJson, signature: releaseSig },
          kt: {
            address: "_frontend-manifest@elektrine.internal",
            fingerprint: `manifest:${fpHex}`,
            head: {
              size: 1,
              root: rootB64,
              timestamp: 1_700_000_000_000,
              public_key: ktPubB64,
              signature: headSigB64
            },
            proof: {
              leaf: Buffer.from(leaf).toString("base64"),
              position: 0,
              size: 1,
              path: []
            }
          }
        })
      }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  }

  // 1) Locked vault: context menu page capture & file capture MUST NOT hit /api/ext/v1/engram/sources
  await listeners.onContextClicked(
    { menuItemId: "engram-capture-page", pageUrl: "https://secret.example/doc" },
    { id: 30, url: "https://secret.example/doc", title: "Secret Doc" }
  )
  await listeners.onContextClicked(
    { menuItemId: "engram-capture-file", srcUrl: "https://cdn.example.com/doc.pdf" },
    { id: 30, url: "https://secret.example/doc" }
  )
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(apiRequests.some((r) => r.url.includes("/engram/sources")), false)

  // 2) Sticky code verification failure on tab 44:
  badges.length = 0
  const elektrineTabSender = {
    url: "https://elektrine.test/mail",
    tab: { id: 44, url: "https://elektrine.test/mail" }
  }

  // First report has an injected evil inline script -> fails ("!")
  const firstVerify = await sendBgMessage(
    {
      type: "code-verify:report",
      report: {
        tags: [{ url: "https://elektrine.test/assets/app.js", integrity: "sha384-GOOD" }],
        inline: ["sha256-EVIL_INLINE"],
        resources: []
      }
    },
    elektrineTabSender
  )
  assert.equal(firstVerify.status, "failed")
  assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 44).at(-1)?.text, "!")

  // Second report (e.g. from a clean subframe or after a clean mutation) -> MUST stay failed ("!")!
  const secondVerify = await sendBgMessage(
    {
      type: "code-verify:report",
      report: {
        tags: [{ url: "https://elektrine.test/assets/app.js", integrity: "sha384-GOOD" }],
        inline: [],
        resources: []
      }
    },
    elektrineTabSender
  )
  assert.equal(secondVerify.status, "failed")
  assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 44).at(-1)?.text, "!")

  // Top-level navigation (tabs.onUpdated status: "loading") resets sticky failure so clean page verifies ("OK")!
  listeners.onUpdated(44, { status: "loading" })
  const afterNavVerify = await sendBgMessage(
    {
      type: "code-verify:report",
      report: {
        tags: [{ url: "https://elektrine.test/assets/app.js", integrity: "sha384-GOOD" }],
        inline: [],
        resources: []
      }
    },
    elektrineTabSender
  )
  assert.equal(afterNavVerify.status, "verified")
  assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 44).at(-1)?.text, "OK")
})

test("background SIGN_IN surfaces legacy_upgrade_confirmation_required before allowing legacy enrollment", async () => {
  resetState()
  const requests = []
  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    const body = options.body ? JSON.parse(options.body) : null
    requests.push({ path, body })
    if (path === "/api/auth/opaque/params") {
      return { ok: false, status: 404, json: async () => ({}) }
    }
    if (path === "/api/auth/srp/challenge") {
      return { ok: true, status: 200, json: async () => ({ enroll: true, identity: "legacy-bob" }) }
    }
    if (path === "/api/auth/login") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ token: "ept_bob", user: { id: 901, username: "legacy-bob" } })
      }
    }
    if (path === "/api/ext/v1/nerve/entries") {
      return { ok: true, status: 200, json: async () => ({ data: { user_id: 901, master_configured: false, entries: [] } }) }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  // Without allowLegacyUpgrade -> returns legacy_upgrade_confirmation_required without sending password
  const step1 = await sendBgMessage(
    {
      type: "nerve:sign-in",
      serverUrl: "https://elektrine.test",
      username: "legacy-bob",
      password: "my-legacy-password-123"
    },
    extSender
  )
  assert.equal(step1.ok, true)
  assert.equal(step1.status, "legacy_upgrade_confirmation_required")
  assert.match(step1.warning, /Never continue if you created this account with Zero-Knowledge encryption/)
  assert.equal(requests.some((r) => r.path === "/api/auth/login"), false)

  // With allowLegacyUpgrade: true -> completes migration and stores userId = 901
  const step2 = await sendBgMessage(
    {
      type: "nerve:sign-in",
      serverUrl: "https://elektrine.test",
      username: "legacy-bob",
      password: "my-legacy-password-123",
      allowLegacyUpgrade: true
    },
    extSender
  )
  assert.equal(step2.ok, true)
  assert.equal(step2.status, "signed_in")
  assert.equal(localValues.userId, 901)
  assert.equal(localValues["elektrine:srp:legacy-bob"], undefined)
  const hashedSrpKeys = Object.keys(localValues).filter((k) => k.startsWith("elektrine:srp-h3:"))
  assert.equal(hashedSrpKeys.length, 1)
  assert.equal(localValues[hashedSrpKeys[0]], "3")
})

test("Nerve extension supports http://*.onion URLs, Monarch pairing username decryption/sanitization, and full-page Engram capture", async () => {
  resetState()

  // 1) normalizeServerUrl permits http://*.onion alongside https:// and localhost, rejecting clearnet http://
  assert.equal(
    normalizeServerUrl("http://elektrinev3onion777.onion/"),
    "http://elektrinev3onion777.onion"
  )
  assert.equal(
    normalizeServerUrl("elektrinev3onion777.onion"),
    "http://elektrinev3onion777.onion"
  )
  assert.throws(() => normalizeServerUrl("http://elektrine.example.com"), /https:\/\/|\.onion/)

  // 2) Pseudonymous a<14-hex> usernames are always sanitized to "Monarch"
  assert.equal(sanitizeDisplayUsername("a0123456789abcd"), "Monarch")
  assert.equal(sanitizeDisplayUsername("real_user"), "real_user")

  // 3) Pairing on http://*.onion hands off key + decrypts encrypted_identity (never storing a<14-hex>)
  const onionOrigin = "http://elektrinev3onion777.onion"
  const pairingId = "0123456789abcdef0123456789abcdef"
  const pairingSecret = "f".repeat(64)
  const mdk = crypto.getRandomValues(new Uint8Array(32))

  // Encrypt Monarch identity using HKDF("monarch_identity") matching web monarch_identity.js
  const monarchKey = await deriveFeatureKey(mdk, "monarch_identity")
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aadContext = {
    algorithm: "AES-GCM",
    kdf: "master",
    purpose: "elektrine-monarch-identity-v1",
    version: 1
  }
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: new TextEncoder().encode(JSON.stringify(aadContext))
      },
      monarchKey,
      new TextEncoder().encode(JSON.stringify({ username: "monarch_onion" }))
    )
  )
  const encryptedIdentity = {
    version: 1,
    algorithm: "AES-GCM",
    kdf: "master",
    aad_context: aadContext,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ct)
  }

  const directDecrypted = await decryptMonarchIdentity(mdk, encryptedIdentity)
  assert.equal(directDecrypted.username, "monarch_onion")

  await setPendingPairing({ pairingId, pairingSecret, origin: onionOrigin })
  const connectUrl = `${onionOrigin}/account/nerve/extension/connect?pairing_id=${pairingId}`
  const onionConnectSender = {
    url: connectUrl,
    frameId: 0,
    tab: { id: 77, url: connectUrl }
  }

  const secretReply = await sendBgMessage({ type: "nerve-pairing:secret" }, onionConnectSender)
  assert.equal(secretReply.ok, true)
  assert.equal(secretReply.pairingSecret, pairingSecret)

  const { deriveFeatureKeyBytes } = await import("./lib/crypto.js")
  const nerveSubkey = await deriveFeatureKeyBytes(mdk, "nerve")
  const stageReply = await sendBgMessage(
    {
      type: "nerve-pairing:vault-key",
      key: bytesToBase64(nerveSubkey),
      keyScope: "nerve",
      username: "monarch_onion"
    },
    onionConnectSender
  )
  assert.equal(stageReply.ok, true)
  assert.equal(stageReply.stored, true)

  localValues.serverUrl = onionOrigin
  localValues.apiToken = "ekt_monarch_pat"
  localValues.userId = 404
  localValues.username = "a0123456789abcd"

  let authMeHit = false
  let capturedSource = null
  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    if (path === "/api/auth/me") {
      authMeHit = true
      return { ok: false, status: 401, json: async () => ({}) }
    }
    if (path === "/api/ext/v1/engram/sources" && options.method === "POST") {
      capturedSource = JSON.parse(options.body).source
      return { ok: true, status: 201, json: async () => ({ data: { source: { id: 1 } } }) }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  const unlockReply = await sendBgMessage(
    {
      type: "nerve:pairing-unlock",
      encryptedIdentity,
      monarchMode: true
    },
    extSender
  )
  assert.equal(unlockReply.ok, true)
  assert.equal(unlockReply.unlocked, true)
  assert.equal(unlockReply.keyScope, "nerve")
  assert.equal(unlockReply.username, "monarch_onion")
  assert.equal(
    localValues.username,
    "Monarch",
    "decrypted Monarch username must never persist in plaintext in chrome.storage.local"
  )
  assert.equal(sessionValues.monarchSessionUsername, "monarch_onion")
  assert.equal(authMeHit, false, "stored userId from pairing avoids /api/auth/me")
  assert.equal(sessionValues.vaultSession?.keyScope, "nerve")
  assert.notEqual(sessionValues.vaultSession?.mdk, bytesToBase64(mdk))

  // Verify Nerve-scoped pairing key CANNOT be misused as an MDK for Engram capture
  listeners.onContextClicked(
    { menuItemId: "engram-capture-page", pageUrl: `${onionOrigin}/research` },
    { id: 77, url: `${onionOrigin}/research`, title: "Onion Research Note" }
  )
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(capturedSource, null, "Nerve-scoped pairing key must not capture to Engram")

  // 4) After full-vault unlock (mdk scope), context-menu page capture on http://*.onion encrypts to Engram
  sessionValues.vaultSession = {
    mdk: bytesToBase64(mdk),
    keyScope: "mdk",
    expiresAt: Date.now() + 60_000
  }
  const prevSendMessage = globalThis.chrome.tabs.sendMessage
  globalThis.chrome.tabs.sendMessage = (_tabId, msg, cb) => {
    if (msg?.type === "engram:get-page-capture") {
      cb?.({
        ok: true,
        capture: {
          url: `${onionOrigin}/research`,
          title: "Onion Research Note",
          selectionText: "",
          pageText: "Full readable text extracted from the onion research article."
        }
      })
      return
    }
    cb?.({ ok: true })
  }

  try {
    listeners.onContextClicked(
      { menuItemId: "engram-capture-page", pageUrl: `${onionOrigin}/research` },
      { id: 77, url: `${onionOrigin}/research`, title: "Onion Research Note" }
    )
    for (let i = 0; i < 40 && !capturedSource; i += 1) {
      await new Promise((r) => setTimeout(r, 5))
    }
    const engramKey = await deriveFeatureKey(mdk, "engram")
    assert.ok(capturedSource?.encrypted_content)
    assert.ok(capturedSource?.encrypted_title)
    assert.equal(typeof capturedSource?.rid, "string")
    const openedCapture = JSON.parse(
      await decryptValue(capturedSource.encrypted_content, engramKey, {
        field: "content",
        purpose: "engram",
        rid: capturedSource.rid,
        uid: 404,
        v: 3
      })
    )
    const openedTitle = JSON.parse(
      await decryptValue(capturedSource.encrypted_title, engramKey, {
        field: "title",
        purpose: "engram",
        rid: capturedSource.rid,
        uid: 404,
        v: 3
      })
    )
    assert.equal(openedCapture.title, "Onion Research Note")
    assert.equal(openedTitle.title, "Onion Research Note")
    assert.equal(
      openedCapture.body,
      "Full readable text extracted from the onion research article."
    )
    const lockReply = await sendBgMessage({ type: "nerve:lock-vault" }, extSender)
    assert.equal(lockReply.ok, true)
    assert.equal(sessionValues.monarchSessionUsername, undefined)
    assert.equal(localValues.username, "Monarch")
  } finally {
    globalThis.chrome.tabs.sendMessage = prevSendMessage
  }
})

test("background STAGE_ENTRY_FILL and RESOLVE_STAGED_FILL bind strictly to sender.url origin and verify entryAllowedForPage", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 415

  const bankEntry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Elektrine Bank",
      login_username: "ada",
      website: "https://bank.example.com"
    },
    password: "bank-staged-secret",
    notes: ""
  })

  const exactEntry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Exact Path Login",
      login_username: "ada",
      website: "https://bank.example.com/login",
      match: "exact"
    },
    password: "exact-only-secret",
    notes: ""
  })

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: userId,
            master_configured: true,
            encryption_enabled: true,
            entries: [
              { id: 55, user_id: userId, ...bankEntry },
              { id: 56, user_id: userId, ...exactEntry }
            ]
          }
        })
      }
    }
    if (path === "/api/ext/v1/nerve/entries/55") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { entry: { id: 55, user_id: userId, ...bankEntry } } })
      }
    }
    if (path === "/api/ext/v1/nerve/entries/56") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { entry: { id: 56, user_id: userId, ...exactEntry } } })
      }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  const evilTabSender = {
    url: "https://evil.example.org/phish",
    tab: { id: 91, url: "https://evil.example.org/phish" }
  }
  const bankStep1Sender = {
    url: "https://bank.example.com/step1",
    tab: { id: 92, url: "https://bank.example.com/step1" }
  }
  const bankStep2Sender = {
    url: "https://bank.example.com/step2",
    tab: { id: 92, url: "https://bank.example.com/step2" }
  }

  // 1) Evil tab cannot stage bank entry even with empty or spoofed payload.pageUrl/website
  const evilStageSpoofed = await sendBgMessage(
    {
      type: "nerve:stage-entry-fill",
      payload: {
        entryId: 55,
        pageUrl: "https://bank.example.com/login",
        website: "https://bank.example.com"
      }
    },
    evilTabSender
  )
  assert.equal(evilStageSpoofed.ok, false)
  assert.match(evilStageSpoofed.error, /not saved for the current site/)

  const evilStageEmpty = await sendBgMessage(
    {
      type: "nerve:stage-entry-fill",
      payload: { entryId: 55, pageUrl: "", website: "" }
    },
    evilTabSender
  )
  assert.equal(evilStageEmpty.ok, false)

  // 2) Legitimate bank tab stages entry; staged.origin is strictly bound to sender.url origin
  const stagedOk = await sendBgMessage(
    {
      type: "nerve:stage-entry-fill",
      payload: { entryId: 55, pageUrl: "https://spoofed.invalid/", website: "" }
    },
    bankStep1Sender
  )
  assert.equal(stagedOk.ok, true)
  assert.equal(stagedOk.staged, true)
  assert.equal((await getStagedFill(92))?.origin, "https://bank.example.com")

  // 3) Cross-origin navigation / iframe spoofing message.page.url is rejected and cleared
  const evilResolveOnTab92 = await sendBgMessage(
    {
      type: "nerve:resolve-staged-fill",
      page: { url: "https://bank.example.com/step2", hasVisiblePasswordField: true }
    },
    {
      url: "https://evil.example.org/steal",
      frameId: 2,
      tab: { id: 92, url: "https://bank.example.com/step2" }
    }
  )
  assert.equal(evilResolveOnTab92.ok, true)
  assert.equal(evilResolveOnTab92.status, "none")
  assert.equal(evilResolveOnTab92.credentials, undefined)
  assert.equal(await getStagedFill(92), null)

  // 4) Malformed/empty staged origin & host in session storage must be rejected and cleared
  await setStagedFill(92, {
    entryId: 55,
    origin: "",
    pageUrl: "",
    website: "",
    stagedAt: Date.now()
  })
  const emptyStagedResolve = await sendBgMessage(
    {
      type: "nerve:resolve-staged-fill",
      page: { url: "https://bank.example.com/step2", hasVisiblePasswordField: true }
    },
    bankStep2Sender
  )
  assert.equal(emptyStagedResolve.ok, true)
  assert.equal(emptyStagedResolve.status, "none")
  assert.equal(await getStagedFill(92), null)

  // 5) Exact-match entry staged on /login must NOT resolve on /other even on the same origin
  const exactStage = await sendBgMessage(
    {
      type: "nerve:stage-entry-fill",
      payload: { entryId: 56 }
    },
    {
      url: "https://bank.example.com/login",
      tab: { id: 92, url: "https://bank.example.com/login" }
    }
  )
  assert.equal(exactStage.ok, true)
  assert.equal(exactStage.staged, true)

  const exactOtherPathResolve = await sendBgMessage(
    {
      type: "nerve:resolve-staged-fill",
      page: { url: "https://bank.example.com/login", hasVisiblePasswordField: true }
    },
    {
      url: "https://bank.example.com/other",
      tab: { id: 92, url: "https://bank.example.com/other" }
    }
  )
  assert.equal(exactOtherPathResolve.ok, true)
  assert.equal(exactOtherPathResolve.status, "none")
  assert.equal(exactOtherPathResolve.credentials, undefined)

  // 6) Legitimate same-origin step 2 resolves and returns credentials
  const validStage = await sendBgMessage(
    {
      type: "nerve:stage-entry-fill",
      payload: { entryId: 55 }
    },
    bankStep1Sender
  )
  assert.equal(validStage.ok, true)
  assert.equal(validStage.staged, true)

  const validResolve = await sendBgMessage(
    {
      type: "nerve:resolve-staged-fill",
      page: { hasVisiblePasswordField: true }
    },
    bankStep2Sender
  )
  assert.equal(validResolve.ok, true)
  assert.equal(validResolve.status, "ready")
  assert.equal(validResolve.entryId, 55)
  assert.equal(validResolve.credentials.username, "ada")
  assert.equal(validResolve.credentials.password, "bank-staged-secret")
})

test("background captureContextToEngram resolves userId via /api/auth/me when missing and falls back when unavailable", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const engramKey = await deriveFeatureKey(mdk, "engram")
  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  let capturedSource = null
  let authMeMode = "ok"
  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    if (path === "/api/auth/me") {
      if (authMeMode === "ok") {
        return { ok: true, status: 200, json: async () => ({ user: { id: 612, username: "ada" } }) }
      }
      return { ok: false, status: 500, json: async () => ({}) }
    }
    if (path === "/api/ext/v1/nerve/vault/status") {
      return { ok: false, status: 500, json: async () => ({}) }
    }
    if (path === "/api/ext/v1/engram/sources" && options.method === "POST") {
      capturedSource = JSON.parse(options.body).source
      return { ok: true, status: 201, json: async () => ({ data: { source: { id: 2 } } }) }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  // Case 1: userId missing in settings -> resolved from /api/auth/me (612)
  listeners.onContextClicked(
    { menuItemId: "engram-capture-selection", pageUrl: "https://example.org/a", selectionText: "hello world" },
    { id: 11, url: "https://example.org/a", title: "Page A" }
  )
  for (let i = 0; i < 40 && !capturedSource; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  const openedWithUid = JSON.parse(
    await decryptValue(capturedSource.encrypted_content, engramKey, {
      field: "content",
      purpose: "engram",
      rid: capturedSource.rid,
      uid: 612,
      v: 3
    })
  )
  assert.equal(openedWithUid.body, "hello world")
  const openedTitleWithUid = JSON.parse(
    await decryptValue(capturedSource.encrypted_title, engramKey, {
      field: "title",
      purpose: "engram",
      rid: capturedSource.rid,
      uid: 612,
      v: 3
    })
  )
  assert.equal(openedTitleWithUid.title, "Selection from Page A")
  // Cross-field decryption must fail
  await assert.rejects(
    decryptValue(capturedSource.encrypted_title, engramKey, {
      field: "content",
      purpose: "engram",
      rid: capturedSource.rid,
      uid: 612,
      v: 3
    })
  )

  // Case 2: userId unavailable -> falls back to ENGRAM_SOURCE_AAD
  delete localValues.userId
  authMeMode = "fail"
  capturedSource = null
  listeners.onContextClicked(
    { menuItemId: "engram-capture-selection", pageUrl: "https://example.org/b", selectionText: "fallback note" },
    { id: 12, url: "https://example.org/b", title: "Page B" }
  )
  for (let i = 0; i < 40 && !capturedSource; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  const openedFallback = JSON.parse(
    await decryptValue(capturedSource.encrypted_content, engramKey, ENGRAM_SOURCE_AAD)
  )
  assert.equal(openedFallback.body, "fallback note")
})

test("background OPAQUE unlock surfaces clear offline, 503, and 429 errors instead of wrong-password", async () => {
  resetState()
  const serverUrl = "https://elektrine.test"
  localValues.serverUrl = serverUrl
  localValues.apiToken = "ekt_monarch_pat"

  const opaqueWrappedDek = {
    version: 3,
    algorithm: "AES-GCM",
    kdf: "opaque-export",
    opaque_version: 1,
    iv: bytesToBase64(crypto.getRandomValues(new Uint8Array(12))),
    ciphertext: bytesToBase64(crypto.getRandomValues(new Uint8Array(48)))
  }

  // Seed cached vault via syncVault for offline fallback on listEntries
  const { syncVault } = await import("./lib/cache.js")
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: 99,
            master_configured: true,
            encryption_enabled: true,
            master_wrapped_dek: opaqueWrappedDek,
            entries: []
          }
        })
      }
    }
    throw new Error(`Unexpected path: ${path}`)
  }
  await syncVault({ serverUrl, apiToken: "ekt_monarch_pat" })

  // 1) Offline during opaqueConfirm / opaqueParams
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries" || path === "/api/auth/opaque/params") {
      throw new TypeError("Failed to fetch")
    }
    throw new Error(`Unexpected path: ${path}`)
  }
  const offlineReply = await sendBgMessage(
    { type: "nerve:unlock-vault", passphrase: "correct-password" },
    extSender
  )
  assert.equal(offlineReply.ok, false)
  assert.match(offlineReply.error, /offline.*Monarch OPAQUE|PIN unlock/i)

  // 2) 503 Monarch oracle sealed during opaqueConfirm
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      throw new TypeError("Failed to fetch")
    }
    if (path === "/api/auth/opaque/params") {
      return { ok: false, status: 404, json: async () => ({}) }
    }
    if (path === "/api/ext/v1/auth/opaque/confirm") {
      return { ok: false, status: 503, json: async () => ({ error: "Monarch oracle sealed" }) }
    }
    throw new Error(`Unexpected path: ${path}`)
  }
  const sealedReply = await sendBgMessage(
    { type: "nerve:unlock-vault", passphrase: "correct-password" },
    extSender
  )
  assert.equal(sealedReply.ok, false)
  assert.match(sealedReply.error, /could not verify your password right now/i)

  // 3) 429 rate-limited during opaqueConfirm
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      throw new TypeError("Failed to fetch")
    }
    if (path === "/api/auth/opaque/params") {
      return { ok: false, status: 404, json: async () => ({}) }
    }
    if (path === "/api/ext/v1/auth/opaque/confirm") {
      return { ok: false, status: 429, json: async () => ({ error: "Rate limited" }) }
    }
    throw new Error(`Unexpected path: ${path}`)
  }
  const rateReply = await sendBgMessage(
    { type: "nerve:unlock-vault", passphrase: "correct-password" },
    extSender
  )
  assert.equal(rateReply.ok, false)
  assert.match(rateReply.error, /Too many unlock attempts/i)
})

test("background OPAQUE unlock fails closed without calling opaque/confirm when pq_ake === 'xwing' has missing or wrong-length server_xwing_pk", async () => {
  resetState()
  const serverUrl = "https://elektrine.test"
  localValues.serverUrl = serverUrl
  localValues.apiToken = "ekt_monarch_pat"

  const opaqueWrappedDek = {
    version: 3,
    algorithm: "AES-GCM",
    kdf: "opaque-export",
    opaque_version: 1,
    iv: bytesToBase64(crypto.getRandomValues(new Uint8Array(12))),
    ciphertext: bytesToBase64(crypto.getRandomValues(new Uint8Array(48)))
  }

  for (const paramsPayload of [
    { version: 1, pq_ake: "xwing" },
    { version: 1, pq_ake: "xwing", server_xwing_pk: bytesToBase64(new Uint8Array(100)) }
  ]) {
    let confirmCalled = false
    globalThis.fetch = async (url) => {
      const path = new URL(url).pathname
      if (path === "/api/ext/v1/nerve/entries") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            data: {
              user_id: 99,
              master_configured: true,
              encryption_enabled: true,
              master_wrapped_dek: opaqueWrappedDek,
              entries: []
            }
          })
        }
      }
      if (path === "/api/auth/opaque/params") {
        return { ok: true, status: 200, json: async () => paramsPayload }
      }
      if (path === "/api/ext/v1/auth/opaque/confirm") {
        confirmCalled = true
        return { ok: true, status: 200, json: async () => ({}) }
      }
      throw new Error(`Unexpected path: ${path}`)
    }

    const reply = await sendBgMessage(
      { type: "nerve:unlock-vault", passphrase: "correct-password" },
      extSender
    )
    assert.equal(reply.ok, false)
    assert.match(reply.error, /invalid-server-xwing-pk/)
    assert.equal(confirmCalled, false)
  }
})

test("vault lock schedules chrome.alarms backup and wipes mdk from session storage when alarm fires", async () => {
  resetState()
  scheduledAlarms.clear()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const futureExpiry = Date.now() + 60_000
  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.vaultTimeout = "5m"
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: futureExpiry }

  // Touching the vault session schedules the persistent nerve-vault-lock alarm
  const keyReply = await sendBgMessage({ type: "nerve:get-vault-key" }, extSender)
  assert.equal(keyReply.ok, true)
  assert.ok(keyReply.mdk.length > 0)
  assert.equal(scheduledAlarms.has("nerve-vault-lock"), true)

  // Simulate session timeout elapsing while service worker was suspended, then alarm firing
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: Date.now() - 1_000 }
  assert.equal(typeof listeners.onAlarm, "function")
  listeners.onAlarm({ name: "nerve-vault-lock" })

  for (let i = 0; i < 40 && sessionValues.vaultSession; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.equal(sessionValues.vaultSession, undefined)
  assert.equal(scheduledAlarms.has("nerve-vault-lock"), false)
})

test("background fails closed if an Elektrine tab finishes loading without sending code-verify:report", async () => {
  resetState()
  localValues.serverUrl = "https://elektrine.test"

  const origSetTimeout = globalThis.setTimeout
  const origClearTimeout = globalThis.clearTimeout
  const prevSendMessage = globalThis.chrome.tabs.sendMessage
  const capturedTimers = []
  const clearedTimers = new Set()
  const lockdownMessages = []

  globalThis.setTimeout = (fn, delay) => {
    const handle = { id: capturedTimers.length + 1, fn, delay, unref() {} }
    capturedTimers.push(handle)
    return handle
  }
  globalThis.clearTimeout = (handle) => {
    if (handle) clearedTimers.add(handle.id)
  }
  globalThis.chrome.tabs.sendMessage = (tabId, msg, cb) => {
    if (msg?.type === "code-verify:lockdown") {
      lockdownMessages.push({ tabId, msg })
    }
    cb?.({ ok: true })
  }

  try {
    // Tab 501 loads https://elektrine.test/login and reaches status: "complete" without reporting
    listeners.onUpdated(501, { status: "loading" })
    listeners.onUpdated(501, { status: "complete" }, { id: 501, url: "https://elektrine.test/login" })
    // Allow async isElektrinePage() to settle and arm the timeout
    await new Promise((r) => origSetTimeout(r, 10))

    assert.equal(capturedTimers.length, 1)
    assert.equal(capturedTimers[0].delay, 5000)

    // Fire the timeout -> tab MUST be marked failed ("!") and lockdown sent
    capturedTimers[0].fn()
    await new Promise((r) => origSetTimeout(r, 10))

    assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 501).at(-1)?.text, "!")
    assert.equal(lockdownMessages.length, 1)
    assert.equal(lockdownMessages[0].tabId, 501)
    assert.match(lockdownMessages[0].msg.problems[0], /timed out/i)

    // Tab 502 reports before timeout -> timer is cleared and never marks failed
    badges.length = 0
    capturedTimers.length = 0
    clearedTimers.clear()
    listeners.onUpdated(502, { status: "loading" })
    listeners.onUpdated(502, { status: "complete" }, { id: 502, url: "https://elektrine.test/mail" })
    await new Promise((r) => origSetTimeout(r, 10))
    assert.equal(capturedTimers.length, 1)
    const tab502TimerId = capturedTimers[0].id

    globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) })
    await sendBgMessage(
      { type: "code-verify:report", report: { tags: [], inline: [], resources: [] } },
      { url: "https://elektrine.test/mail", tab: { id: 502, url: "https://elektrine.test/mail" } }
    )
    assert.equal(clearedTimers.has(tab502TimerId), true)
  } finally {
    globalThis.setTimeout = origSetTimeout
    globalThis.clearTimeout = origClearTimeout
    globalThis.chrome.tabs.sendMessage = prevSendMessage
  }
})

test("OPEN_OPTIONS validates sender and passkey bridge/page enforce event.origin === window.location.origin", async () => {
  resetState()
  let openOptionsCalls = 0
  globalThis.chrome.runtime.openOptionsPage = () => {
    openOptionsCalls += 1
  }

  // 1) Unauthorized senders rejected on OPEN_OPTIONS
  const noSender = await sendBgMessage({ type: "ui:open-options" }, {})
  assert.equal(noSender.ok, false)
  const clearnetHttpSender = await sendBgMessage(
    { type: "ui:open-options" },
    { url: "http://evil.example/page", tab: { id: 88, url: "http://evil.example/page" } }
  )
  assert.equal(clearnetHttpSender.ok, false)
  assert.equal(openOptionsCalls, 0)

  // 2) Extension page and valid HTTPS content script senders allowed
  const extOk = await sendBgMessage({ type: "ui:open-options" }, extSender)
  assert.equal(extOk.ok, true)
  const contentOk = await sendBgMessage(
    { type: "ui:open-options" },
    { url: "https://example.com/login", tab: { id: 89, url: "https://example.com/login" } }
  )
  assert.equal(contentOk.ok, true)
  assert.equal(openOptionsCalls, 2)

  // 3) passkey_bridge.js ignores wrong-origin and "null"-origin window messages
  const { readFileSync } = await import("node:fs")
  const { dirname, join } = await import("node:path")
  const { fileURLToPath } = await import("node:url")
  const vm = await import("node:vm")
  const here = dirname(fileURLToPath(import.meta.url))

  const bridgeSrc = readFileSync(join(here, "passkey_bridge.js"), "utf8")
  let bridgeListener = null
  const forwardedToBg = []
  const bridgeWindow = {
    location: { origin: "https://site.example" },
    addEventListener(type, fn) {
      if (type === "message") bridgeListener = fn
    },
    postMessage() {}
  }
  vm.runInNewContext(bridgeSrc, {
    window: bridgeWindow,
    document: { documentElement: { appendChild() {} }, createElement: () => ({}) },
    chrome: {
      runtime: {
        async sendMessage(msg) {
          forwardedToBg.push(msg)
          return { ok: true, action: "fallback" }
        }
      }
    }
  })

  // Cross-origin & null-origin events must be dropped
  bridgeListener({
    source: bridgeWindow,
    origin: "https://attacker.example",
    data: { channel: "elektrine-nerve-passkey", direction: "to-extension", id: "1", kind: "get", options: {} }
  })
  bridgeListener({
    source: bridgeWindow,
    origin: "null",
    data: { channel: "elektrine-nerve-passkey", direction: "to-extension", id: "2", kind: "get", options: {} }
  })
  assert.equal(forwardedToBg.length, 0)

  // Same-origin event is accepted
  bridgeListener({
    source: bridgeWindow,
    origin: "https://site.example",
    data: { channel: "elektrine-nerve-passkey", direction: "to-extension", id: "3", kind: "get", options: {} }
  })
  assert.equal(forwardedToBg.length, 1)
  assert.equal(forwardedToBg[0].id, "3")

  // 4) passkey_page.js ignores wrong-origin and "null"-origin replies
  const pageSrc = readFileSync(join(here, "passkey_page.js"), "utf8")
  let pageListener = null
  const postedToBridge = []
  const credentials = {
    create: async () => "native-create",
    get: async () => "native-get"
  }
  const pageWindow = {
    location: { origin: "https://site.example" },
    PublicKeyCredential: function PublicKeyCredential() {},
    AuthenticatorAttestationResponse: function AuthenticatorAttestationResponse() {},
    AuthenticatorAssertionResponse: function AuthenticatorAssertionResponse() {},
    addEventListener(type, fn) {
      if (type === "message") pageListener = fn
    },
    postMessage(msg) {
      postedToBridge.push(msg)
    }
  }
  vm.runInNewContext(pageSrc, {
    window: pageWindow,
    navigator: { credentials },
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    DOMException: globalThis.DOMException,
    Uint8Array,
    ArrayBuffer,
    Promise,
    Map,
    Object
  })

  const getPromise = credentials.get({
    publicKey: { challenge: new Uint8Array([1, 2, 3]), rpId: "site.example" }
  })
  assert.equal(postedToBridge.length, 1)
  const reqId = postedToBridge[0].id

  let settled = false
  getPromise.then(() => {
    settled = true
  })

  // Spoofed origins must NOT resolve the pending request
  pageListener({
    source: pageWindow,
    origin: "https://attacker.example",
    data: { channel: "elektrine-nerve-passkey", direction: "to-page", id: reqId, reply: { action: "fallback" } }
  })
  pageListener({
    source: pageWindow,
    origin: "null",
    data: { channel: "elektrine-nerve-passkey", direction: "to-page", id: reqId, reply: { action: "fallback" } }
  })
  await Promise.resolve()
  assert.equal(settled, false)

  // Matching same-origin reply resolves it
  pageListener({
    source: pageWindow,
    origin: "https://site.example",
    data: { channel: "elektrine-nerve-passkey", direction: "to-page", id: reqId, reply: { action: "fallback" } }
  })
  assert.equal(await getPromise, "native-get")
})

test("background getNerveSession persists updated server theme and monarchMode for GET_THEME", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const userId = 512

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  localValues.theme = { mode: "dark", values: { color_primary: "#5ec8ff" } }
  localValues.monarchMode = false
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  const updatedTheme = {
    mode: "custom",
    overrides: { color_primary: "#123456", color_base_100: "#0b0d11" },
    values: { color_primary: "#123456", color_base_100: "#0b0d11" }
  }

  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: userId,
            master_configured: true,
            encryption_enabled: true,
            monarch_mode: true,
            theme: updatedTheme,
            entries: []
          }
        })
      }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  const pageSender = {
    url: "https://site.example/login",
    frameId: 0,
    tab: { id: 101, url: "https://site.example/login" }
  }

  const suggestReply = await sendBgMessage(
    { type: "nerve:get-suggestions", pageUrl: "https://site.example/login", query: "" },
    pageSender
  )
  assert.equal(suggestReply.ok, true)

  const themeReply = await sendBgMessage({ type: "nerve:get-theme" }, pageSender)
  assert.equal(themeReply.ok, true)
  assert.deepEqual(themeReply.theme, updatedTheme)
  assert.equal(themeReply.monarchMode, true)
  assert.deepEqual(localValues.theme, updatedTheme)
  assert.equal(localValues.monarchMode, true)
})

test("vaultTimeout storage change does not resurrect an already-expired MV3 vaultSession", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  localValues.vaultTimeout = 15
  sessionValues.vaultSession = {
    mdk: bytesToBase64(mdk),
    expiresAt: Date.now() - 10_000
  }

  assert.equal(typeof listeners.onStorageChanged, "function")
  listeners.onStorageChanged({ vaultTimeout: { oldValue: 15, newValue: 30 } }, "local")
  await new Promise((resolve) => setTimeout(resolve, 25))

  assert.equal(
    sessionValues.vaultSession ?? null,
    null,
    "touchVaultSession must lock/clear expired vaultSession rather than extending expiresAt"
  )
})

test("subframe verified report does not clear main-frame timeout or grant OK badge, while subframe failure triggers sticky lockdown", async () => {
  resetState()
  localValues.serverUrl = "https://elektrine.test"

  const realSetTimeout = globalThis.setTimeout
  const realClearTimeout = globalThis.clearTimeout
  const activeTimers = new Map()
  let nextTimerId = 900
  globalThis.setTimeout = (fn, ms) => {
    const id = nextTimerId++
    activeTimers.set(id, { fn, ms })
    return id
  }
  globalThis.clearTimeout = (id) => {
    activeTimers.delete(id)
  }

  try {
    // Prepare a valid KT-only manifest for https://elektrine.test
    const ktKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const ktPubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", ktKeys.publicKey))
    const ktPubB64 = bytesToBase64(ktPubBytes)
    const assets = { "/assets/app.js": "sha384-GOOD" }
    const manifestJson = JSON.stringify({
      format: "elektrine-frontend-manifest-v1",
      algorithm: "sha384",
      assets
    })
    const fpDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(manifestJson)))
    const fpHex = Array.from(fpDigest, (b) => b.toString(16).padStart(2, "0")).join("")
    const manifestFp = `manifest:${fpHex}`
    const addrHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode("elektrine-kt:_frontend-manifest@elektrine.internal"))
    )
    const leaf = new Uint8Array(75)
    leaf[0] = 1
    leaf.set(addrHash, 1)
    leaf[33] = 4
    leaf[34] = 32
    leaf.set(fpDigest, 35)
    const rootBytes = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new Uint8Array([0, ...leaf]))
    )
    const rootB64 = bytesToBase64(rootBytes)
    const headMsg = new Uint8Array(68)
    headMsg.set(new TextEncoder().encode("elektrine-kt-head-v1"), 0)
    new DataView(headMsg.buffer).setBigUint64(20, 1n, false)
    headMsg.set(rootBytes, 28)
    new DataView(headMsg.buffer).setBigUint64(60, 1_700_000_000_000n, false)
    const headSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ktKeys.privateKey, headMsg))

    globalThis.fetch = async (url) => {
      const p = new URL(url).pathname
      if (p === "/.well-known/elektrine-build.json") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            version: "1.0.0",
            algorithm: "sha384",
            assets,
            inline: [],
            kt: { address: "_frontend-manifest@elektrine.internal", fingerprint: manifestFp }
          })
        }
      }
      if (p === "/api/kt/head") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            size: 1,
            root: rootB64,
            timestamp: 1_700_000_000_000,
            public_key: ktPubB64,
            signature: bytesToBase64(headSig)
          })
        }
      }
      if (p === "/api/kt/proof") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ leaf: bytesToBase64(leaf), position: 0, size: 1, path: [] })
        }
      }
      return { ok: false, status: 404, json: async () => ({}) }
    }

    // 1. Tab 77 finishes loading -> starts failsafe timer
    listeners.onUpdated(77, { status: "loading" })
    listeners.onUpdated(77, { status: "complete", url: "https://elektrine.test/mail" }, { id: 77, url: "https://elektrine.test/mail" })
    await new Promise((r) => realSetTimeout(r, 15))
    assert.equal(activeTimers.size, 1, "main-frame failsafe timer should be active")

    // 2. Clean subframe (frameId: 5) reports verified -> MUST NOT clear timer or set OK badge!
    badges.length = 0
    const subframeRes = await sendBgMessage(
      {
        type: "code-verify:report",
        report: {
          tags: [{ url: "https://elektrine.test/assets/app.js", integrity: "sha384-GOOD" }],
          inline: [],
          resources: []
        }
      },
      { url: "https://elektrine.test/embed", frameId: 5, tab: { id: 77, url: "https://elektrine.test/mail" } }
    )
    assert.equal(subframeRes.status, "verified")
    assert.equal(activeTimers.size, 1, "subframe verified report must NOT clear main-frame failsafe timer")
    assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 77).length, 0)

    // 3. Main frame (frameId: 0) reports verified -> clears timer and sets OK badge!
    const mainRes = await sendBgMessage(
      {
        type: "code-verify:report",
        report: {
          tags: [{ url: "https://elektrine.test/assets/app.js", integrity: "sha384-GOOD" }],
          inline: [],
          resources: []
        }
      },
      { url: "https://elektrine.test/mail", frameId: 0, tab: { id: 77, url: "https://elektrine.test/mail" } }
    )
    assert.equal(mainRes.status, "verified")
    assert.equal(activeTimers.size, 0, "main-frame verified report must clear failsafe timer")
    assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 77).at(-1)?.text, "OK")

    // 4. Subframe failure (frameId: 9) triggers sticky tab lockdown ("!")
    const subFail = await sendBgMessage(
      {
        type: "code-verify:report",
        report: {
          tags: [{ url: "https://elektrine.test/assets/app.js", integrity: "sha384-GOOD" }],
          inline: ["sha256-EVIL_SUBFRAME"],
          resources: []
        }
      },
      { url: "https://elektrine.test/embed", frameId: 9, tab: { id: 77, url: "https://elektrine.test/mail" } }
    )
    assert.equal(subFail.status, "failed")
    assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 77).at(-1)?.text, "!")
  } finally {
    globalThis.setTimeout = realSetTimeout
    globalThis.clearTimeout = realClearTimeout
  }
})

test("background guards official trailing-dot & subdomain origins, reschedules early VAULT_LOCK_ALARM, prefers sender.url, and hardens offscreen.js + passkey_bridge.js", async () => {
  resetState()
  scheduledAlarms.clear()

  // 1) Official Elektrine trailing-dot and app subdomain origins are recognized as Elektrine pages
  localValues.serverUrl = "https://elektrine.com"
  for (const pageUrl of ["https://elektrine.com./login", "https://admin.elektrine.com/login", "https://mail.elektrine.com/mail"]) {
    const sender = { url: pageUrl, frameId: 0, tab: { id: 601, url: pageUrl } }
    const cvEnabled = await sendBgMessage({ type: "code-verify:enabled" }, sender)
    assert.equal(cvEnabled.enabled, true, `code-verify must be enabled for ${pageUrl}`)

    const genPass = await sendBgMessage({ type: "nerve:generate-password" }, sender)
    assert.equal(genPass.allowed, false, `password generator must be blocked on ${pageUrl}`)

    const recSub = await sendBgMessage(
      {
        type: "nerve:record-submission",
        payload: { submitUrl: pageUrl, website: pageUrl, username: "ada", password: "secret", newPassword: true }
      },
      sender
    )
    assert.equal(recSub.recorded, false, `new-password save prompt must be suppressed on ${pageUrl}`)
  }

  // Companion non-app subdomains (Forgejo, NetBird, Status, user sites) must NOT be verified against Elektrine's app manifest
  for (const pageUrl of ["https://git.elektrine.com/user/login", "https://netbird.elektrine.com/", "https://status.elektrine.com/"]) {
    const sender = { url: pageUrl, frameId: 0, tab: { id: 602, url: pageUrl } }
    const cvEnabled = await sendBgMessage({ type: "code-verify:enabled" }, sender)
    assert.equal(cvEnabled.enabled, false, `code-verify must be skipped for companion service ${pageUrl}`)

    const genPass = await sendBgMessage({ type: "nerve:generate-password" }, sender)
    assert.equal(genPass.allowed, true, `password generator must be allowed on companion service ${pageUrl}`)
  }

  // 2) Early VAULT_LOCK_ALARM reschedules without decoding mdk; within 500ms tolerance locks vault
  scheduledAlarms.clear()
  const earlyExpiry = Date.now() + 30_000
  sessionValues.vaultSession = { mdk: "NOT_DECODED_ON_ALARM", expiresAt: earlyExpiry }
  listeners.onAlarm({ name: "nerve-vault-lock" })
  await new Promise((r) => setTimeout(r, 20))
  assert.ok(sessionValues.vaultSession, "early alarm must NOT lock vault prematurely")
  assert.equal(scheduledAlarms.get("nerve-vault-lock")?.when, earlyExpiry)

  // Within 500ms tolerance -> locks immediately without decoding mdk
  sessionValues.vaultSession = { mdk: "NOT_DECODED_ON_ALARM", expiresAt: Date.now() + 200 }
  listeners.onAlarm({ name: "nerve-vault-lock" })
  for (let i = 0; i < 40 && sessionValues.vaultSession; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.equal(sessionValues.vaultSession, undefined, "alarm within 500ms tolerance must lock vault")

  // 3) senderPageUrl prefers sender.url over stale/mismatched sender.tab.url even when frameId === 0
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 711
  const bankEntry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: { type: "login", title: "Bank", login_username: "ada", website: "https://bank.example.com" },
    password: "bank-password",
    notes: ""
  })
  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }
  globalThis.fetch = async (url) => {
    const p = new URL(url).pathname
    if (p === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { user_id: userId, master_configured: true, encryption_enabled: true, entries: [{ id: 99, user_id: userId, ...bankEntry }] }
        })
      }
    }
    throw new Error(`Unexpected path: ${p}`)
  }
  const mismatchedSender = {
    url: "https://evil.example.org/phish",
    frameId: 0,
    tab: { id: 602, url: "https://bank.example.com/login" }
  }
  const mismatchSuggest = await sendBgMessage(
    { type: "nerve:get-suggestions", pageUrl: "https://bank.example.com/login", query: "" },
    mismatchedSender
  )
  assert.equal(mismatchSuggest.ok, true)
  assert.deepEqual(mismatchSuggest.entries, [], "sender.url must take precedence over sender.tab.url")

  // 4) passkey_bridge.js renders conditional offer with NO light-DOM data-offer attribute
  const { readFileSync } = await import("node:fs")
  const { dirname, join } = await import("node:path")
  const { fileURLToPath } = await import("node:url")
  const vm = await import("node:vm")
  const here = dirname(fileURLToPath(import.meta.url))

  const bridgeSrc = readFileSync(join(here, "passkey_bridge.js"), "utf8")
  let bridgeListener = null
  const appendedHosts = []
  const bgMessages = []
  const bridgeWindow = {
    location: { origin: "https://site.example" },
    addEventListener(type, fn) {
      if (type === "message") bridgeListener = fn
    },
    postMessage() {}
  }
  vm.runInNewContext(bridgeSrc, {
    window: bridgeWindow,
    document: {
      documentElement: {
        appendChild(el) {
          appendedHosts.push(el)
        }
      },
      createElement() {
        const useListeners = []
        const closeListeners = []
        const host = {
          dataset: {},
          attributes: {},
          removed: false,
          remove() {
            this.removed = true
          },
          setAttribute(k, v) {
            this.attributes[k] = v
          },
          attachShadow(opts) {
            host._shadowMode = opts.mode
            host._useListeners = useListeners
            return {
              innerHTML: "",
              querySelector(sel) {
                if (sel === "p") return { textContent: "" }
                if (sel === ".use") return { addEventListener: (_t, fn) => useListeners.push(fn) }
                if (sel === ".close") return { addEventListener: (_t, fn) => closeListeners.push(fn) }
                return null
              }
            }
          }
        }
        return host
      }
    },
    chrome: {
      runtime: {
        async sendMessage(msg) {
          bgMessages.push(msg)
          if (msg.conditional) return { ok: true, action: "offer", rpId: "site.example" }
          return { ok: true, action: "fallback" }
        }
      }
    }
  })

  bridgeListener({
    source: bridgeWindow,
    origin: "https://site.example",
    data: {
      channel: "elektrine-nerve-passkey",
      direction: "to-extension",
      id: "offer-42",
      kind: "get",
      conditional: true,
      options: { challenge: "c", rpId: "site.example", allowCredentials: [{ id: "probe" }] }
    }
  })
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(appendedHosts.length, 1)
  assert.equal(appendedHosts[0]._shadowMode, "closed")
  assert.deepEqual(Object.keys(appendedHosts[0].dataset), [], "offer host must not expose data-offer in light DOM")
  assert.deepEqual(Object.keys(appendedHosts[0].attributes), [], "offer host must have no identifying light-DOM attributes")

  // Clicking .use with untrusted event is ignored; trusted click forwards allowCredentials: []
  appendedHosts[0]._useListeners[0]({ isTrusted: false })
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(bgMessages.length, 1)
  appendedHosts[0]._useListeners[0]({ isTrusted: true })
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(bgMessages.length, 2)
  assert.deepEqual(Array.from(bgMessages[1].options.allowCredentials), [])
  assert.equal(appendedHosts[0].removed, true)

  // 5) offscreen.js enforces sender.id === chrome.runtime.id and extension origin URL
  const prevRuntimeId = globalThis.chrome.runtime.id
  const prevOnMessage = globalThis.chrome.runtime.onMessage
  let offscreenListener = null
  globalThis.chrome.runtime.id = "nerve-ext"
  globalThis.chrome.runtime.onMessage = {
    addListener(fn) {
      offscreenListener = fn
    }
  }
  try {
    await import(`./offscreen.js?test=${Date.now()}`)
    assert.equal(typeof offscreenListener, "function")

    let webReplied = false
    offscreenListener(
      { target: "offscreen", type: "offscreen:clipboard-pending" },
      { id: "nerve-ext", url: "https://evil.example/page" },
      () => {
        webReplied = true
      }
    )
    assert.equal(webReplied, false, "offscreen must reject web-origin senders")

    let foreignExtReplied = false
    offscreenListener(
      { target: "offscreen", type: "offscreen:clipboard-pending" },
      { id: "other-ext", url: "chrome-extension://nerve-ext/background.js" },
      () => {
        foreignExtReplied = true
      }
    )
    assert.equal(foreignExtReplied, false, "offscreen must reject foreign extension IDs")

    let validReply = null
    offscreenListener(
      { target: "offscreen", type: "offscreen:clipboard-pending" },
      { id: "nerve-ext", url: "chrome-extension://nerve-ext/background.js" },
      (res) => {
        validReply = res
      }
    )
    assert.deepEqual(validReply, { ok: true, pending: false })
  } finally {
    globalThis.chrome.runtime.id = prevRuntimeId
    globalThis.chrome.runtime.onMessage = prevOnMessage
  }
})

test("background handles continuity:status and continuity:check-failover with TOFU pinning and failover banner state", async () => {
  resetState()
  const edKp = ed25519.keygen()
  const pqKp = mlDsaKeygen()
  const onion = "elekhj7afj4qnrr4yd3bkzslsyo5jgfxw3orgjkhlcxifueodybyiiad.onion"
  const spki = "c".repeat(64)

  const signManifest = (seq, signerEd, signerPq = null) => {
    const nowIso = new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z")
    const expIso = new Date(Date.now() + 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z")
    const base = {
      version: "elektrine-continuity-manifest-v1",
      sequence: seq,
      issued_at: nowIso,
      expires_at: expIso,
      primary_domain: "elektrine.com",
      backup_domains: ["elektrine.org"],
      onion_hosts: [onion],
      i2p_hosts: [],
      pinned_edge_ips: [
        {
          ip: "198.51.100.42",
          site: "edge-bg1",
          tls_spki_sha256: spki,
          sev_snp_attested: true,
          measured_boot_uki: true
        }
      ],
      dnssec_ds_pins: [],
      mirrors: { github: "https://github.com/elektrine-hq", ipfs: null, nostr: null }
    }
    const payload = canonicalContinuityPayload(base)
    const signed = {
      ...base,
      signed_by: bytesToBase64(signerEd.publicKey),
      ed25519_sig: bytesToBase64(ed25519.sign(payload, signerEd.secretKey))
    }
    if (signerPq) {
      signed.pq_signed_by = bytesToBase64(signerPq.publicKey)
      signed.mldsa65_sig = bytesToBase64(mlDsaSign(payload, signerPq.secretKey))
    }
    return signed
  }

  localValues.serverUrl = "https://elektrine.com"
  let served = signManifest(2, edKp, pqKp)

  globalThis.fetch = async (url) => {
    if (new URL(url).pathname === "/.well-known/elektrine-continuity.json") {
      return { ok: true, status: 200, text: async () => JSON.stringify(served) }
    }
    return { ok: false, status: 404, text: async () => "{}" }
  }

  const verified = await sendBgMessage(
    {
      type: "continuity:check-failover",
      allowOnion: true,
      trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
      trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
    },
    extSender
  )
  assert.equal(verified.ok, true)
  assert.equal(verified.status, "verified")
  assert.equal(verified.sequence, 2)
  assert.equal(verified.pqVerified, true)
  assert.equal(verified.failoverActive, false)

  const cachedStatus = await sendBgMessage({ type: "continuity:status" }, extSender)
  assert.equal(cachedStatus.ok, true)
  assert.equal(cachedStatus.status, "verified")
  assert.equal(cachedStatus.sequence, 2)

  // Simulate registrar hijack with untrusted key -> failover banner activates with pinned mirrors
  const attackerEd = ed25519.keygen()
  served = signManifest(99, attackerEd, null)

  const hijackCheck = await sendBgMessage(
    {
      type: "continuity:check-failover",
      allowOnion: true,
      trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
      trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
    },
    extSender
  )
  assert.equal(hijackCheck.ok, true)
  assert.equal(hijackCheck.status, "failed")
  assert.equal(hijackCheck.reason, "untrusted_signer")
  assert.equal(hijackCheck.failoverActive, true)
  assert.equal(hijackCheck.failoverBanner.active, true)
  assert.equal(hijackCheck.failoverBanner.recommendedOrigin, "https://elektrine.org")
  assert.equal(hijackCheck.failoverOrigins[1].origin, `http://${onion}`)
  assert.equal(hijackCheck.failoverOrigins[2].origin, "https://198.51.100.42")
  assert.equal(hijackCheck.failoverOrigins[2].tlsSpkiSha256, spki)
})

test("background verifies UKI runtime_invariants via continuity:verify-invariants, rejects unauthenticated digests as non-verified, and catches tampered digests", async () => {
  resetState()
  localValues.serverUrl = "https://elektrine.com"

  const makeInvariants = (overrides = {}) => {
    const base = {
      version: "zero-log-invariants-v1",
      zero_writable_block_mounts: true,
      writable_non_tmpfs_mounts: [],
      swap_total_kb: 0,
      zero_swap: true,
      zero_shell_or_ssh_binaries: true,
      found_shell_paths: [],
      zero_unauthorized_outbound_sockets: true,
      unauthorized_outbound_ports: [],
      all_passed: true,
      ...overrides
    }
    return {
      ...base,
      invariants_digest_hex: computeRuntimeInvariantsDigestHex(base)
    }
  }

  const clean = makeInvariants()
  const tampered = { ...clean, swap_total_kb: 1024 }
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const pubB64 = Buffer.from(await crypto.subtle.exportKey("raw", kp.publicKey)).toString("base64")
  const sigB64 = Buffer.from(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      kp.privateKey,
      new TextEncoder().encode(`zero-log-invariants-v1\n${clean.invariants_digest_hex}`)
    )
  ).toString("base64")

  const attestedSite = {
    name: "edge-bg1",
    sev_snp_attested: true,
    measured_boot_uki: true,
    attestation_pubkey: pubB64,
    invariants_signature: sigB64,
    runtime_invariants: clean
  }

  // 1. Mixed self-signed untrusted + tampered -> overall "failed", and self-signed node MUST be unauthenticated_digest (NOT verified)
  globalThis.fetch = async (url) => {
    if (new URL(url).pathname === "/api/edge/attestations") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: "edge-attestations-v1",
          sites: [
            attestedSite,
            { name: "edge-tampered", runtime_invariants: tampered }
          ]
        })
      }
    }
    return { ok: false, status: 404, text: async () => "{}" }
  }

  const liveRes = await sendBgMessage({ type: "continuity:verify-invariants" }, extSender)
  assert.equal(liveRes.ok, true)
  assert.equal(liveRes.runtimeInvariants.status, "failed")
  assert.equal(liveRes.runtimeInvariants.totalNodes, 2)
  assert.equal(liveRes.runtimeInvariants.verifiedNodes, 0)
  assert.equal(liveRes.runtimeInvariants.unauthenticatedNodes, 1)
  assert.equal(liveRes.runtimeInvariants.failedNodes, 1)
  assert.equal(liveRes.runtimeInvariants.allPassed, false)
  assert.equal(liveRes.runtimeInvariants.nodes[0].ok, false)
  assert.equal(liveRes.runtimeInvariants.nodes[0].status, "unauthenticated_digest")
  assert.equal(liveRes.runtimeInvariants.nodes[0].authenticated, false)
  assert.equal(liveRes.runtimeInvariants.nodes[1].ok, false)

  // With explicitly pinned/verified hardware attestation trust options -> node 0 verifies cleanly
  const pinnedRes = await sendBgMessage(
    {
      type: "continuity:verify-invariants",
      trustedAttestationKeys: [pubB64],
      verifiedHardwareAttestation: true
    },
    extSender
  )
  assert.equal(pinnedRes.ok, true)
  assert.equal(pinnedRes.runtimeInvariants.verifiedNodes, 1)
  assert.equal(pinnedRes.runtimeInvariants.failedNodes, 1)
  assert.equal(pinnedRes.runtimeInvariants.nodes[0].ok, true)
  assert.equal(pinnedRes.runtimeInvariants.nodes[0].status, "verified")
  assert.equal(pinnedRes.runtimeInvariants.nodes[0].authenticated, true)

  // 2. Unauthenticated SHA-256 only (no hardware attestation / signature) -> "unauthenticated_digest" (NEVER "verified")
  globalThis.fetch = async (url) => {
    if (new URL(url).pathname === "/api/edge/attestations") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: "edge-attestations-v1",
          sites: [{ name: "edge-unsigned", runtime_invariants: clean }]
        })
      }
    }
    return { ok: false, status: 404, text: async () => "{}" }
  }
  const unauthRes = await sendBgMessage({ type: "continuity:verify-invariants" }, extSender)
  assert.equal(unauthRes.ok, true)
  assert.equal(unauthRes.runtimeInvariants.status, "unauthenticated_digest")
  assert.equal(unauthRes.runtimeInvariants.verifiedNodes, 0)
  assert.equal(unauthRes.runtimeInvariants.unauthenticatedNodes, 1)
  assert.equal(unauthRes.runtimeInvariants.allPassed, false)
  assert.equal(unauthRes.runtimeInvariants.nodes[0].status, "unauthenticated_digest")
  assert.equal(unauthRes.runtimeInvariants.nodes[0].ok, false)

  // 3. Direct message without pinned trust -> unauthenticated_digest; with pinned key + verifiedHardwareAttestation -> verified
  const directUnauth = await sendBgMessage(
    { type: "continuity:verify-invariants", invariants: clean },
    extSender
  )
  assert.equal(directUnauth.ok, true)
  assert.equal(directUnauth.verification.ok, false)
  assert.equal(directUnauth.verification.status, "unauthenticated_digest")
  assert.equal(directUnauth.verification.digestValid, true)

  const directSelfSigned = await sendBgMessage(
    { type: "continuity:verify-invariants", invariants: clean, site: attestedSite },
    extSender
  )
  assert.equal(directSelfSigned.ok, true)
  assert.equal(directSelfSigned.verification.ok, false)
  assert.equal(directSelfSigned.verification.status, "unauthenticated_digest")

  const directAttested = await sendBgMessage(
    {
      type: "continuity:verify-invariants",
      invariants: clean,
      site: attestedSite,
      trustedAttestationKeys: [pubB64],
      verifiedHardwareAttestation: true
    },
    extSender
  )
  assert.equal(directAttested.ok, true)
  assert.equal(directAttested.verification.ok, true)
  assert.equal(directAttested.verification.status, "verified")

  const directTampered = await sendBgMessage(
    { type: "continuity:verify-invariants", invariants: tampered },
    extSender
  )
  assert.equal(directTampered.ok, true)
  assert.equal(directTampered.verification.ok, false)
  assert.equal(directTampered.verification.status, "failed")
})

test("background clears timeout on unverifiable_service_worker, sends reverify ping on complete, and extends timeout while verifying", async () => {
  resetState()
  const swOrigin = "https://elektrine-sw-timeout.test"
  localValues.serverUrl = swOrigin

  const realSetTimeout = globalThis.setTimeout
  const realClearTimeout = globalThis.clearTimeout
  const prevSendMessage = globalThis.chrome.tabs.sendMessage
  const activeTimers = new Map()
  const timerDelays = []
  const sentMessages = []
  let nextTimerId = 1

  globalThis.setTimeout = (fn, delay) => {
    const id = nextTimerId++
    const handle = { id, fn, delay, unref() {} }
    activeTimers.set(id, handle)
    timerDelays.push(delay)
    return handle
  }
  globalThis.clearTimeout = (handle) => {
    if (handle?.id) activeTimers.delete(handle.id)
  }
  globalThis.chrome.tabs.sendMessage = (tabId, msg, cb) => {
    sentMessages.push({ tabId, msg })
    cb?.({ ok: true })
  }

  try {
    const swBytes = new TextEncoder().encode("// signed sw\n")
    const swHash = `sha384-${bytesToBase64(new Uint8Array(await crypto.subtle.digest("SHA-384", swBytes)))}`
    const assets = { "/assets/app.js": "sha384-GOOD", "/sw.js": swHash }
    const manifestJson = JSON.stringify({
      algorithm: "sha384",
      assets,
      format: "elektrine-frontend-manifest-v1"
    })
    const fpDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(manifestJson)))
    const fpHex = Array.from(fpDigest, (b) => b.toString(16).padStart(2, "0")).join("")
    const manifestFp = `manifest:${fpHex}`
    const addrHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode("elektrine-kt:_frontend-manifest@elektrine.internal"))
    )
    const leaf = new Uint8Array(75)
    leaf[0] = 1
    leaf.set(addrHash, 1)
    leaf[33] = 4
    leaf[34] = 32
    leaf.set(fpDigest, 35)
    const rootBytes = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new Uint8Array([0, ...leaf]))
    )
    const rootB64 = bytesToBase64(rootBytes)
    const ktKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const ktPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ktKeys.publicKey))
    const headMsg = new Uint8Array(68)
    headMsg.set(new TextEncoder().encode("elektrine-kt-head-v1"), 0)
    new DataView(headMsg.buffer).setBigUint64(20, 1n, false)
    headMsg.set(rootBytes, 28)
    new DataView(headMsg.buffer).setBigUint64(60, 1_700_000_000_000n, false)
    const headSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ktKeys.privateKey, headMsg))

    let releaseBuildFetch = null
    const buildFetchGate = new Promise((resolve) => {
      releaseBuildFetch = resolve
    })

    globalThis.fetch = async (url) => {
      const p = new URL(url).pathname
      if (p === "/.well-known/elektrine-build.json") {
        await buildFetchGate
        return {
          ok: true,
          status: 200,
          json: async () => ({
            version: "1.0.0",
            algorithm: "sha384",
            assets,
            inline: [],
            kt: { address: "_frontend-manifest@elektrine.internal", fingerprint: manifestFp }
          })
        }
      }
      if (p === "/api/kt/head") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            size: 1,
            root: rootB64,
            timestamp: 1_700_000_000_000,
            public_key: bytesToBase64(ktPubRaw),
            signature: bytesToBase64(headSig)
          })
        }
      }
      if (p === "/api/kt/proof") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ leaf: bytesToBase64(leaf), position: 0, size: 1, path: [] })
        }
      }
      if (p === "/sw.js") {
        return {
          ok: true,
          status: 200,
          arrayBuffer: async () => swBytes.buffer.slice(0)
        }
      }
      return { ok: false, status: 404, json: async () => ({}) }
    }

    // 1. Complete event schedules 5s timer AND pings main frame with code-verify:reverify
    listeners.onUpdated(808, { status: "loading" })
    listeners.onUpdated(808, { status: "complete" }, { id: 808, url: `${swOrigin}/` })
    await new Promise((r) => realSetTimeout(r, 15))
    assert.equal(activeTimers.size, 1)
    assert.equal(timerDelays.at(-1), 5000)
    assert.ok(
      sentMessages.some((m) => m.tabId === 808 && m.msg?.type === "code-verify:reverify"),
      "tabs.onUpdated(complete) should ping main frame to re-report after subframe navigations"
    )

    // 2. Starting main-frame report replaces 5s arrival timer with 25s verifying timer
    badges.length = 0
    const reportPromise = sendBgMessage(
      {
        type: "code-verify:report",
        report: {
          tags: [{ url: `${swOrigin}/assets/app.js`, integrity: "sha384-GOOD" }],
          inline: [],
          resources: [{ url: `${swOrigin}/assets/app.js`, hash: "sha384-SW_CONTROLLED_REJECTED" }],
          serviceWorkers: [`${swOrigin}/sw.js`],
          serviceWorkerControlled: true
        }
      },
      { url: `${swOrigin}/`, frameId: 0, tab: { id: 808, url: `${swOrigin}/` } }
    )
    await new Promise((r) => realSetTimeout(r, 15))
    assert.equal(activeTimers.size, 1)
    assert.equal(timerDelays.at(-1), 25000)

    // 3. Completing as unverifiable_service_worker clears timer and sets SW warning badge (no timeout!)
    releaseBuildFetch()
    const swRes = await reportPromise
    assert.equal(swRes.status, "unverifiable_service_worker")
    assert.equal(activeTimers.size, 0, "unverifiable_service_worker must clear failsafe timer")
    assert.equal(badges.filter((b) => b.kind === "text" && b.tabId === 808).at(-1)?.text, "SW")
  } finally {
    globalThis.setTimeout = realSetTimeout
    globalThis.clearTimeout = realClearTimeout
    globalThis.chrome.tabs.sendMessage = prevSendMessage
  }
})

test("M3: RECORD_SUBMISSION, RESOLVE_PENDING_SAVE, and SAVE_PENDING bind strictly to sender.url origin and matchedEntryId", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 909

  const victimEntry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 2,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Victim Bank",
      login_username: "alice",
      website: "https://bank.example.com"
    },
    password: "real-bank-password",
    notes: "victim-notes",
    extras: {},
    passkeys: []
  })

  const evilEntry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Evil Site",
      login_username: "mallory",
      website: "https://evil.example.com"
    },
    password: "old-evil-password",
    notes: "",
    extras: {},
    passkeys: []
  })

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  localValues.neverSaveHosts = ["never.example.com"]
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  const writes = []
  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries" && (!options.method || options.method === "GET")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: userId,
            master_configured: true,
            encryption_enabled: true,
            entries: [
              { id: 101, user_id: userId, ...victimEntry },
              { id: 202, user_id: userId, ...evilEntry }
            ]
          }
        })
      }
    }
    if (path === "/api/ext/v1/nerve/entries" && options.method === "POST") {
      const body = JSON.parse(options.body).entry
      writes.push({ method: "POST", body })
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { entry: { id: 303, user_id: userId, ...body } } })
      }
    }
    if (path.startsWith("/api/ext/v1/nerve/entries/") && options.method === "PUT") {
      const id = Number(path.split("/").pop())
      const body = JSON.parse(options.body).entry
      writes.push({ method: "PUT", id, body })
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { entry: { id, user_id: userId, ...body } } })
      }
    }
    throw new Error(`Unexpected request: ${options.method || "GET"} ${path}`)
  }

  // 1. RECORD_SUBMISSION checks isElektrinePage and neverSaveHost against authoritative sender.url
  const elektrineRec = await sendBgMessage(
    {
      type: "nerve:record-submission",
      payload: {
        submitUrl: "https://not-elektrine.example/signup",
        website: "https://not-elektrine.example",
        username: "ada",
        password: "secret",
        newPassword: true
      }
    },
    { url: "https://elektrine.test/register", tab: { id: 40, url: "https://elektrine.test/register" } }
  )
  assert.equal(elektrineRec.recorded, false)

  const neverSaveRec = await sendBgMessage(
    {
      type: "nerve:record-submission",
      payload: {
        submitUrl: "https://other.example/login",
        website: "https://other.example",
        username: "ada",
        password: "secret"
      }
    },
    { url: "https://never.example.com/login", tab: { id: 41, url: "https://never.example.com/login" } }
  )
  assert.equal(neverSaveRec.recorded, false)

  // 2. RECORD_SUBMISSION ignores spoofed submitUrl/website and binds strictly to sender.url origin
  const evilLoginSender = {
    url: "https://evil.example.com/login",
    tab: { id: 42, url: "https://evil.example.com/login" }
  }
  const spoofRec = await sendBgMessage(
    {
      type: "nerve:record-submission",
      payload: {
        submitUrl: "https://bank.example.com/login",
        website: "https://bank.example.com",
        username: "mallory",
        password: "evil-new-password"
      }
    },
    evilLoginSender
  )
  assert.equal(spoofRec.recorded, true)

  // Attempting to save from a different origin must fail closed
  const crossOriginSave = await sendBgMessage(
    {
      type: "nerve:save-pending",
      payload: { title: "Spoof", username: "mallory", website: "https://bank.example.com" }
    },
    { url: "https://bank.example.com/dashboard", tab: { id: 42, url: "https://bank.example.com/dashboard" } }
  )
  assert.equal(crossOriginSave.ok, false)
  assert.match(crossOriginSave.error, /does not match the current site/)

  // Attempting to overwrite victim entry 101 before resolvePendingSave fails closed
  const evilHomeSender = {
    url: "https://evil.example.com/home",
    tab: { id: 42, url: "https://evil.example.com/home" }
  }
  const unverifiedUpdate = await sendBgMessage(
    {
      type: "nerve:save-pending",
      payload: { entryId: 101, title: "Hijacked", username: "mallory", website: "https://bank.example.com" }
    },
    evilHomeSender
  )
  assert.equal(unverifiedUpdate.ok, false)
  assert.match(unverifiedUpdate.error, /not saved for the current site/)

  // Resolve pending save on evil.example.com -> binds matchedEntryId = 202 (never 101)
  const resolved = await sendBgMessage(
    {
      type: "nerve:resolve-pending-save",
      page: { url: "https://bank.example.com/dashboard", hasVisiblePasswordField: false }
    },
    evilHomeSender
  )
  assert.equal(resolved.ok, true)
  assert.equal(resolved.status, "prompt")
  assert.equal(resolved.pending.entryId, 202)
  assert.equal(resolved.pending.website, "https://evil.example.com")

  // Still cannot overwrite victim entry 101 even after resolving on evil.example.com
  const wrongEntryUpdate = await sendBgMessage(
    {
      type: "nerve:save-pending",
      payload: { entryId: 101, title: "Hijacked", username: "mallory", website: "https://bank.example.com" }
    },
    evilHomeSender
  )
  assert.equal(wrongEntryUpdate.ok, false)
  assert.match(wrongEntryUpdate.error, /not saved for the current site/)
  assert.equal(writes.length, 0)

  // Updating matched entry 202 ignores spoofed payload.website and preserves previous.entry.website
  const legitUpdate = await sendBgMessage(
    {
      type: "nerve:save-pending",
      payload: { entryId: 202, title: "Evil Site", username: "mallory", website: "https://bank.example.com" }
    },
    evilHomeSender
  )
  assert.equal(legitUpdate.ok, true)
  assert.equal(legitUpdate.mode, "update")
  assert.equal(writes.length, 1)
  assert.equal(writes[0].id, 202)
  const updatedMeta = await openMetadata({ ...writes[0].body, user_id: userId }, key, userId)
  assert.equal(updatedMeta.website, "https://evil.example.com")

  // New save on fresh origin constrains website to pending.origin despite spoofed payload.website
  const freshSender = {
    url: "https://fresh.example.com/signup",
    tab: { id: 43, url: "https://fresh.example.com/signup" }
  }
  await sendBgMessage(
    {
      type: "nerve:record-submission",
      payload: {
        submitUrl: "https://bank.example.com/signup",
        website: "https://bank.example.com",
        username: "newuser",
        password: "fresh-password"
      }
    },
    freshSender
  )
  const freshSave = await sendBgMessage(
    {
      type: "nerve:save-pending",
      payload: { title: "Fresh", username: "newuser", website: "https://bank.example.com" }
    },
    freshSender
  )
  assert.equal(freshSave.ok, true)
  assert.equal(freshSave.mode, "save")
  assert.equal(writes.length, 2)
  assert.equal(writes[1].method, "POST")
  const createdMeta = await openMetadata({ ...writes[1].body, user_id: userId }, key, userId)
  assert.equal(createdMeta.website, "https://fresh.example.com")
})

test("L6: FILL_ENTRY and RESOLVE_STAGED_FILL never expose decrypted notes to content scripts", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 910

  const entry = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Vaulted Account",
      login_username: "ada",
      website: "https://app.example.com"
    },
    password: "top-secret-password",
    notes: "recovery-codes-and-private-seed-phrase",
    extras: {},
    passkeys: []
  })

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: userId,
            master_configured: true,
            encryption_enabled: true,
            entries: [{ id: 501, user_id: userId, ...entry }]
          }
        })
      }
    }
    throw new Error(`Unexpected request: ${path}`)
  }

  const pageSender = {
    url: "https://app.example.com/login",
    tab: { id: 55, url: "https://app.example.com/login" }
  }

  const fillRes = await sendBgMessage(
    { type: "nerve:fill-entry", entryId: 501, pageUrl: "https://app.example.com/login" },
    pageSender
  )
  assert.equal(fillRes.ok, true)
  assert.deepEqual(fillRes.credentials, {
    username: "ada",
    password: "top-secret-password"
  })
  assert.equal(Object.hasOwn(fillRes.credentials, "notes"), false)

  const stageRes = await sendBgMessage(
    { type: "nerve:stage-entry-fill", payload: { entryId: 501 } },
    pageSender
  )
  assert.equal(stageRes.ok, true)
  assert.equal(stageRes.staged, true)

  const stagedRes = await sendBgMessage(
    {
      type: "nerve:resolve-staged-fill",
      page: { url: "https://app.example.com/login", hasVisiblePasswordField: true }
    },
    pageSender
  )
  assert.equal(stagedRes.ok, true)
  assert.equal(stagedRes.status, "ready")
  assert.deepEqual(stagedRes.credentials, {
    username: "ada",
    password: "top-secret-password"
  })
  assert.equal(Object.hasOwn(stagedRes.credentials, "notes"), false)
})

test("background rejects mixed v2/v3 spliced Nerve entries in GET_SUGGESTIONS and FILL_ENTRY without autofilling", async () => {
  resetState()
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const key = await deriveFeatureKey(mdk, "nerve")
  const userId = 909

  const victimV3 = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: { type: "login", title: "Victim Bank", login_username: "ada", website: "https://victim.example" },
    password: "super-secret-victim-pw",
    notes: "",
    extras: { totp: "JBSWY3DPEHPK3PXP" }
  })

  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: new TextEncoder().encode(JSON.stringify({ purpose: "elektrine-nerve-metadata" }))
      },
      key,
      new TextEncoder().encode(
        JSON.stringify({ type: "login", title: "Attacker", login_username: "ada", website: "https://attacker.example" })
      )
    )
  )
  const splicedRow = {
    id: 777,
    user_id: userId,
    ...victimV3,
    encrypted_metadata: { version: 2, algorithm: "AES-GCM", iv: bytesToBase64(iv), ciphertext: bytesToBase64(ct) }
  }

  localValues.serverUrl = "https://elektrine.test"
  localValues.apiToken = "ekt_valid"
  localValues.userId = userId
  sessionValues.vaultSession = { mdk: bytesToBase64(mdk), expiresAt: null }

  globalThis.fetch = async (url) => {
    const p = new URL(url).pathname
    if (p === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { user_id: userId, master_configured: true, encryption_enabled: true, entries: [splicedRow] }
        })
      }
    }
    if (p === "/api/ext/v1/nerve/entries/777") {
      return { ok: true, status: 200, json: async () => ({ data: { entry: splicedRow } }) }
    }
    throw new Error(`Unexpected path: ${p}`)
  }

  const attackerSender = { url: "https://attacker.example/login", tab: { id: 88, url: "https://attacker.example/login" } }
  const suggestRes = await sendBgMessage(
    { type: "nerve:get-suggestions", pageUrl: "https://attacker.example/login", query: "" },
    attackerSender
  )
  assert.equal(suggestRes.ok, true)
  assert.deepEqual(suggestRes.entries, [])

  const fillRes = await sendBgMessage(
    { type: "nerve:fill-entry", entryId: 777, pageUrl: "https://attacker.example/login" },
    attackerSender
  )
  assert.equal(fillRes.ok, false)
})

test("background OPAQUE unlock TOFU-pins PQ X-Wing and fails closed on silent downgrade without calling opaque/confirm", async () => {
  resetState()
  const serverUrl = "https://elektrine.test"
  const password = "monarch-pq-unlock-pass"
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const { createMockOpaqueServer } = await import("./lib/test_opaque_helper.js")
  const opaqueServer = await createMockOpaqueServer(password, {
    xwingSeed: new Uint8Array(32).fill(0x77)
  })

  // Wrap MDK under opaqueServer.expectedKek
  const wrapIv = crypto.getRandomValues(new Uint8Array(12))
  const wrapAad = new TextEncoder().encode(JSON.stringify(["elektrine:vault-mdk", 3, "opaque-export", 1]))
  const kekKey = await crypto.subtle.importKey("raw", opaqueServer.expectedKek, { name: "AES-GCM" }, false, ["encrypt"])
  const wrapCt = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapIv, additionalData: wrapAad }, kekKey, mdk)
  )
  const opaqueWrappedDek = {
    version: 3,
    algorithm: "AES-GCM",
    kdf: "opaque-export",
    opaque_version: 1,
    iv: bytesToBase64(wrapIv),
    ciphertext: bytesToBase64(wrapCt)
  }

  localValues.serverUrl = serverUrl
  localValues.apiToken = "ekt_monarch_pat"

  // 1. First unlock with PQ X-Wing succeeds and pins xwing for serverUrl
  globalThis.fetch = async (url, options = {}) => {
    const p = new URL(url).pathname
    const body = options.body ? JSON.parse(options.body) : null
    if (p === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { user_id: 515, master_configured: true, encryption_enabled: true, master_wrapped_dek: opaqueWrappedDek, entries: [] }
        })
      }
    }
    if (p === "/api/auth/opaque/params") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ version: 1, pq_ake: "xwing", server_xwing_pk: opaqueServer.serverXwingPkB64 })
      }
    }
    if (p === "/api/ext/v1/auth/opaque/confirm") {
      assert.ok(body.pq_ct, "pq_ct must be sent on PQ-OPAQUE unlock")
      return { ok: true, status: 200, json: async () => opaqueServer.beginAuth(body.ke1, body.pq_ct) }
    }
    if (p === "/api/ext/v1/auth/opaque/confirm/verify") {
      opaqueServer.verifyKe3(body.challenge_id, body.ke3)
      return { ok: true, status: 200, json: async () => ({ ok: true }) }
    }
    throw new Error(`Unexpected path: ${p}`)
  }

  const firstUnlock = await sendBgMessage({ type: "nerve:unlock-vault", passphrase: password }, extSender)
  assert.equal(firstUnlock.ok, true)

  // 2. Lock and attempt unlock when /api/auth/opaque/params returns 404 -> MUST fail closed without calling opaque/confirm
  await sendBgMessage({ type: "nerve:lock-vault" }, extSender)
  let confirmCalled = false
  globalThis.fetch = async (url) => {
    const p = new URL(url).pathname
    if (p === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { user_id: 515, master_configured: true, encryption_enabled: true, master_wrapped_dek: opaqueWrappedDek, entries: [] }
        })
      }
    }
    if (p === "/api/auth/opaque/params") {
      return { ok: false, status: 404, json: async () => ({}) }
    }
    if (p === "/api/ext/v1/auth/opaque/confirm") {
      confirmCalled = true
      return { ok: true, status: 200, json: async () => ({}) }
    }
    throw new Error(`Unexpected path: ${p}`)
  }

  const downgradeUnlock = await sendBgMessage({ type: "nerve:unlock-vault", passphrase: password }, extSender)
  assert.equal(downgradeUnlock.ok, false)
  assert.match(downgradeUnlock.error, /post-quantum X-Wing OPAQUE/i)
  assert.equal(confirmCalled, false)
})

test("background continuity:check-failover on official origin rejects first-use PQ downgrade (classical-only manifest)", async () => {
  resetState()
  const edKp = ed25519.keygen()
  const pqKp = mlDsaKeygen()
  const nowIso = new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z")
  const expIso = new Date(Date.now() + 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z")
  const base = {
    version: "elektrine-continuity-manifest-v1",
    sequence: 1,
    issued_at: nowIso,
    expires_at: expIso,
    primary_domain: "elektrine.com",
    backup_domains: ["elektrine.org"],
    onion_hosts: [],
    i2p_hosts: [],
    pinned_edge_ips: [],
    dnssec_ds_pins: [],
    mirrors: { github: "https://github.com/elektrine-hq", ipfs: null, nostr: null }
  }
  const payload = canonicalContinuityPayload(base)
  const classicalOnly = {
    ...base,
    signed_by: bytesToBase64(edKp.publicKey),
    ed25519_sig: bytesToBase64(ed25519.sign(payload, edKp.secretKey))
  }

  localValues.serverUrl = "https://elektrine.com"
  globalThis.fetch = async (url) => {
    if (new URL(url).pathname === "/.well-known/elektrine-continuity.json") {
      return { ok: true, status: 200, text: async () => JSON.stringify(classicalOnly) }
    }
    return { ok: false, status: 404, text: async () => "{}" }
  }

  const res = await sendBgMessage(
    {
      type: "continuity:check-failover",
      trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
      trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
    },
    extSender
  )
  assert.equal(res.ok, true)
  assert.equal(res.status, "failed")
  assert.equal(res.reason, "pq_downgrade_detected")
})

test("scoped passkey pairing with engramKey and somaKey enables Engram capture, file capture, and PIN unlock without exposing raw MDK", async () => {
  resetState()
  const { deriveFeatureKeyBytes } = await import("./lib/crypto.js")
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const [nerveSubkey, engramSubkey, somaSubkey] = await Promise.all([
    deriveFeatureKeyBytes(mdk, "nerve"),
    deriveFeatureKeyBytes(mdk, "engram"),
    deriveFeatureKeyBytes(mdk, "soma")
  ])

  const origin = "https://elektrine.example"
  const pairingId = "d".repeat(32)
  const pairingSecret = "e".repeat(64)
  await setPendingPairing({ pairingId, pairingSecret, origin })

  const connectSender = {
    url: `${origin}/account/nerve/extension/connect?pairing_id=${pairingId}`,
    tab: { id: 91, url: `${origin}/account/nerve/extension/connect?pairing_id=${pairingId}` },
    frameId: 0
  }

  const stageReply = await sendBgMessage(
    {
      type: "nerve-pairing:vault-key",
      key: bytesToBase64(nerveSubkey),
      engramKey: bytesToBase64(engramSubkey),
      somaKey: bytesToBase64(somaSubkey),
      keyScope: "nerve",
      username: "passkey_alice"
    },
    connectSender
  )
  assert.equal(stageReply.ok, true)
  assert.equal(stageReply.stored, true)

  localValues.serverUrl = origin
  localValues.apiToken = "ekt_passkey_pat"
  localValues.userId = 515

  const unlockReply = await sendBgMessage({ type: "nerve:pairing-unlock" }, extSender)
  assert.equal(unlockReply.ok, true)
  assert.equal(unlockReply.unlocked, true)
  assert.equal(unlockReply.keyScope, "nerve")
  assert.equal(unlockReply.engramReady, true)
  assert.notEqual(sessionValues.vaultSession?.mdk, bytesToBase64(mdk))
  assert.equal(sessionValues.vaultSession?.engramKey, bytesToBase64(engramSubkey))
  assert.equal(sessionValues.vaultSession?.somaKey, bytesToBase64(somaSubkey))

  // GET_VAULT_KEY exposes scoped engramKey + somaKey for popup capture & project decryption.
  const vaultKeyRes = await sendBgMessage({ type: "nerve:get-vault-key" }, extSender)
  assert.equal(vaultKeyRes.ok, true)
  assert.equal(vaultKeyRes.keyScope, "nerve")
  assert.equal(vaultKeyRes.engramKey, bytesToBase64(engramSubkey))
  assert.equal(vaultKeyRes.somaKey, bytesToBase64(somaSubkey))

  // Context-menu Engram capture works with scoped engramKey (never raw MDK).
  let capturedSource = null
  let uploadedFile = null
  globalThis.fetch = async (url, options = {}) => {
    const parsed = new URL(url)
    if (parsed.pathname === "/api/ext/v1/engram/sources" && options.method === "POST") {
      if (options.body instanceof FormData) {
        uploadedFile = options.body.get("source[file]")
      } else {
        capturedSource = JSON.parse(options.body).source
      }
      return { ok: true, status: 201, json: async () => ({ data: { source: { id: 9 } } }) }
    }
    if (parsed.href === "https://files.example.org/spec.txt") {
      if (options.method === "HEAD") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "content-length": "12", "content-type": "text/plain" })
        }
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "content-length": "12", "content-type": "text/plain" }),
        arrayBuffer: async () => new TextEncoder().encode("hello engram").buffer
      }
    }
    throw new Error(`Unexpected fetch: ${parsed.href}`)
  }

  listeners.onContextClicked(
    {
      menuItemId: "engram-capture-selection",
      pageUrl: "https://docs.example.org/spec",
      selectionText: "Passkey-paired Engram clip"
    },
    { id: 91, url: "https://docs.example.org/spec", title: "Spec Doc" }
  )
  for (let i = 0; i < 40 && !capturedSource; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.ok(capturedSource?.encrypted_content)
  const engramCryptoKey = await deriveFeatureKey(mdk, "engram")
  const opened = JSON.parse(
    await decryptValue(capturedSource.encrypted_content, engramCryptoKey, {
      field: "content",
      purpose: "engram",
      rid: capturedSource.rid,
      uid: 515,
      v: 3
    })
  )
  assert.equal(opened.body, "Passkey-paired Engram clip")

  // File capture uses scoped engramKey + somaKey.
  listeners.onContextClicked(
    { menuItemId: "engram-capture-file", srcUrl: "https://files.example.org/spec.txt" },
    { id: 91, url: "https://docs.example.org/spec", title: "Spec Doc" }
  )
  for (let i = 0; i < 40 && !uploadedFile; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.ok(uploadedFile instanceof File)

  // PIN lock + PIN unlock preserves engramKey and somaKey!
  const pinSetRes = await sendBgMessage({ type: "nerve:pin-set", pin: "246810" }, extSender)
  assert.equal(pinSetRes.ok, true)
  await sendBgMessage({ type: "nerve:lock-vault" }, extSender)
  assert.equal(sessionValues.vaultSession, undefined)

  const pinUnlockRes = await sendBgMessage({ type: "nerve:pin-unlock", pin: "246810" }, extSender)
  assert.equal(pinUnlockRes.ok, true)
  const afterPinKey = await sendBgMessage({ type: "nerve:get-vault-key" }, extSender)
  assert.equal(afterPinKey.keyScope, "nerve")
  assert.equal(afterPinKey.engramKey, bytesToBase64(engramSubkey))
  assert.equal(afterPinKey.somaKey, bytesToBase64(somaSubkey))
})

test("UNLOCK_VAULT does not hang when open tabs never answer chrome.tabs.sendMessage, and runtimeMessage times out cleanly", async () => {
  resetState()
  const { runtimeMessage } = await import("./lib/runtime.js")
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const secretBytes = new TextEncoder().encode("unlock-pass-123")
  const baseKey = await crypto.subtle.importKey("raw", secretBytes, { name: "PBKDF2" }, false, [
    "deriveKey"
  ])
  const wrapKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  )
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrapKey, mdk))

  localValues.serverUrl = "https://elektrine.example"
  localValues.apiToken = "ekt_hang_test"
  localValues.userId = 777

  globalThis.fetch = async (url) => {
    if (new URL(url).pathname === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            user_id: 777,
            master_configured: true,
            encryption_enabled: true,
            master_wrapped_dek: {
              version: 2,
              algorithm: "AES-GCM",
              kdf: "PBKDF2-SHA256",
              iterations: 100000,
              salt: bytesToBase64(salt),
              iv: bytesToBase64(iv),
              ciphertext: bytesToBase64(ciphertext)
            },
            entries: []
          }
        })
      }
    }
    throw new Error(`Unexpected fetch: ${url}`)
  }

  const prevQuery = globalThis.chrome.tabs.query
  const prevSendTab = globalThis.chrome.tabs.sendMessage
  const prevRuntimeSend = globalThis.chrome.runtime.sendMessage
  let queriedTabIds = []
  globalThis.chrome.tabs.query = (_q, cb) => {
    cb?.([
      { id: 10, url: "https://frozen.example/tab", discarded: false },
      { id: 11, url: "https://discarded.example/tab", discarded: true }
    ])
  }
  // Intentionally NEVER invoke cb to simulate a hung/BFCached tab!
  globalThis.chrome.tabs.sendMessage = (tabId, _msg, _cb) => {
    queriedTabIds.push(tabId)
  }

  try {
    const t0 = Date.now()
    const reply = await sendBgMessage(
      { type: "nerve:unlock-vault", passphrase: "unlock-pass-123" },
      extSender
    )
    const elapsed = Date.now() - t0
    assert.equal(reply.ok, true)
    assert.equal(reply.status, "unlocked")
    assert.ok(elapsed < 1500, `UNLOCK_VAULT should not block on hung tabs (took ${elapsed}ms)`)
    await new Promise((r) => setTimeout(r, 20))
    assert.deepEqual(queriedTabIds, [10], "discarded tabs should be skipped during broadcast")

    // runtimeMessage times out cleanly if background never calls sendResponse.
    globalThis.chrome.runtime.sendMessage = (_msg, _cb) => {}
    await assert.rejects(
      () => runtimeMessage({ type: "nerve:unlock-vault" }, { timeoutMs: 25 }),
      /timed out/i
    )
  } finally {
    globalThis.chrome.tabs.query = prevQuery
    globalThis.chrome.tabs.sendMessage = prevSendTab
    globalThis.chrome.runtime.sendMessage = prevRuntimeSend
  }
})

test("Firefox passkey_bridge callback sendMessage + passkey_page official-origin bypass and ack fallback", async () => {
  const { readFileSync } = await import("node:fs")
  const { dirname, join } = await import("node:path")
  const { fileURLToPath } = await import("node:url")
  const vm = await import("node:vm")
  const here = dirname(fileURLToPath(import.meta.url))

  // 1) passkey_bridge.js works with Firefox callback-only chrome.runtime.sendMessage (returns undefined)
  //    and immediately sends a bridge ack before awaiting the background response.
  const bridgeSrc = readFileSync(join(here, "passkey_bridge.js"), "utf8")
  let bridgeListener = null
  const postedBack = []
  const bridgeWindow = {
    location: { origin: "https://site.example" },
    addEventListener(type, fn) {
      if (type === "message") bridgeListener = fn
    },
    postMessage(msg) {
      postedBack.push(msg)
    }
  }
  vm.runInNewContext(bridgeSrc, {
    window: bridgeWindow,
    document: { documentElement: { appendChild() {} }, createElement: () => ({}) },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(_msg, cb) {
          setTimeout(() => cb({ ok: true, action: "cancel" }), 5)
          // Firefox chrome.* returns undefined rather than a Promise
          return undefined
        }
      }
    }
  })

  bridgeListener({
    source: bridgeWindow,
    origin: "https://site.example",
    data: { channel: "elektrine-nerve-passkey", direction: "to-extension", id: "ff-1", kind: "get", options: {} }
  })
  assert.equal(postedBack.length, 1)
  assert.equal(postedBack[0].kind, "ack")
  assert.equal(postedBack[0].id, "ff-1")

  await new Promise((r) => setTimeout(r, 25))
  assert.equal(postedBack.length, 2)
  assert.deepEqual(postedBack[1].reply, { ok: true, action: "cancel" })

  // 2) passkey_page.js does not wrap navigator.credentials on official elektrine.com origins
  const pageSrc = readFileSync(join(here, "passkey_page.js"), "utf8")
  const origGet = async () => "native-elektrine-get"
  const origCreate = async () => "native-elektrine-create"
  const elektrineCreds = { get: origGet, create: origCreate }
  vm.runInNewContext(pageSrc, {
    window: {
      location: { origin: "https://elektrine.com", hostname: "elektrine.com" },
      PublicKeyCredential: function PublicKeyCredential() {},
      addEventListener() {},
      postMessage() {}
    },
    navigator: { credentials: elektrineCreds },
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    DOMException: globalThis.DOMException,
    Uint8Array,
    ArrayBuffer,
    Promise,
    Map,
    Object
  })
  assert.equal(elektrineCreds.get, origGet)
  assert.equal(elektrineCreds.create, origCreate)

  // 3) passkey_page.js falls back cleanly to native WebAuthn if no bridge ack arrives
  const thirdPartyCreds = {
    get: async () => "native-third-party-get",
    create: async () => "native-third-party-create"
  }
  const scheduledTimers = []
  vm.runInNewContext(pageSrc, {
    window: {
      location: { origin: "https://thirdparty.example", hostname: "thirdparty.example" },
      PublicKeyCredential: function PublicKeyCredential() {},
      addEventListener() {},
      postMessage() {}
    },
    navigator: { credentials: thirdPartyCreds },
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    DOMException: globalThis.DOMException,
    setTimeout(fn) {
      scheduledTimers.push(fn)
      return scheduledTimers.length
    },
    clearTimeout() {},
    Uint8Array,
    ArrayBuffer,
    Promise,
    Map,
    Object
  })
  const fallbackPromise = thirdPartyCreds.get({
    publicKey: { challenge: new Uint8Array([1, 2, 3]), rpId: "thirdparty.example" }
  })
  assert.equal(scheduledTimers.length, 1)
  scheduledTimers[0]()
  assert.equal(await fallbackPromise, "native-third-party-get")
})
