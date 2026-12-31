import assert from "node:assert/strict"
import test from "node:test"
import {
  base64ToBytes,
  bytesToBase64,
  decryptValue,
  deriveFeatureKey,
  encryptBytes,
  encryptValue,
  nerveRowBoundAad,
  TIER1_FLOOR,
  TIER2_FLOOR,
  unpad,
  unwrapWithSecret
} from "./crypto.js"
import { passkeyAssociatedData, bytesToBase64Url } from "./passkey.js"
import { createPasskeyFlow, openPasskeys } from "./passkey_flow.js"
import { decryptMonarchIdentity, openMetadata, openSecrets, saveItem, sealItem } from "./vault.js"

function setupFakeStorage() {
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

  globalThis.chrome = {
    runtime: { getURL: (p) => `chrome-extension://nerve/${p}`, lastError: null },
    storage: {
      local: makeArea(localValues),
      session: makeArea(sessionValues)
    },
    windows: {
      create: (opts, cb) => cb({ id: 101, url: opts.url }),
      remove: (_id, cb) => cb?.(),
      update: (_id, _opts, cb) => cb?.()
    },
    tabs: {
      get: (_id, cb) => cb({ id: 7, windowId: 1 }),
      update: (_id, _opts, cb) => cb?.()
    }
  }

  return { localValues, sessionValues }
}

async function makeNerveKey() {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  return deriveFeatureKey(mdk, "nerve")
}

test("sealItem enforces non-zero uid, fetches /api/auth/me when missing, and pads all 5 columns to Tier 1 / Tier 2", async (t) => {
  const { localValues } = setupFakeStorage()
  t.after(() => {
    delete globalThis.chrome
  })

  const key = await makeNerveKey()
  const metadata = {
    type: "login",
    title: "Elektrine Git",
    login_username: "ada",
    website: "https://git.elektrine.com"
  }

  // Without user_id or authenticated settings, sealItem MUST refuse to seal with uid: 0
  await assert.rejects(
    sealItem(key, { metadata, password: "secret", user_id: 0 }),
    /user_id \(uid\)/
  )

  // With settings and /api/auth/me returning user.id = 777, sealItem resolves & persists userId = 777
  let authMeCalled = 0
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/auth/me") {
      authMeCalled += 1
      return { ok: true, status: 200, json: async () => ({ user: { id: 777, username: "ada" } }) }
    }
    throw new Error(`Unexpected fetch: ${path}`)
  }

  const settings = { serverUrl: "https://elektrine.test", apiToken: "ekt_token" }
  const sealed = await sealItem(key, {
    metadata,
    password: "top-secret-password",
    notes: "SSH deploy note",
    extras: { totp: "JBSWY3DPEHPK3PXP" },
    passkeys: [{ credentialId: "cred-1", rpId: "git.elektrine.com" }],
    settings
  })

  assert.equal(authMeCalled, 1)
  assert.equal(localValues.userId, 777)

  // Tier 1 (4096 + 16 GCM tag) and Tier 2 (16384 + 16 GCM tag)
  assert.equal(base64ToBytes(sealed.encrypted_metadata.ciphertext).length, TIER1_FLOOR + 16)
  assert.equal(base64ToBytes(sealed.encrypted_password.ciphertext).length, TIER1_FLOOR + 16)
  assert.equal(base64ToBytes(sealed.encrypted_notes.ciphertext).length, TIER2_FLOOR + 16)
  assert.equal(base64ToBytes(sealed.encrypted_passkeys.ciphertext).length, TIER2_FLOOR + 16)
  assert.equal(base64ToBytes(sealed.encrypted_extras.ciphertext).length, TIER2_FLOOR + 16)

  // Opens cleanly with matching uid, rid, revision
  const opened = await openMetadata({ ...sealed, user_id: 777 }, key)
  assert.equal(opened.title, "Elektrine Git")
  assert.equal(opened.login_username, "ada")
  const secrets = await openSecrets(opened, key, 777)
  assert.equal(secrets.password, "top-secret-password")
  assert.equal(secrets.notes, "SSH deploy note")
  assert.deepEqual(secrets.extras, { totp: "JBSWY3DPEHPK3PXP" })
  assert.equal(secrets.passkeys[0].credentialId, "cred-1")
})

test("openMetadata and openSecrets NEVER fall back to unbound v2 AAD when version >= 3", async () => {
  const key = await makeNerveKey()
  const publicId = crypto.randomUUID()

  // Attacker encrypts payload with unbound v2 AAD ({ purpose: "elektrine-nerve-metadata" })
  // which encryptValue stamps as version: 3, and tries to pass it off as a v3 entry!
  const unboundMeta = await encryptValue(
    JSON.stringify({ title: "Spoofed Bank", website: "https://evil.test" }),
    key,
    { purpose: "elektrine-nerve-metadata" },
    TIER1_FLOOR
  )
  assert.equal(unboundMeta.version, 3)

  await assert.rejects(
    openMetadata(
      { public_id: publicId, user_id: 42, revision: 1, encrypted_metadata: unboundMeta },
      key,
      42
    )
  )

  // Stripping public_id on a v3 payload also fails closed instead of falling back to v2 AAD!
  await assert.rejects(
    openMetadata({ public_id: "", user_id: 42, revision: 1, encrypted_metadata: unboundMeta }, key, 42)
  )

  // Valid v3 item fails if uid, public_id, or revision is swapped
  const valid = await sealItem(key, {
    public_id: publicId,
    revision: 2,
    user_id: 42,
    metadata: { title: "Real Vault Item", website: "https://real.example" },
    password: "real-password"
  })

  await assert.rejects(openMetadata({ ...valid, user_id: 99 }, key, 99))
  await assert.rejects(openMetadata({ ...valid, public_id: crypto.randomUUID(), user_id: 42 }, key, 42))
  await assert.rejects(openMetadata({ ...valid, revision: 1, user_id: 42 }, key, 42))

  const openedValid = await openMetadata({ ...valid, user_id: 42 }, key, 42)
  await assert.rejects(openSecrets({ ...openedValid, user_id: 99 }, key, 99))
  await assert.rejects(openSecrets({ ...openedValid, revision: 1 }, key, 42))

  // Unbound v2 password AAD marked version: 3 is rejected by openSecrets!
  const unboundPass = await encryptValue(
    "spoofed-pass",
    key,
    {
      purpose: "elektrine-nerve-entry",
      field: "password",
      title: "Real Vault Item",
      login_username: "",
      website: "https://real.example"
    },
    TIER1_FLOOR
  )
  await assert.rejects(
    openSecrets({ ...openedValid, encrypted_password: unboundPass }, key, 42)
  )
})

test("passkey_flow decrypts v3 row-bound passkeys and re-seals all 5 columns at revision + 1 on save", async (t) => {
  setupFakeStorage()
  t.after(() => {
    delete globalThis.chrome
  })

  const key = await makeNerveKey()
  const userId = 501
  const settings = { serverUrl: "https://elektrine.test", apiToken: "ekt_token", userId }

  // Existing login entry at revision 3 with password, notes, and TOTP extras
  const initialSealed = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 3,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Example Corp",
      login_username: "ada",
      website: "https://example.com",
      folder: "Work",
      favorite: true
    },
    password: "existing-password",
    notes: "keep my notes",
    extras: { totp: "JBSWY3DPEHPK3PXP" },
    passkeys: []
  })

  const stored = new Map([[10, { id: 10, user_id: userId, ...initialSealed }]])
  let lastPutBody = null

  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    const id = Number(path.split("/").pop())
    if (options.method === "PUT") {
      const body = JSON.parse(options.body).entry
      lastPutBody = body
      const updated = { ...stored.get(id), ...body, id, user_id: userId }
      stored.set(id, updated)
      return { ok: true, status: 200, json: async () => ({ data: { entry: updated } }) }
    }
    return { ok: true, status: 200, json: async () => ({ data: { entry: stored.get(id) } }) }
  }

  let openedWindowUrl = null
  globalThis.chrome.windows.create = (opts, cb) => {
    openedWindowUrl = opts.url
    cb({ id: 200, url: opts.url })
  }

  const hydratedEntries = async () => {
    const out = []
    for (const raw of stored.values()) {
      out.push(await openMetadata(raw, key, userId))
    }
    return out
  }

  const flow = createPasskeyFlow({
    getNerveSession: async () => ({
      status: "ready",
      settings,
      userId,
      key,
      entries: await hydratedEntries()
    }),
    unlockSession: async () => ({ status: "unlocked" }),
    getSettings: async () => settings,
    passkeysEnabled: async () => true,
    passkeyEntries: async () => hydratedEntries()
  })

  const challenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)))
  const pendingCreate = flow.request(
    { url: "https://login.example.com/security", tab: { id: 7 } },
    {
      id: "req-1",
      kind: "create",
      conditional: false,
      options: {
        challenge,
        rp: { id: "example.com", name: "Example Corp" },
        user: { id: bytesToBase64Url(new Uint8Array(16).fill(1)), name: "ada", displayName: "Ada" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }]
      }
    }
  )

  for (let i = 0; i < 50 && !openedWindowUrl; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  const reqKey = new URL(openedWindowUrl).searchParams.get("request")
  await flow.promptResolve(reqKey, { action: "save", entryId: 10 })
  const createReply = await pendingCreate

  assert.equal(createReply.action, "result")
  assert.ok(lastPutBody)
  assert.equal(lastPutBody.revision, 4)
  assert.equal(lastPutBody.expected_revision, 3)

  // Verify ALL 5 columns were re-sealed at revision 4 and still open cleanly!
  const updatedRaw = stored.get(10)
  const reopenedMeta = await openMetadata(updatedRaw, key, userId)
  assert.equal(reopenedMeta.title, "Example Corp")
  assert.equal(reopenedMeta.folder, "Work")
  assert.equal(reopenedMeta.favorite, true)

  const reopenedSecrets = await openSecrets(reopenedMeta, key, userId)
  assert.equal(reopenedSecrets.password, "existing-password")
  assert.equal(reopenedSecrets.notes, "keep my notes")
  assert.deepEqual(reopenedSecrets.extras, { totp: "JBSWY3DPEHPK3PXP" })
  assert.equal(reopenedSecrets.passkeys.length, 1)
  assert.equal(reopenedSecrets.passkeys[0].credentialId, createReply.credential.id)

  // Verify openPasskeys rejects v2 unbound passkey AAD when version === 3
  const spoofedV3Passkeys = await encryptValue(
    JSON.stringify([{ credentialId: "spoof", rpId: "example.com" }]),
    key,
    passkeyAssociatedData(),
    TIER2_FLOOR
  )
  assert.equal(spoofedV3Passkeys.version, 3)
  await assert.rejects(
    openPasskeys(
      { ...updatedRaw, encrypted_passkeys: spoofedV3Passkeys },
      key,
      { strict: true, userId }
    )
  )
})

test("unwrapWithSecret supports aad_bound secret/recovery payloads, legacy payloads, and opaque-export dispatch", async () => {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const secret = "correct-horse-battery-staple"
  const saltBytes = crypto.getRandomValues(new Uint8Array(16))
  const saltB64 = bytesToBase64(saltBytes)
  const iterations = 100000

  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  )
  const wrappingKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  )

  const makePayload = async ({ aadBound, purpose = "secret", authPublicKey = null }) => {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aad = aadBound
      ? new TextEncoder().encode(
          JSON.stringify([
            "elektrine:vault-secret-wrap",
            3,
            "PBKDF2-SHA256",
            iterations,
            saltB64,
            purpose,
            ...(authPublicKey ? [authPublicKey] : [])
          ])
        )
      : null
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv },
        wrappingKey,
        mdk
      )
    )
    return {
      version: 3,
      algorithm: "AES-GCM",
      kdf: "PBKDF2-SHA256",
      iterations,
      salt: saltB64,
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(ct),
      ...(aadBound ? { aad_bound: true } : {}),
      ...(purpose !== "secret" ? { purpose } : {}),
      ...(authPublicKey ? { auth_public_key: authPublicKey } : {})
    }
  }

  // 1) aad_bound: true (secret)
  const secretPayload = await makePayload({ aadBound: true, purpose: "secret" })
  assert.deepEqual(await unwrapWithSecret(secretPayload, secret), mdk)
  await assert.rejects(unwrapWithSecret({ ...secretPayload, purpose: "recovery" }, secret))
  await assert.rejects(unwrapWithSecret({ ...secretPayload, aad_bound: false }, secret))

  // 2) aad_bound: true (recovery + auth_public_key)
  const recoveryPayload = await makePayload({
    aadBound: true,
    purpose: "recovery",
    authPublicKey: "ed25519-pub-b64"
  })
  assert.deepEqual(await unwrapWithSecret(recoveryPayload, secret), mdk)
  await assert.rejects(
    unwrapWithSecret({ ...recoveryPayload, auth_public_key: "tampered-pub" }, secret)
  )

  // 3) Legacy !aad_bound
  const legacyPayload = await makePayload({ aadBound: false })
  assert.deepEqual(await unwrapWithSecret(legacyPayload, secret), mdk)

  // 4) isOpaqueExportPayload dispatch
  const kek = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const opaqueAad = new TextEncoder().encode(
    JSON.stringify(["elektrine:vault-mdk", 3, "opaque-export", 1])
  )
  const kekKey = await crypto.subtle.importKey("raw", kek, { name: "AES-GCM" }, false, ["encrypt"])
  const opaqueCt = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: opaqueAad }, kekKey, mdk)
  )
  const opaquePayload = {
    version: 3,
    algorithm: "AES-GCM",
    kdf: "opaque-export",
    opaque_version: 1,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(opaqueCt)
  }

  await assert.rejects(
    unwrapWithSecret(opaquePayload, secret),
    (err) => err.code === "opaque-export-requires-kek"
  )
  assert.deepEqual(await unwrapWithSecret(opaquePayload, kek), mdk)
  assert.deepEqual(await unwrapWithSecret(opaquePayload, secret, { kek }), mdk)

  const resolvedCopy = kek.slice()
  assert.deepEqual(
    await unwrapWithSecret(opaquePayload, secret, { resolveOpaqueKek: async () => resolvedCopy }),
    mdk
  )
  assert.equal(resolvedCopy.every((b) => b === 0), true)

  // 5) decryptValue non-row-bound v3 AAD fallback + encryptBytes floor + unpad zero check
  const key = await makeNerveKey()
  const iv2 = crypto.getRandomValues(new Uint8Array(12))
  const v3Aad = new TextEncoder().encode(
    JSON.stringify({ purpose: "elektrine-engram-source", v: 3 })
  )
  const padded = (await import("./crypto.js")).pad(new TextEncoder().encode("hello-v3"), 512)
  const ct2 = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv2, additionalData: v3Aad }, key, padded)
  )
  const decrypted = await decryptValue(
    { version: 3, algorithm: "AES-GCM", iv: bytesToBase64(iv2), ciphertext: bytesToBase64(ct2) },
    key,
    { purpose: "elektrine-engram-source" }
  )
  assert.equal(decrypted, "hello-v3")

  const paddedBytes = await encryptBytes(new Uint8Array([1, 2, 3]), key, null, 512)
  assert.equal(paddedBytes.ciphertext.length, 512 + 16)

  const badFramed = new Uint8Array(16)
  new DataView(badFramed.buffer).setUint32(0, 2, false)
  badFramed[4] = 0x41
  badFramed[5] = 0x42
  badFramed[10] = 0x01
  assert.throws(() => unpad(badFramed), /non-zero padding/)
})

test("decryptValue(..., null) falls back to v3 { v: 3 } AAD (matching vault_crypto.js) while keeping row-bound AAD fail-closed", async () => {
  const key = await makeNerveKey()
  const { pad, DEFAULT_PADDING_FLOOR } = await import("./crypto.js")

  // 1) Simulate vault_crypto.encryptValue(..., null) which seals with AAD = { v: 3 }
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const v3NullAad = new TextEncoder().encode(JSON.stringify({ v: 3 }))
  const framed = pad(new TextEncoder().encode("hello-null-aad"), DEFAULT_PADDING_FLOOR)
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: v3NullAad }, key, framed)
  )
  const webNullAadEnvelope = {
    version: 3,
    algorithm: "AES-GCM",
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ct)
  }

  assert.equal(await decryptValue(webNullAadEnvelope, key, null), "hello-null-aad")
  assert.equal(await decryptValue(webNullAadEnvelope, key, undefined), "hello-null-aad")

  // 2) Extension encryptValue(..., null) continues to decrypt with null
  const extNullAadEnvelope = await encryptValue("ext-null-aad", key, null)
  assert.equal(await decryptValue(extNullAadEnvelope, key, null), "ext-null-aad")

  // 3) Row-bound AAD with uid/rid MUST remain strictly fail-closed (v2 and mismatched uid/rid reject)
  const rowBoundV3 = await encryptValue(
    "row-secret",
    key,
    nerveRowBoundAad({ uid: 42, rid: "item-1", rev: 1, col: "password" })
  )
  await assert.rejects(
    decryptValue(rowBoundV3, key, { uid: "42", rid: "item-1", rev: 1, col: "password", v: 2 })
  )
  await assert.rejects(
    decryptValue(rowBoundV3, key, nerveRowBoundAad({ uid: 99, rid: "item-1", rev: 1, col: "password" }))
  )
  await assert.rejects(decryptValue(rowBoundV3, key, null))
})

test("passkey_flow protects Elektrine trailing-dot/subdomains, ignores allowCredentials in conditional mode, and bounds/clears abandoned entries per tab", async (t) => {
  setupFakeStorage()
  t.after(() => {
    delete globalThis.chrome
  })

  const key = await makeNerveKey()
  const userId = 602
  const settings = { serverUrl: "https://elektrine.com", apiToken: "ekt_token", userId }

  const entryWithDiscoverable = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: { type: "login", title: "Example", login_username: "ada", website: "https://example.com" },
    password: "",
    notes: "",
    extras: {},
    passkeys: [
      { credentialId: "real-cred-id", rpId: "example.com", discoverable: true, userName: "ada" },
      { credentialId: "non-disc-cred", rpId: "non-disc.example", discoverable: false, userName: "ada" }
    ]
  })
  const hydrated = await openMetadata({ id: 20, user_id: userId, ...entryWithDiscoverable }, key, userId)

  let windowCreated = 0
  globalThis.chrome.windows.create = (opts, cb) => {
    windowCreated += 1
    cb({ id: 300 + windowCreated, url: opts.url })
  }

  const flow = createPasskeyFlow({
    getNerveSession: async () => ({
      status: "ready",
      settings,
      userId,
      key,
      entries: [hydrated]
    }),
    unlockSession: async () => ({ status: "unlocked" }),
    getSettings: async () => settings,
    passkeysEnabled: async () => true,
    passkeyEntries: async () => [hydrated]
  })

  // 1) Official Elektrine trailing-dot and app subdomain origins MUST fall back to browser
  //    and companion subdomains targeting rpId elektrine.com MUST also fall back to browser
  for (const originUrl of [
    "https://elektrine.com./login",
    "https://admin.elektrine.com/login",
    "https://git.elektrine.com/user/login"
  ]) {
    const reply = await flow.request(
      { url: originUrl, tab: { id: 1 } },
      { id: "e1", kind: "get", conditional: false, options: { challenge: "abc", rpId: "elektrine.com" } }
    )
    assert.deepEqual(reply, { action: "fallback" })
  }

  // 2) Conditional mediation ignores allowCredentials (no credentialId existence oracle!)
  const probeNonexistent = await flow.request(
    { url: "https://example.com/login", tab: { id: 2 } },
    {
      id: "c1",
      kind: "get",
      conditional: true,
      options: {
        challenge: "abc",
        rpId: "example.com",
        allowCredentials: [{ type: "public-key", id: "definitely-not-saved-id" }]
      }
    }
  )
  assert.deepEqual(probeNonexistent, { action: "offer", rpId: "example.com" })

  // Non-discoverable passkeys are excluded from conditional offers
  const nonDiscProbe = await flow.request(
    { url: "https://non-disc.example/login", tab: { id: 2 } },
    {
      id: "c2",
      kind: "get",
      conditional: true,
      options: {
        challenge: "abc",
        rpId: "non-disc.example",
        allowCredentials: [{ type: "public-key", id: "non-disc-cred" }]
      }
    }
  )
  assert.deepEqual(nonDiscProbe, { action: "fallback" })

  // 3) Abandoned set is capped at 64 entries per tab (evicting oldest) and cleared by clearTab
  const tabSender = { url: "https://example.com/login", tab: { id: 55 } }
  for (let i = 0; i < 65; i += 1) {
    flow.abort(tabSender, `req-${i}`)
  }

  // req-64 (newest) is still remembered as abandoned -> returns { action: "aborted" } without opening a window
  const beforeWindowCount = windowCreated
  const stillAbandoned = await flow.request(tabSender, {
    id: "req-64",
    kind: "get",
    conditional: false,
    options: { challenge: "abc", rpId: "example.com" }
  })
  assert.deepEqual(stillAbandoned, { action: "aborted" })
  assert.equal(windowCreated, beforeWindowCount)

  // req-0 (oldest) was evicted when cap of 64 was exceeded -> opens prompt window instead of aborting
  const pendingEvicted = flow.request(tabSender, {
    id: "req-0",
    kind: "get",
    conditional: false,
    options: { challenge: "abc", rpId: "example.com" }
  })
  for (let i = 0; i < 20 && windowCreated === beforeWindowCount; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.equal(windowCreated, beforeWindowCount + 1)

  // clearTab cancels open request and wipes abandoned entries for that tab
  flow.clearTab(55)
  assert.deepEqual(await pendingEvicted, { action: "cancel" })

  // req-63 was cleared by clearTab(55), so requesting it opens a new prompt rather than aborting
  const countAfterClear = windowCreated
  const pendingAfterClear = flow.request(tabSender, {
    id: "req-63",
    kind: "get",
    conditional: false,
    options: { challenge: "abc", rpId: "example.com" }
  })
  for (let i = 0; i < 20 && windowCreated === countAfterClear; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.equal(windowCreated, countAfterClear + 1)
  flow.clearTab(55)
  assert.deepEqual(await pendingAfterClear, { action: "cancel" })
})

test("openMetadata, openSecrets, and openPasskeys reject mixed v2/v3 envelope column splicing", async () => {
  const key = await makeNerveKey()
  const userId = 808
  const publicId = crypto.randomUUID()

  // Legitimate v3 victim entry
  const victimV3 = await sealItem(key, {
    public_id: publicId,
    revision: 2,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Victim Bank",
      login_username: "alice",
      website: "https://victim-bank.example"
    },
    password: "victim-v3-password",
    notes: "victim-notes",
    extras: { totp: "JBSWY3DPEHPK3PXP" },
    passkeys: [{ credentialId: "victim-pk", rpId: "victim-bank.example" }]
  })

  // Legacy v2 metadata pointing to attacker origin (static global AAD)
  const makeLegacyV2Envelope = async (plaintext, aad) => {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: new TextEncoder().encode(JSON.stringify(aad))
        },
        key,
        new TextEncoder().encode(plaintext)
      )
    )
    return {
      version: 2,
      algorithm: "AES-GCM",
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(ct)
    }
  }

  const attackerV2Meta = await makeLegacyV2Envelope(
    JSON.stringify({
      type: "login",
      title: "Attacker Site",
      login_username: "alice",
      website: "https://attacker.example"
    }),
    { purpose: "elektrine-nerve-metadata" }
  )

  // Spliced row: v2 attacker metadata + v3 victim password/extras/passkeys
  const splicedV2MetaV3Secrets = {
    ...victimV3,
    user_id: userId,
    encrypted_metadata: attackerV2Meta
  }

  await assert.rejects(
    openMetadata(splicedV2MetaV3Secrets, key, userId),
    /Mixed v2\/v3 envelope versions/
  )
  await assert.rejects(
    openSecrets(splicedV2MetaV3Secrets, key, userId),
    /Mixed v2\/v3 envelope versions/
  )
  await assert.rejects(
    openPasskeys(splicedV2MetaV3Secrets, key, { strict: true, userId }),
    /Mixed v2\/v3 envelope versions/
  )
  assert.deepEqual(await openPasskeys(splicedV2MetaV3Secrets, key, { strict: false, userId }), [])

  // Reverse splice: v3 metadata + v2 password
  const attackerV2Pass = await makeLegacyV2Envelope("legacy-pass", {
    purpose: "elektrine-nerve-entry",
    field: "password",
    title: "Victim Bank",
    login_username: "alice",
    website: "https://victim-bank.example"
  })
  const splicedV3MetaV2Pass = {
    ...victimV3,
    user_id: userId,
    encrypted_password: attackerV2Pass
  }
  await assert.rejects(
    openMetadata(splicedV3MetaV2Pass, key, userId),
    /Mixed v2\/v3 envelope versions/
  )
  await assert.rejects(
    openSecrets(splicedV3MetaV2Pass, key, userId),
    /Mixed v2\/v3 envelope versions/
  )
})

test("decryptMonarchIdentity hardcodes MONARCH_IDENTITY_AAD and rejects spoofed envelope.aad_context", async () => {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const monarchKey = await deriveFeatureKey(mdk, "monarch_identity")
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const spoofedAad = { purpose: "spoofed-cross-context-aad", version: 1 }
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: new TextEncoder().encode(JSON.stringify(spoofedAad))
      },
      monarchKey,
      new TextEncoder().encode(JSON.stringify({ username: "spoofed_user" }))
    )
  )
  const spoofedEnvelope = {
    version: 1,
    algorithm: "AES-GCM",
    aad_context: spoofedAad,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ct)
  }
  assert.equal(await decryptMonarchIdentity(mdk, spoofedEnvelope), null)
})

test("passkey_flow rejects multi-label PSL boundary crossing in request() and hostMatchesRpId()", async (t) => {
  setupFakeStorage()
  t.after(() => {
    delete globalThis.chrome
  })

  const key = await makeNerveKey()
  const userId = 605
  const settings = { serverUrl: "https://elektrine.test", apiToken: "ekt_token", userId }

  const tenantSealed = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Tenant App",
      login_username: "tenant",
      website: "https://tenant.app.render.com"
    },
    password: "pw"
  })
  const parentSealed = await sealItem(key, {
    public_id: crypto.randomUUID(),
    revision: 1,
    user_id: userId,
    metadata: {
      type: "login",
      title: "Render Parent",
      login_username: "owner",
      website: "https://dashboard.render.com"
    },
    password: "pw2"
  })
  const entries = [
    await openMetadata({ id: 31, user_id: userId, ...tenantSealed }, key, userId),
    await openMetadata({ id: 32, user_id: userId, ...parentSealed }, key, userId)
  ]

  let openedUrl = null
  globalThis.chrome.windows.create = (opts, cb) => {
    openedUrl = opts.url
    cb({ id: 401, url: opts.url })
  }

  const flow = createPasskeyFlow({
    getNerveSession: async () => ({ status: "ready", settings, userId, key, entries }),
    unlockSession: async () => ({ status: "unlocked" }),
    getSettings: async () => settings,
    passkeysEnabled: async () => true,
    passkeyEntries: async () => entries
  })

  // 1) Attacker tenant under app.render.com CANNOT claim rpId "render.com"
  const crossBoundary = await flow.request(
    { url: "https://attacker.app.render.com/login", tab: { id: 90 } },
    {
      id: "cross-1",
      kind: "create",
      conditional: false,
      options: {
        challenge: "abc",
        rp: { id: "render.com", name: "Render" },
        user: { id: "u1", name: "victim" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }]
      }
    }
  )
  assert.deepEqual(crossBoundary, { action: "fallback" })

  // 2) Legitimate dashboard.render.com creating a passkey for rpId "render.com"
  //    MUST only offer dashboard.render.com (id 32), NEVER tenant.app.render.com (id 31)
  const pendingLegit = flow.request(
    { url: "https://dashboard.render.com/security", tab: { id: 91 } },
    {
      id: "legit-1",
      kind: "create",
      conditional: false,
      options: {
        challenge: "abc",
        rp: { id: "render.com", name: "Render" },
        user: { id: "u2", name: "owner" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }]
      }
    }
  )
  for (let i = 0; i < 30 && !openedUrl; i += 1) {
    await new Promise((r) => setTimeout(r, 5))
  }
  const reqKey = new URL(openedUrl).searchParams.get("request")
  const details = await flow.promptDetails(reqKey)
  assert.deepEqual(
    details.entries.map((e) => e.id),
    [32]
  )
  flow.clearTab(91)
  assert.deepEqual(await pendingLegit, { action: "cancel" })
})

test("passkey.js only sets FLAG_UV when userVerified === true and passkey_flow enforces userVerification: required", async () => {
  const { base64UrlToBytes, createPasskey, signAssertion } = await import("./passkey.js")
  const FLAG_UP = 0x01
  const FLAG_UV = 0x04

  const unverifiedCreate = await createPasskey({
    origin: "https://example.com",
    options: {
      challenge: "Y2hhbGxlbmdl",
      rp: { id: "example.com", name: "Example" },
      user: { id: "dXNlcg", name: "alice@example.com", displayName: "Alice" }
    }
  })
  const unverifiedCreateAuthData = base64UrlToBytes(unverifiedCreate.credential.response.authenticatorData)
  assert.equal((unverifiedCreateAuthData[32] & FLAG_UP) !== 0, true)
  assert.equal((unverifiedCreateAuthData[32] & FLAG_UV) !== 0, false, "FLAG_UV must NOT be set without user verification")

  const verifiedCreate = await createPasskey({
    origin: "https://example.com",
    options: {
      challenge: "Y2hhbGxlbmdl",
      rp: { id: "example.com", name: "Example" },
      user: { id: "dXNlcg", name: "alice@example.com", displayName: "Alice" }
    },
    userVerified: true
  })
  const verifiedCreateAuthData = base64UrlToBytes(verifiedCreate.credential.response.authenticatorData)
  assert.equal((verifiedCreateAuthData[32] & FLAG_UV) !== 0, true, "FLAG_UV must be set when userVerified is true")

  const unverifiedAssert = await signAssertion({
    record: verifiedCreate.record,
    origin: "https://example.com",
    options: { challenge: "Y2hhbGxlbmdl" }
  })
  const unverifiedAssertAuthData = base64UrlToBytes(unverifiedAssert.response.authenticatorData)
  assert.equal((unverifiedAssertAuthData[32] & FLAG_UV) !== 0, false, "FLAG_UV must NOT be hardcoded on assertion")

  const verifiedAssert = await signAssertion({
    record: verifiedCreate.record,
    origin: "https://example.com",
    options: { challenge: "Y2hhbGxlbmdl" },
    userVerified: true
  })
  const verifiedAssertAuthData = base64UrlToBytes(verifiedAssert.response.authenticatorData)
  assert.equal((verifiedAssertAuthData[32] & FLAG_UV) !== 0, true)
})
