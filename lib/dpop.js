// RFC 9449 DPoP (ES256 WebCrypto, non-extractable) for Elektrine Nerve Extension.
// Persists the private CryptoKey in IndexedDB across MV3 service worker restarts.

const DB_NAME = "elektrine_nerve_dpop"
const STORE_NAME = "keys"
const KEY_ID = "device"
const DB_VERSION = 1

const NONCE_MAX_AGE_MS = 240_000
let cachedRecord = null
const nonceByOrigin = new Map()

function bytesToBase64Url(bytes) {
  let binary = ""
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function utf8ToBase64Url(text) {
  return bytesToBase64Url(new TextEncoder().encode(text))
}

function randomJti() {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return bytesToBase64Url(bytes)
}

export function normalizeHtu(rawUrl) {
  const url = new URL(rawUrl)
  url.search = ""
  url.hash = ""
  return url.toString()
}

export async function computeEcJwkThumbprint(jwk) {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y
  })
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical))
  )
  return bytesToBase64Url(digest)
}

function openDpopDb() {
  return new Promise((resolve, reject) => {
    const idb = globalThis.indexedDB
    if (!idb || typeof idb.open !== "function") {
      reject(new Error("indexeddb-unavailable"))
      return
    }
    const req = idb.open(DB_NAME, DB_VERSION)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME)
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error || new Error("indexeddb-open-failed"))
  })
}

async function idbGet(key) {
  const db = await openDpopDb()
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly")
      const req = tx.objectStore(STORE_NAME).get(key)
      req.onsuccess = () => resolve(req.result || null)
      req.onerror = () => reject(req.error || new Error("indexeddb-get-failed"))
    })
  } finally {
    db.close()
  }
}

async function idbPut(key, value) {
  const db = await openDpopDb()
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite")
      tx.objectStore(STORE_NAME).put(value, key)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error || new Error("indexeddb-put-failed"))
    })
  } finally {
    db.close()
  }
}

export async function getOrCreateDpopKey() {
  if (cachedRecord?.privateKey && cachedRecord?.publicJwk) {
    return cachedRecord
  }
  if (!globalThis.crypto?.subtle) {
    return null
  }

  let hasIdb = Boolean(globalThis.indexedDB && typeof globalThis.indexedDB.open === "function")
  if (hasIdb) {
    try {
      const existing = await idbGet(KEY_ID)
      if (existing?.privateKey && existing?.publicJwk && existing?.jkt) {
        cachedRecord = existing
        return existing
      }
    } catch (_err) {
      hasIdb = false
    }
  }

  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  )
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey)
  const publicJwk = {
    kty: "EC",
    crv: "P-256",
    x: exported.x,
    y: exported.y
  }
  const jkt = await computeEcJwkThumbprint(publicJwk)
  const record = {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicJwk,
    jkt,
    createdAt: Date.now()
  }

  if (hasIdb) {
    try {
      await idbPut(KEY_ID, record)
      const verified = await idbGet(KEY_ID)
      if (verified?.privateKey && verified.jkt === jkt) {
        cachedRecord = verified
        return verified
      }
    } catch (_err) {
      // In-memory fallback only if IndexedDB is unavailable (e.g. unit tests).
      if (typeof globalThis.chrome?.runtime?.id === "string") {
        return null
      }
    }
  }

  cachedRecord = record
  return record
}

export async function createDpopProof({ method, url, accessToken = null, nonce = null }) {
  const record = await getOrCreateDpopKey()
  if (!record) return null

  const header = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: record.publicJwk
  }
  const claims = {
    htm: String(method || "GET").toUpperCase(),
    htu: normalizeHtu(url),
    iat: Math.floor(Date.now() / 1000),
    jti: randomJti()
  }
  if (accessToken) {
    const athBytes = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken))
    )
    claims.ath = bytesToBase64Url(athBytes)
  }
  if (nonce) {
    claims.nonce = nonce
  }
  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(claims))}`
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    record.privateKey,
    new TextEncoder().encode(signingInput)
  )
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`
}

export function getCachedNonce(serverUrl) {
  try {
    const origin = new URL(serverUrl).origin
    const entry = nonceByOrigin.get(origin)
    if (!entry) return null
    if (Date.now() - entry.at >= NONCE_MAX_AGE_MS) {
      nonceByOrigin.delete(origin)
      return null
    }
    return entry.nonce
  } catch (_err) {
    return null
  }
}

export function rememberNonce(serverUrl, response) {
  const nonce = response?.headers?.get?.("dpop-nonce")
  if (!nonce) return null
  try {
    nonceByOrigin.set(new URL(serverUrl).origin, { nonce, at: Date.now() })
  } catch (_err) {
    // Ignore malformed serverUrl
  }
  return nonce
}

export function isUseDpopNonceError(response, payload = null) {
  if (!response || response.status !== 401) return false
  const wwwAuth = response.headers?.get?.("www-authenticate") || ""
  if (wwwAuth.toLowerCase().includes("use_dpop_nonce")) return true
  const code = payload?.error?.code || payload?.error
  return code === "use_dpop_nonce"
}

export function wipeDpopKey() {
  cachedRecord = null
  nonceByOrigin.clear()

  return new Promise((resolve) => {
    try {
      const idb = globalThis.indexedDB
      if (!idb || typeof idb.deleteDatabase !== "function") {
        resolve()
        return
      }
      const req = idb.deleteDatabase(DB_NAME)
      if (!req || typeof req !== "object") {
        resolve()
        return
      }
      req.onsuccess = () => resolve()
      req.onerror = () => resolve()
      req.onblocked = () => resolve()
    } catch (_err) {
      resolve()
    }
  })
}
