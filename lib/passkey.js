// A WebAuthn authenticator whose keys live in Nerve. Keys are ES256 (P-256),
// attestation is "none", and the signature counter stays at 0 because a
// synced passkey has no single counter to advance. Everything crosses the
// extension's message boundaries as base64url, so this module takes and
// returns strings, never ArrayBuffers.

import PUBLIC_SUFFIX_LIST from "./vendor/publicsuffix/list.js"

export const ES256 = -7

const PASSKEY_AAD = { purpose: "elektrine-nerve-passkeys" }

// User present, user verified, backup eligible, backed up. The vault is
// unlocked with the account password and the user confirms in the prompt,
// which is the verification; the key syncs, so it is backed up.
const FLAG_UP = 0x01
const FLAG_UV = 0x04
const FLAG_BE = 0x08
const FLAG_BS = 0x10
const FLAG_AT = 0x40
const ASSERTION_FLAGS = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS

// Identifies Nerve to relying parties that look up authenticator names.
const AAGUID = hexToBytes("6e1f4a3c9b2d4e7fa8c05d3b2e9f1a47")

const encoder = new TextEncoder()

export function passkeyAssociatedData() {
  return PASSKEY_AAD
}

export function bytesToBase64Url(bytes) {
  let binary = ""
  new Uint8Array(bytes).forEach((byte) => {
    binary += String.fromCharCode(byte)
  })
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

export function base64UrlToBytes(value) {
  const base64 = String(value || "").replace(/-/g, "+").replace(/_/g, "/")
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index)
  }

  return bytes
}

function hexToBytes(hex) {
  return new Uint8Array(hex.match(/../g).map((pair) => Number.parseInt(pair, 16)))
}

function concat(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const out = new Uint8Array(total)
  let offset = 0

  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }

  return out
}

function isIpAddress(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || host.startsWith("[")
}

let publicSuffixes

// The Public Suffix List's rules: a name, `*.name` for every child of it, and
// `!name` for an exception to such a wildcard.
function isPublicSuffix(domain) {
  const normalized = String(domain || "").toLowerCase().replace(/\.+$/, "")
  if (!normalized) return false
  publicSuffixes ||= new Set(PUBLIC_SUFFIX_LIST.split(" "))

  if (publicSuffixes.has(normalized)) return true
  if (publicSuffixes.has(`!${normalized}`)) return false

  const dot = normalized.indexOf(".")
  return dot > 0 && publicSuffixes.has(`*.${normalized.slice(dot + 1)}`)
}

/**
 * Whether a page at `origin` may use `rpId`. The rpId is the page's host or a
 * parent domain of it that is not a public suffix, as browsers require, so a
 * page on `alice.github.io` cannot claim `github.io` for every site there.
 * Pages are https, or http on localhost for testing.
 */
export function rpIdAllowed(rpId, origin) {
  let url

  try {
    url = new URL(origin)
  } catch (_error) {
    return false
  }

  const rawId = String(rpId || "").toLowerCase()
  if (!rawId || rawId.endsWith(".")) return false

  const host = url.hostname.toLowerCase().replace(/\.+$/, "")
  const id = rawId
  const localhost = host === "localhost"
  const onion = host.endsWith(".onion") && host.length > ".onion".length

  if (url.protocol !== "https:" && !(url.protocol === "http:" && (localhost || onion))) return false
  if (id === host) return localhost || !isIpAddress(host)
  if (isIpAddress(host) || !id.includes(".") || isPublicSuffix(id)) return false

  return host.endsWith(`.${id}`)
}

/** Whether the request asks for something a Nerve passkey cannot give. */
export function unsupportedRequest(kind, options = {}) {
  const extensions = options.extensions || {}

  // PRF and large blobs need authenticator support Nerve does not have; a
  // site that relies on them (Elektrine's own vault unlock does) breaks with
  // a key that silently lacks them.
  if (extensions.prf || extensions.largeBlob) return true

  if (kind === "create") {
    if (options.authenticatorSelection?.authenticatorAttachment === "cross-platform") return true

    const params = Array.isArray(options.pubKeyCredParams) ? options.pubKeyCredParams : []
    if (params.length && !params.some((param) => param?.alg === ES256)) return true
  }

  return false
}

// Canonical CBOR for the few shapes WebAuthn needs: integers, byte strings,
// text, and maps whose keys are given in canonical order.
function cborHead(major, value) {
  if (value < 24) return Uint8Array.of((major << 5) | value)
  if (value < 0x100) return Uint8Array.of((major << 5) | 24, value)
  if (value < 0x10000) return Uint8Array.of((major << 5) | 25, value >> 8, value & 0xff)
  return Uint8Array.of(
    (major << 5) | 26,
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff
  )
}

export function cborEncode(value) {
  if (typeof value === "number") {
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value)
  }

  if (value instanceof Uint8Array) return concat(cborHead(2, value.length), value)

  if (typeof value === "string") {
    const bytes = encoder.encode(value)
    return concat(cborHead(3, bytes.length), bytes)
  }

  if (value instanceof Map) {
    const parts = [cborHead(5, value.size)]

    for (const [key, item] of value) {
      parts.push(cborEncode(key), cborEncode(item))
    }

    return concat(...parts)
  }

  throw new Error("Unsupported CBOR value.")
}

function coseKey(rawPublicKey) {
  return cborEncode(
    new Map([
      [1, 2],
      [3, ES256],
      [-1, 1],
      [-2, rawPublicKey.slice(1, 33)],
      [-3, rawPublicKey.slice(33, 65)]
    ])
  )
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))
}

function counterBytes(counter) {
  return Uint8Array.of(
    (counter >>> 24) & 0xff,
    (counter >>> 16) & 0xff,
    (counter >>> 8) & 0xff,
    counter & 0xff
  )
}

function clientData(type, challenge, origin) {
  return encoder.encode(
    JSON.stringify({ type, challenge, origin, crossOrigin: false })
  )
}

// WebCrypto signs ECDSA as r || s; WebAuthn wants a DER SEQUENCE.
export function p1363ToDer(signature) {
  const integer = (bytes) => {
    let start = 0
    while (start < bytes.length - 1 && bytes[start] === 0) start += 1
    let value = bytes.slice(start)
    if (value[0] & 0x80) value = concat(Uint8Array.of(0), value)
    return concat(Uint8Array.of(0x02, value.length), value)
  }

  const r = integer(signature.slice(0, 32))
  const s = integer(signature.slice(32, 64))
  return concat(Uint8Array.of(0x30, r.length + s.length), r, s)
}

/**
 * Make a passkey for a `navigator.credentials.create()` request.
 *
 * Returns the record to keep in Nerve and the response for the page.
 */
export async function createPasskey({ origin, options }) {
  const rpId = options.rp?.id || new URL(origin).hostname
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify"
  ])
  const credentialId = crypto.getRandomValues(new Uint8Array(16))
  const rawPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey))
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey))
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey))
  let keyValue = ""
  try {
    keyValue = bytesToBase64Url(pkcs8)
  } finally {
    pkcs8.fill(0)
  }

  const authenticatorData = concat(
    await sha256(encoder.encode(rpId)),
    Uint8Array.of(ASSERTION_FLAGS | FLAG_AT),
    counterBytes(0),
    AAGUID,
    Uint8Array.of(credentialId.length >> 8, credentialId.length & 0xff),
    credentialId,
    coseKey(rawPublicKey)
  )

  const attestationObject = cborEncode(
    new Map([
      ["fmt", "none"],
      ["attStmt", new Map()],
      ["authData", authenticatorData]
    ])
  )

  const id = bytesToBase64Url(credentialId)
  const extensionResults = options.extensions?.credProps ? { credProps: { rk: true } } : {}

  return {
    record: {
      credentialId: id,
      keyType: "public-key",
      keyAlgorithm: "ECDSA",
      keyCurve: "P-256",
      keyValue,
      rpId,
      rpName: options.rp?.name || rpId,
      userHandle: options.user?.id || "",
      userName: options.user?.name || "",
      userDisplayName: options.user?.displayName || "",
      counter: 0,
      discoverable: true,
      creationDate: new Date().toISOString()
    },
    credential: {
      id,
      rawId: id,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: extensionResults,
      response: {
        clientDataJSON: bytesToBase64Url(clientData("webauthn.create", options.challenge, origin)),
        attestationObject: bytesToBase64Url(attestationObject),
        authenticatorData: bytesToBase64Url(authenticatorData),
        publicKey: bytesToBase64Url(spki),
        publicKeyAlgorithm: ES256,
        transports: ["internal"]
      }
    }
  }
}

/** Sign a `navigator.credentials.get()` challenge with a saved passkey. */
export async function signAssertion({ record, origin, options }) {
  const pkcs8 = base64UrlToBytes(record.keyValue)
  let privateKey
  try {
    privateKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    )
  } finally {
    pkcs8.fill(0)
  }

  const authenticatorData = concat(
    await sha256(encoder.encode(record.rpId)),
    Uint8Array.of(ASSERTION_FLAGS),
    counterBytes(0)
  )
  const clientDataJSON = clientData("webauthn.get", options.challenge, origin)
  const signed = concat(authenticatorData, await sha256(clientDataJSON))
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signed)
  )

  return {
    id: record.credentialId,
    rawId: record.credentialId,
    type: "public-key",
    authenticatorAttachment: "platform",
    clientExtensionResults: {},
    response: {
      clientDataJSON: bytesToBase64Url(clientDataJSON),
      authenticatorData: bytesToBase64Url(authenticatorData),
      signature: bytesToBase64Url(p1363ToDer(signature)),
      userHandle: record.userHandle || null
    }
  }
}

/** Saved passkeys a `get()` may use: the same rpId, and listed if the site lists any. */
export function matchingPasskeys(records, rpId, allowCredentials = []) {
  const allowed = new Set((allowCredentials || []).map((credential) => credential?.id).filter(Boolean))

  return records.filter(
    (record) => record.rpId === rpId && (allowed.size === 0 || allowed.has(record.credentialId))
  )
}

/** Add a new passkey, replacing one saved for the same account on the same site. */
export function withPasskey(records, record) {
  return [
    ...records.filter(
      (existing) => !(existing.rpId === record.rpId && existing.userHandle === record.userHandle)
    ),
    record
  ]
}
