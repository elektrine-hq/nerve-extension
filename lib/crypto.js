import { argon2idAsync } from "./vendor/noble-hashes/argon2.js"

export const VERSION = 3
export const ALGORITHM = "AES-GCM"
export const KDF = "PBKDF2-SHA256"
export const PBKDF2_ITERATIONS = 600000
const MIN_PBKDF2_ITERATIONS = 100000
const MAX_PBKDF2_ITERATIONS = 2000000
const MAX_ARGON2_M = 262144
const MAX_ARGON2_T = 10
const MAX_ARGON2_P = 4
const HKDF_PREFIX = "elektrine-vault:"
const PASSWORD_LENGTH = 24
export const DEFAULT_PADDING_FLOOR = 512
export const TIER1_FLOOR = 4096
export const TIER2_FLOOR = 16384

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export function padme(l) {
  if (l <= 1) return l
  const e = Math.floor(Math.log2(l))
  const s = Math.floor(Math.log2(e)) + 1
  const lastBits = Math.max(0, e - s)
  const bitChunk = (1 << lastBits) - 1
  return (l + bitChunk) & ~bitChunk
}

export function padmeLength(l, floor = DEFAULT_PADDING_FLOOR) {
  return Math.max(floor, padme(l))
}

export function pad(bytes, floor = DEFAULT_PADDING_FLOOR) {
  const unpaddedLen = 4 + bytes.length
  const targetLen = padmeLength(unpaddedLen, floor)
  const framed = new Uint8Array(targetLen)
  const view = new DataView(framed.buffer, framed.byteOffset, framed.byteLength)
  view.setUint32(0, bytes.length, false)
  framed.set(bytes, 4)
  return framed
}

export function unpad(framed) {
  if (!(framed instanceof Uint8Array) || framed.length < 4) {
    throw new Error("Invalid envelope framing: buffer too short")
  }
  const view = new DataView(framed.buffer, framed.byteOffset, framed.byteLength)
  const len = view.getUint32(0, false)
  if (len > framed.length - 4) {
    throw new Error("Invalid envelope framing: payload length exceeds buffer")
  }
  let nonZero = 0
  for (let i = 4 + len; i < framed.length; i += 1) {
    nonZero |= framed[i]
  }
  if (nonZero !== 0) {
    throw new Error("Invalid envelope framing: non-zero padding")
  }
  return framed.subarray(4, 4 + len)
}

function randomBytes(length) {
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  return bytes
}

export function bytesToBase64(bytes) {
  let binary = ""

  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte)
  })

  return btoa(binary)
}

export function base64ToBytes(value) {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index)
  }

  return bytes
}

async function deriveWrappingKey(secret, salt, iterations) {
  const iter = Number(iterations)
  if (!Number.isInteger(iter) || iter < MIN_PBKDF2_ITERATIONS || iter > MAX_PBKDF2_ITERATIONS) {
    throw new Error("PBKDF2 iteration count is outside safe bounds.")
  }

  const secretBytes = encoder.encode(secret)
  try {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      secretBytes,
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    )

    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" },
      baseKey,
      { name: ALGORITHM, length: 256 },
      false,
      ["encrypt", "decrypt"]
    )
  } finally {
    secretBytes.fill(0)
  }
}

export function isClientPayload(payload) {
  return (
    payload &&
    payload.algorithm === ALGORITHM &&
    typeof payload.iv === "string" &&
    typeof payload.ciphertext === "string"
  )
}

export function isWrappedPayload(payload) {
  return (
    isClientPayload(payload) &&
    payload.kdf === KDF &&
    Number.isInteger(payload.iterations) &&
    payload.iterations >= MIN_PBKDF2_ITERATIONS &&
    payload.iterations <= MAX_PBKDF2_ITERATIONS &&
    typeof payload.salt === "string"
  )
}

export function canonicalAad(associatedData) {
  if (!associatedData || typeof associatedData !== "object" || Array.isArray(associatedData)) {
    return associatedData
  }

  const data = { ...associatedData }

  return Object.keys(data)
    .sort()
    .reduce((acc, key) => {
      acc[key] = data[key]
      return acc
    }, {})
}

function stableJson(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return JSON.stringify(value)
  const canonical = canonicalAad(value)
  return JSON.stringify(canonical)
}

function aesGcmParams(iv, associatedData) {
  if (!associatedData) return { name: ALGORITHM, iv }

  const canonical = canonicalAad(associatedData)
  return {
    name: ALGORITHM,
    iv,
    additionalData: encoder.encode(stableJson(canonical))
  }
}

export function nerveRowBoundAad({ field, public_id, publicId, rid, user_id, userId, uid, revision }) {
  const finalRid = rid || public_id || publicId || ""
  const rawUid = uid !== undefined ? uid : (userId !== undefined ? userId : user_id)
  const finalUid = typeof rawUid === "number" ? rawUid : (parseInt(rawUid, 10) || rawUid || 0)
  const finalRev = Number(revision) || 1
  return {
    field: String(field),
    purpose: "nerve",
    revision: finalRev,
    rid: String(finalRid),
    uid: finalUid,
    v: 3
  }
}

export function nerveEntryAssociatedData(entry, field) {
  if (entry?.public_id || entry?.rid) {
    return nerveRowBoundAad({
      field: field.startsWith("encrypted_") ? field : `encrypted_${field}`,
      rid: entry.public_id || entry.rid,
      uid: entry.user_id || entry.uid,
      revision: entry.revision
    })
  }
  return {
    purpose: "elektrine-nerve-entry",
    field,
    title: (entry?.title || "").trim(),
    login_username: (entry?.login_username || "").trim(),
    website: (entry?.website || "").trim()
  }
}

export function nerveMetadataAssociatedData(entry = null) {
  if (entry?.public_id || entry?.rid) {
    return nerveRowBoundAad({
      field: "encrypted_metadata",
      rid: entry.public_id || entry.rid,
      uid: entry.user_id || entry.uid,
      revision: entry.revision
    })
  }
  return { purpose: "elektrine-nerve-metadata" }
}

export function nerveExtrasAssociatedData(entry = null) {
  if (entry?.public_id || entry?.rid) {
    return nerveRowBoundAad({
      field: "encrypted_extras",
      rid: entry.public_id || entry.rid,
      uid: entry.user_id || entry.uid,
      revision: entry.revision
    })
  }
  return { purpose: "elektrine-nerve-extras" }
}

const ACCOUNT_KEY_KDF = "account-key"
const ACCOUNT_KEY_PARAMS = { t: 3, m: 32768, p: 1 }
const EPAD_MAGIC = new Uint8Array([0x45, 0x50, 0x41, 0x44]) // "EPAD"
let accountKeyCache = null

export function padBlobBytes(bytes, floor = DEFAULT_PADDING_FLOOR) {
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const actualLen = input.byteLength
  const totalLen = padmeLength(8 + actualLen, floor)
  const framed = new Uint8Array(totalLen)
  framed.set(EPAD_MAGIC, 0)
  new DataView(framed.buffer, framed.byteOffset, framed.byteLength).setUint32(4, actualLen, false)
  framed.set(input, 8)
  return framed
}

export async function encryptBytes(bytes, key, associatedData = null, floor = null) {
  const iv = randomBytes(12)
  const data = floor ? pad(bytes, floor) : bytes
  const ciphertext = await crypto.subtle.encrypt(aesGcmParams(iv, associatedData), key, data)
  return { iv, ciphertext: new Uint8Array(ciphertext) }
}

async function accountKeyCacheTag(id, secret) {
  const material = encoder.encode(`${id}:${secret}`)
  try {
    const digest = await crypto.subtle.digest("SHA-256", material)
    return bytesToBase64(new Uint8Array(digest))
  } finally {
    material.fill(0)
  }
}

export function clearAccountKeyCache() {
  if (accountKeyCache?.key instanceof Uint8Array) {
    accountKeyCache.key.fill(0)
  }
  accountKeyCache = null
}

export function accountKeyCacheMeta() {
  if (!accountKeyCache) return null
  return {
    tag: accountKeyCache.tag,
    hasSecretField: Object.prototype.hasOwnProperty.call(accountKeyCache, "secret"),
    keyLength: accountKeyCache.key?.byteLength || 0
  }
}

async function hkdfBytes(ikm, info) {
  const base = await crypto.subtle.importKey("raw", ikm, { name: "HKDF" }, false, ["deriveBits"])
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(info) },
    base,
    256
  )
  return new Uint8Array(bits)
}

async function deriveAccountKey(secret, saltBase64, params = ACCOUNT_KEY_PARAMS) {
  const id = `${saltBase64}:${params.t}:${params.m}:${params.p}`
  const tag = await accountKeyCacheTag(id, secret)
  if (accountKeyCache?.tag === tag && accountKeyCache.key instanceof Uint8Array) {
    return accountKeyCache.key.slice()
  }

  clearAccountKeyCache()
  const secretBytes = encoder.encode(secret)
  try {
    const key = await argon2idAsync(secretBytes, base64ToBytes(saltBase64), { ...params, dkLen: 32 })
    accountKeyCache = { tag, key }
    return key.slice()
  } finally {
    secretBytes.fill(0)
  }
}

async function accountKek(payload, secret) {
  const derived = await deriveAccountKey(secret, payload.salt)
  try {
    return await hkdfBytes(derived, "elektrine:vault-kek:v1")
  } finally {
    derived.fill(0)
  }
}

// The secret an account-key sign-in proves, in place of the password. A server
// must not be able to talk the browser into a cheap derivation.
export async function accountSrpSecret(secret, saltBase64, kdf) {
  const { algorithm = "argon2id", t, m, p } = { ...ACCOUNT_KEY_PARAMS, ...kdf }

  if (
    algorithm !== "argon2id" ||
    !Number.isInteger(t) ||
    !Number.isInteger(m) ||
    !Number.isInteger(p) ||
    t < ACCOUNT_KEY_PARAMS.t ||
    m < ACCOUNT_KEY_PARAMS.m ||
    p < ACCOUNT_KEY_PARAMS.p
  ) {
    throw new Error("Sign-in settings from the server are too weak.")
  }

  if (m > MAX_ARGON2_M || t > MAX_ARGON2_T || p > MAX_ARGON2_P) {
    throw new Error("Sign-in settings from the server exceed safe limits.")
  }

  const derived = await deriveAccountKey(secret, saltBase64, { t, m, p })
  let bytes
  try {
    bytes = await hkdfBytes(derived, "elektrine:srp:v2")
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
  } finally {
    derived.fill(0)
    if (bytes instanceof Uint8Array) bytes.fill(0)
  }
}

export function concatBytes(parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0

  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }

  return out
}

export const OPAQUE_EXPORT_KDF = "opaque-export"

export function isAccountKeyPayload(payload) {
  return Boolean(
    payload &&
      payload.kdf === ACCOUNT_KEY_KDF &&
      payload.version === 3 &&
      typeof payload.salt === "string" &&
      typeof payload.iv === "string" &&
      typeof payload.ciphertext === "string"
  )
}

export function isOpaqueExportPayload(payload) {
  return Boolean(
    payload &&
      payload.kdf === OPAQUE_EXPORT_KDF &&
      payload.version === 3 &&
      typeof payload.iv === "string" &&
      typeof payload.ciphertext === "string"
  )
}

export async function unwrapOpaquePayload(payload, kekBytes) {
  if (!isOpaqueExportPayload(payload)) {
    throw new Error("Encrypted data key payload is not valid.")
  }
  const key = await crypto.subtle.importKey("raw", kekBytes, { name: ALGORITHM }, false, ["decrypt"])
  const opaqueVersion = Number.isInteger(payload.opaque_version) ? payload.opaque_version : 1
  const additionalData = encoder.encode(
    JSON.stringify(["elektrine:vault-mdk", 3, OPAQUE_EXPORT_KDF, opaqueVersion])
  )
  const plaintext = await crypto.subtle.decrypt(
    { name: ALGORITHM, iv: base64ToBytes(payload.iv), additionalData },
    key,
    base64ToBytes(payload.ciphertext)
  )
  return new Uint8Array(plaintext)
}

async function unwrapAccountKeyPayload(payload, secret) {
  const kek = await accountKek(payload, secret)
  try {
    const key = await crypto.subtle.importKey("raw", kek, { name: ALGORITHM }, false, [
      "decrypt"
    ])
    const additionalData = encoder.encode(JSON.stringify(["elektrine:vault-mdk", 3, ACCOUNT_KEY_KDF, payload.salt]))
    const plaintext = await crypto.subtle.decrypt(
      { name: ALGORITHM, iv: base64ToBytes(payload.iv), additionalData },
      key,
      base64ToBytes(payload.ciphertext)
    )
    return new Uint8Array(plaintext)
  } finally {
    kek.fill(0)
  }
}

function secretWrapAad(meta) {
  const fields = [
    "elektrine:vault-secret-wrap",
    Number(meta.version) || VERSION,
    String(meta.kdf || KDF),
    Number(meta.iterations) || PBKDF2_ITERATIONS,
    String(meta.salt || ""),
    String(meta.purpose || "secret")
  ]
  if (meta.auth_public_key) {
    fields.push(String(meta.auth_public_key))
  }
  return encoder.encode(JSON.stringify(fields))
}

export async function unwrapWithSecret(payload, secret, options = {}) {
  if (isAccountKeyPayload(payload)) return unwrapAccountKeyPayload(payload, secret)

  if (isOpaqueExportPayload(payload)) {
    const directKek =
      secret instanceof Uint8Array && secret.byteLength === 32
        ? secret
        : options?.kek instanceof Uint8Array && options.kek.byteLength === 32
          ? options.kek
          : null
    if (directKek) {
      return unwrapOpaquePayload(payload, directKek)
    }
    if (typeof options?.resolveOpaqueKek === "function") {
      const resolvedKek = await options.resolveOpaqueKek(payload, secret)
      if (!(resolvedKek instanceof Uint8Array) || resolvedKek.byteLength !== 32) {
        throw new Error("Invalid OPAQUE KEK.")
      }
      try {
        return await unwrapOpaquePayload(payload, resolvedKek)
      } finally {
        resolvedKek.fill(0)
      }
    }
    const error = new Error(
      "OPAQUE-export payload requires a derived OPAQUE KEK or server confirmation."
    )
    error.code = "opaque-export-requires-kek"
    throw error
  }

  if (!isWrappedPayload(payload)) {
    throw new Error("Encrypted data key payload is not valid.")
  }

  const salt = base64ToBytes(payload.salt)
  const iv = base64ToBytes(payload.iv)
  const ciphertext = base64ToBytes(payload.ciphertext)
  const key = await deriveWrappingKey(secret, salt, Number(payload.iterations))

  if (payload.aad_bound) {
    const aad = secretWrapAad({
      version: payload.version,
      kdf: payload.kdf,
      iterations: payload.iterations,
      salt: payload.salt,
      purpose: payload.purpose || (payload.auth_public_key ? "recovery" : "secret"),
      auth_public_key: payload.auth_public_key || null
    })
    const plaintext = await crypto.subtle.decrypt(
      { name: ALGORITHM, iv, additionalData: aad },
      key,
      ciphertext
    )
    return new Uint8Array(plaintext)
  }

  const plaintext = await crypto.subtle.decrypt({ name: ALGORITHM, iv }, key, ciphertext)

  return new Uint8Array(plaintext)
}

async function importHkdfBase(mdkBytes) {
  return crypto.subtle.importKey("raw", mdkBytes, { name: "HKDF" }, false, ["deriveKey", "deriveBits"])
}

export async function deriveFeatureKeyBytes(mdkBytes, feature) {
  const base = await importHkdfBase(mdkBytes)
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode(HKDF_PREFIX + feature)
    },
    base,
    256
  )
  return new Uint8Array(bits)
}

export async function importFeatureKey(rawKeyBytes) {
  return crypto.subtle.importKey("raw", rawKeyBytes, { name: ALGORITHM, length: 256 }, false, [
    "encrypt",
    "decrypt"
  ])
}

export async function deriveFeatureKey(mdkBytes, feature) {
  const base = await importHkdfBase(mdkBytes)

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode(HKDF_PREFIX + feature)
    },
    base,
    { name: ALGORITHM, length: 256 },
    false,
    ["encrypt", "decrypt"]
  )
}

export async function resolveFeatureKey(keyBytes, feature, keyScope = "mdk") {
  if (keyScope === "nerve") {
    if (feature !== "nerve") {
      throw new Error("Unlock Nerve with your account password to use other vault features.")
    }
    return importFeatureKey(keyBytes)
  }
  return deriveFeatureKey(keyBytes, feature)
}

export async function encryptValue(plaintext, key, associatedData = null, floor = DEFAULT_PADDING_FLOOR) {
  const iv = randomBytes(12)
  const framed = pad(encoder.encode(plaintext), floor)
  const aad =
    associatedData &&
    typeof associatedData === "object" &&
    !Array.isArray(associatedData) &&
    associatedData.v === undefined &&
    (associatedData.uid !== undefined || associatedData.rid !== undefined)
      ? { ...associatedData, v: VERSION }
      : associatedData

  const ciphertextBuffer = await crypto.subtle.encrypt(
    aesGcmParams(iv, aad),
    key,
    framed
  )

  return {
    version: VERSION,
    algorithm: ALGORITHM,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertextBuffer))
  }
}

export async function decryptValue(payload, key, associatedData = null) {
  if (!isClientPayload(payload)) {
    throw new Error("Nerve payload is not valid client-side ciphertext.")
  }

  const iv = base64ToBytes(payload.iv)
  const ciphertext = base64ToBytes(payload.ciphertext)
  const version = Number(payload.version) || 2

  if (version === 2) {
    // Never authenticate a version-2 envelope against a v: 3 AAD; otherwise a
    // compromised server can downgrade version 3 -> 2 and bypass Padmé unpadding.
    const candidates = []
    if (associatedData && typeof associatedData === "object" && !Array.isArray(associatedData)) {
      const stripped = { ...associatedData }
      delete stripped.v
      if (associatedData.v === 3) {
        candidates.push({ ...stripped, v: 2 }, stripped)
      } else {
        candidates.push(associatedData)
        if (associatedData.v !== undefined) candidates.push(stripped)
      }
    } else {
      candidates.push(associatedData)
    }

    let plaintextBuffer
    let lastError = null
    for (const candidate of candidates) {
      try {
        plaintextBuffer = await crypto.subtle.decrypt(aesGcmParams(iv, candidate), key, ciphertext)
        lastError = null
        break
      } catch (err) {
        lastError = err
      }
    }
    if (lastError) throw lastError
    return decoder.decode(plaintextBuffer)
  }

  const aad =
    associatedData &&
    typeof associatedData === "object" &&
    !Array.isArray(associatedData) &&
    associatedData.v === undefined &&
    (associatedData.uid !== undefined || associatedData.rid !== undefined)
      ? { ...associatedData, v: VERSION }
      : associatedData

  let plaintextBuffer
  try {
    plaintextBuffer = await crypto.subtle.decrypt(aesGcmParams(iv, aad), key, ciphertext)
  } catch (err) {
    if (associatedData == null) {
      plaintextBuffer = await crypto.subtle.decrypt(
        aesGcmParams(iv, { v: VERSION }),
        key,
        ciphertext
      )
    } else if (
      associatedData &&
      typeof associatedData === "object" &&
      !Array.isArray(associatedData) &&
      associatedData.v === undefined &&
      associatedData.uid === undefined &&
      associatedData.rid === undefined
    ) {
      plaintextBuffer = await crypto.subtle.decrypt(
        aesGcmParams(iv, { ...associatedData, v: VERSION }),
        key,
        ciphertext
      )
    } else {
      throw err
    }
  }
  const unpadded = unpad(new Uint8Array(plaintextBuffer))
  return decoder.decode(unpadded)
}

const PASSWORD_SETS = {
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+"
}
const AMBIGUOUS_CHARACTERS = /[Il1O0o]/g

export const DEFAULT_PASSWORD_OPTIONS = {
  length: PASSWORD_LENGTH,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: false
}

export const DEFAULT_PASSPHRASE_OPTIONS = {
  words: 5,
  separator: "-",
  capitalize: true,
  includeNumber: true
}

export function createPassphrase(wordList, options = {}) {
  const settings = { ...DEFAULT_PASSPHRASE_OPTIONS, ...options }
  const count = Math.min(20, Math.max(3, Number.parseInt(settings.words, 10) || 5))
  const words = Array.from({ length: count }, () => wordList[randomBelow(wordList.length)])
    .map((word) => (settings.capitalize ? word.charAt(0).toUpperCase() + word.slice(1) : word))

  if (settings.includeNumber) {
    const index = randomBelow(words.length)
    words[index] = `${words[index]}${randomBelow(10)}`
  }

  return words.join(String(settings.separator ?? "-").slice(0, 3))
}

function randomBelow(max) {
  const values = new Uint32Array(1)
  const limit = Math.floor(0x100000000 / max) * max

  do {
    crypto.getRandomValues(values)
  } while (values[0] >= limit)

  return values[0] % max
}

export function createPassword(options = {}) {
  const settings = { ...DEFAULT_PASSWORD_OPTIONS, ...options }
  const length = Math.min(128, Math.max(8, Number.parseInt(settings.length, 10) || PASSWORD_LENGTH))
  let sets = Object.keys(PASSWORD_SETS)
    .filter((name) => settings[name])
    .map((name) => PASSWORD_SETS[name])

  if (!sets.length) sets = [PASSWORD_SETS.lowercase]
  if (settings.avoidAmbiguous) sets = sets.map((set) => set.replace(AMBIGUOUS_CHARACTERS, ""))

  const all = sets.join("")

  const randomInt = (max) => {
    const values = new Uint32Array(1)
    const limit = Math.floor(0x100000000 / max) * max

    do {
      crypto.getRandomValues(values)
    } while (values[0] >= limit)

    return values[0] % max
  }

  const pick = (characters) => {
    return characters[randomInt(characters.length)]
  }

  // One from each chosen set, so every kind asked for appears.
  const chars = sets.map(pick)

  while (chars.length < length) {
    chars.push(pick(all))
  }

  for (let i = chars.length - 1; i > 0; i -= 1) {
    const swapIndex = randomInt(i + 1)
    ;[chars[i], chars[swapIndex]] = [chars[swapIndex], chars[i]]
  }

  return chars.join("")
}
