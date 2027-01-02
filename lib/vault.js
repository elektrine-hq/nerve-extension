// Opening and sealing Nerve items in the extension. The item model itself is
// lib/item.js, shared with the website vault.
import { createEntry, getAuthMe, getEntry, getVaultStatus, updateEntry } from "./api.js"
import { cachedEntry } from "./cache.js"
import {
  base64ToBytes,
  canonicalAad,
  concatBytes,
  decryptValue,
  DEFAULT_PADDING_FLOOR,
  deriveFeatureKey,
  encryptBytes,
  encryptValue,
  importFeatureKey,
  isClientPayload,
  nerveRowBoundAad,
  padBlobBytes,
  TIER1_FLOOR,
  TIER2_FLOOR
} from "./crypto.js"
import { describeItem, mergeForSave } from "./item.js"
import { passkeyAssociatedData } from "./passkey.js"
import { getSettings, saveSettings } from "./storage.js"

export { ITEM_TYPES, MATCH_MODES } from "./item.js"

export const ENGRAM_SOURCE_AAD = { purpose: "elektrine-engram-source" }
export const SOMA_META_AAD = { purpose: "elektrine-soma-meta" }
export const MONARCH_IDENTITY_AAD = {
  algorithm: "AES-GCM",
  kdf: "master",
  purpose: "elektrine-monarch-identity-v1",
  version: 1
}
const MONARCH_IDENTITY_V3_AAD = {
  purpose: "elektrine-monarch-identity-v1"
}
const ENGRAM_MAGIC = new TextEncoder().encode("EKENGR01")
const SOMA_MAGIC = new TextEncoder().encode("EKSOMA01")
const TEXT_EXTENSIONS = /\.(txt|md|markdown|json|html|csv)$/i

export function isMonarchPseudonym(username) {
  return typeof username === "string" && /^a[0-9a-f]{14}$/i.test(username.trim())
}

export function sanitizeDisplayUsername(username, { monarchMode = false } = {}) {
  if (typeof username === "string") {
    const trimmed = username.trim()
    if (trimmed !== "") {
      return isMonarchPseudonym(trimmed) ? "Monarch" : trimmed
    }
  }
  return monarchMode ? "Monarch" : ""
}

export async function decryptMonarchIdentity(mdkBytes, rawEnvelope) {
  const envelope = parseEnvelope(rawEnvelope)
  if (!envelope || typeof envelope !== "object" || !envelope.iv || !envelope.ciphertext) {
    return null
  }
  if (!(mdkBytes instanceof Uint8Array) || mdkBytes.byteLength !== 32) {
    return null
  }
  try {
    const key = await deriveFeatureKey(mdkBytes, "monarch_identity")
    let parsed
    if (Number(envelope.version) >= 2) {
      const raw = await decryptValue(envelope, key, MONARCH_IDENTITY_V3_AAD)
      parsed = JSON.parse(raw)
    } else {
      const aadContext = canonicalAad(MONARCH_IDENTITY_AAD)
      const aadBytes = new TextEncoder().encode(JSON.stringify(aadContext))
      const pt = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: base64ToBytes(envelope.iv),
          additionalData: aadBytes
        },
        key,
        base64ToBytes(envelope.ciphertext)
      )
      parsed = JSON.parse(new TextDecoder().decode(pt))
    }
    if (!parsed || typeof parsed !== "object") return null
    const uname =
      typeof parsed.username === "string" && parsed.username.trim() !== ""
        ? parsed.username.trim().toLowerCase()
        : null
    return { ...parsed, username: uname }
  } catch (_err) {
    return null
  }
}

export function normalizeUserId(value) {
  const num = typeof value === "number" ? value : Number.parseInt(String(value ?? ""), 10)
  return Number.isInteger(num) && num > 0 ? num : 0
}

function parseEnvelope(value) {
  if (!value) return null
  if (typeof value === "string") {
    try {
      return JSON.parse(value)
    } catch (_err) {
      return null
    }
  }
  return value
}

function legacyMetadataAad() {
  return { purpose: "elektrine-nerve-metadata" }
}

function legacyEntryAad(entry, field) {
  return {
    purpose: "elektrine-nerve-entry",
    field,
    title: (entry?.title || "").trim(),
    login_username: (entry?.login_username || "").trim(),
    website: (entry?.website || "").trim()
  }
}

function legacyExtrasAad() {
  return { purpose: "elektrine-nerve-extras" }
}

export async function resolveUserId(settings = null, explicitUid = null) {
  const direct = normalizeUserId(
    explicitUid ?? settings?.userId ?? settings?.user_id ?? settings?.uid
  )
  if (direct > 0) return direct

  const stored = await getSettings().catch(() => null)
  const fromStored = normalizeUserId(stored?.userId ?? stored?.user_id ?? stored?.uid)
  if (fromStored > 0) return fromStored

  const activeSettings =
    settings?.serverUrl && settings?.apiToken
      ? settings
      : stored?.serverUrl && stored?.apiToken
        ? stored
        : null

  if (!activeSettings) return 0

  let fetchedUid = 0
  try {
    const status = await getVaultStatus(activeSettings)
    fetchedUid = normalizeUserId(status?.user_id ?? status?.user?.id)
  } catch (_err) {
    fetchedUid = 0
  }

  if (!fetchedUid) {
    try {
      const me = await getAuthMe(activeSettings)
      fetchedUid = normalizeUserId(me?.user?.id ?? me?.user_id ?? me?.id)
    } catch (_err) {
      fetchedUid = 0
    }
  }

  if (fetchedUid > 0) {
    if (settings && typeof settings === "object") {
      settings.userId = fetchedUid
    }
    await saveSettings({ ...activeSettings, userId: fetchedUid }).catch(() => {})
  }

  return fetchedUid
}

const NERVE_ENCRYPTED_COLUMNS = [
  "encrypted_metadata",
  "encrypted_password",
  "encrypted_notes",
  "encrypted_extras",
  "encrypted_passkeys"
]

export function detectRowEnvelopeVersion(entry) {
  if (!entry || typeof entry !== "object") {
    return { mixed: false, version: null, hasV3: false, hasLegacy: false }
  }
  let hasV3 = false
  let hasLegacy = false
  for (const col of NERVE_ENCRYPTED_COLUMNS) {
    const payload = parseEnvelope(entry[col])
    if (!isClientPayload(payload)) continue
    const version = Number(payload.version) || 2
    if (version >= 3) hasV3 = true
    else hasLegacy = true
  }
  return {
    mixed: hasV3 && hasLegacy,
    hasV3,
    hasLegacy,
    version: hasV3 && hasLegacy ? null : hasV3 ? 3 : hasLegacy ? 2 : null
  }
}

function hasClientEncryptedSecret(entry) {
  if (!entry || typeof entry !== "object") return false
  return [
    entry.encrypted_password,
    entry.encrypted_notes,
    entry.encrypted_extras,
    entry.encrypted_passkeys
  ].some((field) => isClientPayload(parseEnvelope(field)))
}

// An entry from the server with its metadata decrypted. `meta` keeps the
// whole object so a later save can keep keys this version doesn't know.
// Never falls back to unbound v2 AAD when payload.version >= 3, rejects rows
// that mix legacy (< 3) and v3 (>= 3) encrypted columns, and never falls back
// to server-supplied plaintext website/title when encrypted secrets are present
// without valid encrypted_metadata.
export async function openMetadata(entry, key, userId = null) {
  const payload = parseEnvelope(entry?.encrypted_metadata)
  if (!entry || !key || !isClientPayload(payload)) {
    if (hasClientEncryptedSecret(entry)) {
      throw new Error("Missing or invalid encrypted_metadata for encrypted Nerve entry.")
    }
    return {
      ...entry,
      metadataVerified: false,
      meta: {},
      ...describeItem({
        title: entry?.title,
        login_username: entry?.login_username,
        website: entry?.website
      })
    }
  }

  const rowVersion = detectRowEnvelopeVersion(entry)
  if (rowVersion.mixed) {
    throw new Error("Mixed v2/v3 envelope versions across Nerve entry columns.")
  }

  const version = Number(payload.version) || 2
  if (version >= 3) {
    const publicId = entry.public_id || entry.rid || ""
    const uid = normalizeUserId(userId ?? entry.user_id ?? entry.uid)
    const revision = Number(entry.revision) || 1
    if (!publicId || !uid) {
      throw new Error("Missing row-bound AAD context (public_id or user_id) for v3 Nerve metadata.")
    }

    const aad = nerveRowBoundAad({ field: "encrypted_metadata", rid: publicId, uid, revision })
    const meta = JSON.parse(await decryptValue(payload, key, aad))
    return {
      ...entry,
      user_id: uid,
      metadataVerified: true,
      meta,
      ...describeItem({ ...meta, title: meta.title || entry.title || "Encrypted entry" })
    }
  }

  const meta = JSON.parse(await decryptValue(payload, key, legacyMetadataAad()))
  return {
    ...entry,
    metadataVerified: true,
    meta,
    ...describeItem({ ...meta, title: meta.title || entry.title || "Encrypted entry" })
  }
}

export async function openSecrets(entry, key, userId = null) {
  const rowVersion = detectRowEnvelopeVersion(entry)
  if (rowVersion.mixed) {
    throw new Error("Mixed v2/v3 envelope versions across Nerve entry columns.")
  }
  if (hasClientEncryptedSecret(entry) && !isClientPayload(parseEnvelope(entry?.encrypted_metadata))) {
    throw new Error("Missing or invalid encrypted_metadata for encrypted Nerve entry.")
  }

  const publicId = entry?.public_id || entry?.rid || ""
  const uid = normalizeUserId(userId ?? entry?.user_id ?? entry?.uid)
  const revision = Number(entry?.revision) || 1

  const decryptField = async (rawPayload, field, legacyAad) => {
    const payload = parseEnvelope(rawPayload)
    if (!isClientPayload(payload)) return null

    const version = Number(payload.version) || 2
    if (version >= 3) {
      if (!publicId || !uid) {
        throw new Error(`Missing row-bound AAD context (public_id or user_id) for v3 ${field}.`)
      }
      const aad = nerveRowBoundAad({ field, rid: publicId, uid, revision })
      return decryptValue(payload, key, aad)
    }

    return decryptValue(payload, key, legacyAad)
  }

  const passVal = await decryptField(
    entry?.encrypted_password,
    "encrypted_password",
    legacyEntryAad(entry, "password")
  )
  const password = passVal !== null ? passVal : ""

  const notesVal = await decryptField(
    entry?.encrypted_notes,
    "encrypted_notes",
    legacyEntryAad(entry, "notes")
  )
  const notes = notesVal !== null ? notesVal : ""

  const rawExtras = await decryptField(
    entry?.encrypted_extras,
    "encrypted_extras",
    legacyExtrasAad()
  )
  let extras = {}
  if (rawExtras) {
    extras = JSON.parse(rawExtras) || {}
    if (typeof extras !== "object" || Array.isArray(extras)) extras = {}
  }

  const rawPasskeys = await decryptField(
    entry?.encrypted_passkeys,
    "encrypted_passkeys",
    passkeyAssociatedData()
  )
  let passkeys = []
  if (rawPasskeys) {
    passkeys = JSON.parse(rawPasskeys) || []
    if (!Array.isArray(passkeys)) passkeys = []
  }

  return { password, notes, extras, passkeys }
}

// From the local copy when it has the item (it is synced whenever the popup
// opens or saves), else from the server.
export async function loadItem(settings, key, entryId) {
  const raw = (await cachedEntry(settings, entryId)) || (await getEntry(settings, entryId)).entry
  const uid = await resolveUserId(settings, raw?.user_id ?? raw?.uid)
  const entry = await openMetadata(raw, key, uid)
  return { entry, meta: entry.meta, ...(await openSecrets(entry, key, uid)) }
}

// Ciphertext for an item. Binds all 5 columns to canonical row-bound AAD and
// pads to uniform size tiers (Tier 1: 4 KiB, Tier 2: 16 KiB).
export async function sealItem(
  key,
  {
    metadata,
    password = "",
    notes = "",
    extras = {},
    passkeys = [],
    public_id,
    revision = 1,
    user_id,
    userId,
    uid,
    settings = null
  }
) {
  const finalPublicId = public_id || metadata?.public_id || crypto.randomUUID()
  const finalRev = Number(revision) || 1
  const finalUid = await resolveUserId(
    settings,
    user_id ?? userId ?? uid ?? metadata?.user_id ?? metadata?.uid
  )

  if (!finalUid) {
    throw new Error("Cannot seal v3 Nerve item without a valid user_id (uid).")
  }

  const safeNotes = notes ? String(notes) : ""
  const safePasskeys = Array.isArray(passkeys) ? passkeys : []
  const safeExtras = extras && typeof extras === "object" && !Array.isArray(extras) ? extras : {}

  const cleanMetadata = { ...(metadata || {}) }
  delete cleanMetadata.user_id
  delete cleanMetadata.uid
  cleanMetadata.has_passkey = safePasskeys.length > 0

  const metaAad = nerveRowBoundAad({ field: "encrypted_metadata", rid: finalPublicId, uid: finalUid, revision: finalRev })
  const passAad = nerveRowBoundAad({ field: "encrypted_password", rid: finalPublicId, uid: finalUid, revision: finalRev })
  const notesAad = nerveRowBoundAad({ field: "encrypted_notes", rid: finalPublicId, uid: finalUid, revision: finalRev })
  const passkeysAad = nerveRowBoundAad({ field: "encrypted_passkeys", rid: finalPublicId, uid: finalUid, revision: finalRev })
  const extrasAad = nerveRowBoundAad({ field: "encrypted_extras", rid: finalPublicId, uid: finalUid, revision: finalRev })

  return {
    public_id: finalPublicId,
    revision: finalRev,
    title: "Encrypted entry",
    login_username: "",
    website: "",
    encrypted_metadata: await encryptValue(JSON.stringify(cleanMetadata), key, metaAad, TIER1_FLOOR),
    encrypted_password: await encryptValue(password, key, passAad, TIER1_FLOOR),
    encrypted_notes: await encryptValue(safeNotes, key, notesAad, TIER2_FLOOR),
    encrypted_passkeys: await encryptValue(JSON.stringify(safePasskeys), key, passkeysAad, TIER2_FLOOR),
    encrypted_extras: await encryptValue(JSON.stringify(safeExtras), key, extrasAad, TIER2_FLOOR)
  }
}

// Saves an item; with `previous` (an opened item) it is an update.
export async function saveItem(settings, key, item, previous = null) {
  const { metadata, extras } = mergeForSave(previous, item)
  const prevEntry = previous?.entry || previous
  const finalPublicId = prevEntry?.public_id || prevEntry?.rid || crypto.randomUUID()
  const prevRev = prevEntry?.revision ? Number(prevEntry.revision) : 1
  const finalRev = prevEntry ? prevRev + 1 : 1
  const userId = await resolveUserId(
    settings,
    item.user_id ?? item.userId ?? item.uid ?? prevEntry?.user_id ?? prevEntry?.uid
  )

  const existingPasskeys = Array.isArray(previous?.passkeys)
    ? previous.passkeys
    : Array.isArray(prevEntry?.passkeys)
      ? prevEntry.passkeys
      : []

  const sealed = await sealItem(key, {
    metadata,
    password: item.password || "",
    notes: item.notes !== undefined ? item.notes : (previous?.notes || ""),
    extras,
    passkeys: item.passkeys !== undefined ? item.passkeys : existingPasskeys,
    public_id: finalPublicId,
    revision: finalRev,
    user_id: userId,
    settings
  })

  const targetId = prevEntry?.id ?? prevEntry?.public_id
  return targetId
    ? updateEntry(settings, targetId, { ...sealed, expected_revision: prevRev })
    : createEntry(settings, sealed)
}

export async function deriveEngramKey(mdkBytes) {
  return deriveFeatureKey(mdkBytes, "engram")
}

export async function deriveSomaKey(mdkBytes) {
  return deriveFeatureKey(mdkBytes, "soma")
}

export async function sealEngramClip(engramKey, clipAttrs, { userId = null, rid = null, field = "content" } = {}) {
  const json = typeof clipAttrs === "string" ? clipAttrs : JSON.stringify(clipAttrs)
  const hasUid = userId != null && String(userId) !== ""
  const hasRid = rid != null && String(rid) !== ""
  const aad =
    hasUid && hasRid
      ? {
          field: String(field || "content"),
          purpose: "engram",
          rid: String(rid),
          uid: /^\d+$/.test(String(userId)) ? Number(userId) : String(userId),
          v: 3
        }
      : hasUid
        ? { field: String(field || "content"), purpose: "elektrine-engram-source", uid: String(userId) }
        : ENGRAM_SOURCE_AAD
  const envelope = await encryptValue(json, engramKey, aad, DEFAULT_PADDING_FLOOR)
  return {
    ...envelope,
    label: "engram",
    ...(hasUid && hasRid ? { aad_bound: true, rid: String(rid) } : {})
  }
}

export async function openEngramProject(engramKey, rawEnvelope, { userId = null, projectId = null } = {}) {
  const envelope = parseEnvelope(rawEnvelope)
  if (!envelope || !isClientPayload(envelope)) return null
  const candidates = []
  if (userId != null && String(userId) !== "" && projectId) {
    candidates.push({
      field: "project",
      purpose: "engram",
      rid: String(projectId),
      uid: /^\d+$/.test(String(userId)) ? Number(userId) : String(userId),
      v: 3
    })
  }
  candidates.push({ purpose: "elektrine-engram-project" })
  for (const aad of candidates) {
    try {
      const pt = await decryptValue(envelope, engramKey, aad)
      return JSON.parse(pt)
    } catch (_err) {
      // try next AAD
    }
  }
  return null
}

function encodeUint32BE(value) {
  const buf = new Uint8Array(4)
  new DataView(buf.buffer).setUint32(0, value >>> 0, false)
  return buf
}

async function resolveCryptoKeyOrImport(value) {
  if (value && typeof value.algorithm === "object") return value
  if (value instanceof Uint8Array && value.byteLength === 32) {
    return importFeatureKey(value)
  }
  return null
}

export async function encryptEngramFileUpload(
  keyMaterial,
  fileBytes,
  {
    filename = "engram-file",
    contentType = "application/octet-stream",
    url = "",
    tags = [],
    userId = null
  } = {}
) {
  const rawBytes = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes)
  let engramKey
  let somaKey
  if (keyMaterial instanceof Uint8Array) {
    ;[engramKey, somaKey] = await Promise.all([
      deriveEngramKey(keyMaterial),
      deriveSomaKey(keyMaterial)
    ])
  } else if (keyMaterial && typeof keyMaterial === "object") {
    ;[engramKey, somaKey] = await Promise.all([
      resolveCryptoKeyOrImport(keyMaterial.engramKey),
      resolveCryptoKeyOrImport(keyMaterial.somaKey)
    ])
  }
  if (!engramKey || !somaKey) {
    throw new Error("Unlock Nerve with Engram and Soma keys before saving files to Engram.")
  }

  const fileId = crypto.randomUUID()
  const somaMetaEnvelope = await encryptValue(
    JSON.stringify({
      filename,
      content_type: contentType || "application/octet-stream",
      file_id: fileId
    }),
    somaKey,
    SOMA_META_AAD,
    DEFAULT_PADDING_FLOOR
  )
  const somaMeta = { ...somaMetaEnvelope, label: "soma" }
  const somaMetaBytes = new TextEncoder().encode(JSON.stringify(somaMeta))
  const paddedFile = padBlobBytes(rawBytes, DEFAULT_PADDING_FLOOR)
  const somaEncrypted = await encryptBytes(paddedFile, somaKey, {
    file_id: fileId,
    purpose: "elektrine-soma-file"
  })
  const somaBlob = concatBytes([
    SOMA_MAGIC,
    encodeUint32BE(somaMetaBytes.byteLength),
    somaMetaBytes,
    somaEncrypted.iv,
    somaEncrypted.ciphertext
  ])

  const textBody = TEXT_EXTENSIONS.test(filename)
    ? new TextDecoder().decode(rawBytes).slice(0, 200_000)
    : ""
  const noteAttrs = {
    v: 1,
    title: filename,
    body: textBody,
    filename,
    content_type: contentType || "application/octet-stream",
    ...(url ? { url } : {}),
    ...(Array.isArray(tags) && tags.length > 0 ? { tags } : {})
  }
  const payload = await sealEngramClip(engramKey, noteAttrs, userId ? { userId } : {})
  const headerBytes = new TextEncoder().encode(JSON.stringify({ payload }))
  const packedBytes = concatBytes([
    ENGRAM_MAGIC,
    encodeUint32BE(headerBytes.byteLength),
    headerBytes,
    somaBlob
  ])

  return {
    bytes: packedBytes,
    transportName: `enc-${crypto.randomUUID()}.bin`,
    payload
  }
}
