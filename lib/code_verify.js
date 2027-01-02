import { base64ToBytes, bytesToBase64 } from "./crypto.js"
import {
  PUBLIC_KEY_LEN as ML_DSA_65_PUBLIC_KEY_LEN,
  SIGNATURE_LEN as ML_DSA_65_SIGNATURE_LEN,
  verify as verifyMlDsa65
} from "./ml_dsa65.js"
import {
  KT_LOG_PUBLIC_KEY,
  KT_ORIGIN,
  KT_WITNESSES,
  KT_WITNESS_QUORUM,
  RELEASE_PQ_PUBLIC_KEYS,
  RELEASE_PUBLIC_KEYS,
  getPinnedBuildManifest,
  getPinnedKtLogState,
  pinnedTrustForOrigin,
  savePinnedBuildManifest,
  savePinnedKtLogState
} from "./release_key.js"

export const MANIFEST_FORMAT = "elektrine-frontend-manifest-v1"
export const PQ_SIGNATURE_ALGORITHM = "ml-dsa-65"
export const FRONTEND_MANIFEST_KT_ADDRESS = "_frontend-manifest@elektrine.internal"
export const KIND_MANIFEST = 4

const ENDORSE_LABEL = "elektrine-kt-endorse-v1"
const MAX_WITNESS_FUTURE_DRIFT_SEC = 86_400
const MAX_WITNESS_PAST_AGE_SEC = 72 * 3600
const encoder = new TextEncoder()

function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

function equalBytes(left, right) {
  if (!left || !right || left.length !== right.length) return false
  let diff = 0
  for (let i = 0; i < left.length; i += 1) diff |= left[i] ^ right[i]
  return diff === 0
}

function decodeStrictBase64(value) {
  if (typeof value !== "string") throw new Error("invalid-base64")
  const trimmed = value.trim()
  if (trimmed === "" || trimmed.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    throw new Error("invalid-base64")
  }
  return base64ToBytes(trimmed)
}

async function sha256(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const buf = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    buf.set(part, offset)
    offset += part.length
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf))
}

const leafHash = (leaf) => sha256(new Uint8Array([0]), leaf)
const nodeHash = (left, right) => sha256(new Uint8Array([1]), left, right)

function addressHash(address) {
  return sha256(encoder.encode(`elektrine-kt:${String(address).trim().toLowerCase()}`))
}

function parseManifestLeaf(leaf) {
  if (!(leaf instanceof Uint8Array) || leaf.length !== 1 + 32 + 1 + 1 + 32 + 8 || leaf[0] !== 1) {
    return null
  }
  if (leaf[33] !== KIND_MANIFEST || leaf[34] !== 32) return null
  const timestampMsBig = new DataView(leaf.buffer, leaf.byteOffset + 67, 8).getBigUint64(0, false)
  return {
    addressHash: leaf.slice(1, 33),
    fingerprint: `manifest:${hex(leaf.slice(35, 67))}`,
    timestampMs: Number(timestampMsBig)
  }
}

async function rootFromPath(hash, position, size, path) {
  if (
    !Number.isSafeInteger(position) ||
    !Number.isSafeInteger(size) ||
    position < 0 ||
    position >= size ||
    !Array.isArray(path)
  ) {
    return null
  }
  let fn = BigInt(position)
  let sn = BigInt(size - 1)
  let root = hash

  for (const sibling of path) {
    if (!(sibling instanceof Uint8Array) || sibling.length !== 32) return null
    if (sn === 0n) return null
    if ((fn & 1n) === 1n || fn === sn) {
      root = await nodeHash(sibling, root)
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n
        sn >>= 1n
      }
    } else {
      root = await nodeHash(root, sibling)
    }
    fn >>= 1n
    sn >>= 1n
  }

  return sn === 0n ? root : null
}

/**
 * Verifies an RFC 6962 / RFC 9162 Merkle inclusion proof for a `KIND_MANIFEST`
 * leaf (`manifest:<sha256>`) against a verified KT tree head.
 */
export async function verifyKtManifestInclusionProof({
  proof,
  head,
  address,
  fingerprint,
  expectedPosition = null
}) {
  if (
    !proof ||
    !head ||
    typeof address !== "string" ||
    !address ||
    typeof fingerprint !== "string" ||
    !fingerprint
  ) {
    return { ok: false, reason: "missing_inputs" }
  }
  if (!proof.leaf || !Array.isArray(proof.path) || !Number.isSafeInteger(proof.position)) {
    return { ok: false, reason: "malformed_proof" }
  }
  if (expectedPosition !== null && proof.position !== Number(expectedPosition)) {
    return { ok: false, reason: "position_mismatch" }
  }
  const treeSize = Number(head.size)
  if (!Number.isSafeInteger(treeSize) || treeSize <= 0 || proof.position < 0 || proof.position >= treeSize) {
    return { ok: false, reason: "invalid_tree_size" }
  }

  let leafBytes
  let siblingHashes
  let headRootBytes
  try {
    leafBytes = decodeStrictBase64(proof.leaf)
    siblingHashes = proof.path.map(decodeStrictBase64)
    headRootBytes = decodeStrictBase64(head.root)
  } catch (_err) {
    return { ok: false, reason: "invalid_base64" }
  }
  if (headRootBytes.length !== 32) {
    return { ok: false, reason: "invalid_head_root" }
  }

  const parsedLeaf = parseManifestLeaf(leafBytes)
  const expectedFp = fingerprint.trim().toLowerCase()
  if (!parsedLeaf || parsedLeaf.fingerprint !== expectedFp) {
    return { ok: false, reason: "fingerprint_mismatch" }
  }

  const expectedAddrHash = await addressHash(address)
  if (!equalBytes(parsedLeaf.addressHash, expectedAddrHash)) {
    return { ok: false, reason: "address_mismatch" }
  }

  const computedRoot = await rootFromPath(await leafHash(leafBytes), proof.position, treeSize, siblingHashes)
  if (!computedRoot || !equalBytes(computedRoot, headRootBytes)) {
    return { ok: false, reason: "root_mismatch" }
  }

  return { ok: true, position: proof.position, timestampMs: parsedLeaf.timestampMs }
}

/**
 * Verifies an RFC 6962 / RFC 9162 Merkle consistency proof between `oldSize`
 * (`oldRootB64`) and `newSize` (`newRootB64`).
 */
export async function verifyConsistencyProof(
  oldSize,
  newSize,
  oldRootB64,
  newRootB64,
  proofB64List
) {
  if (!Number.isSafeInteger(oldSize) || !Number.isSafeInteger(newSize)) return false
  if (oldSize < 0 || oldSize > newSize) return false
  if (!Array.isArray(proofB64List)) return false

  let oldRoot
  let newRoot
  let proof
  try {
    oldRoot = decodeStrictBase64(oldRootB64)
    newRoot = decodeStrictBase64(newRootB64)
    proof = proofB64List.map(decodeStrictBase64)
  } catch (_err) {
    return false
  }
  if (oldRoot.length !== 32 || newRoot.length !== 32) return false
  if (proof.some((node) => node.length !== 32)) return false

  if (oldSize === 0) {
    const emptyRoot = await sha256(new Uint8Array(0))
    if (newSize === 0) {
      return proof.length === 0 && equalBytes(oldRoot, emptyRoot) && equalBytes(newRoot, emptyRoot)
    }
    return proof.length === 0 && equalBytes(oldRoot, emptyRoot)
  }

  if (oldSize === newSize) {
    return proof.length === 0 && equalBytes(oldRoot, newRoot)
  }

  if (proof.length === 0) return false

  const oldBig = BigInt(oldSize)
  const path = (oldBig & (oldBig - 1n)) === 0n ? [oldRoot, ...proof] : proof

  let fn = BigInt(oldSize - 1)
  let sn = BigInt(newSize - 1)
  while ((fn & 1n) === 1n) {
    fn >>= 1n
    sn >>= 1n
  }

  let fr = path[0]
  let sr = path[0]

  for (let i = 1; i < path.length; i += 1) {
    const c = path[i]
    if (sn === 0n) return false
    if ((fn & 1n) === 1n || fn === sn) {
      fr = await nodeHash(c, fr)
      sr = await nodeHash(c, sr)
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n
        sn >>= 1n
      }
    } else {
      sr = await nodeHash(sr, c)
    }
    fn >>= 1n
    sn >>= 1n
  }

  return sn === 0n && equalBytes(fr, oldRoot) && equalBytes(sr, newRoot)
}

function sortedAssetsObject(assets) {
  const src = assets && typeof assets === "object" && !Array.isArray(assets) ? assets : {}
  return Object.keys(src)
    .sort()
    .reduce((acc, key) => {
      acc[key] = src[key]
      return acc
    }, {})
}

export function canonicalManifestJson(manifest) {
  const algorithm = typeof manifest?.algorithm === "string" && manifest.algorithm ? manifest.algorithm : "sha384"
  const assets = sortedAssetsObject(manifest?.assets)
  return JSON.stringify({
    format: MANIFEST_FORMAT,
    algorithm,
    assets
  })
}

export async function computeManifestFingerprint(manifest) {
  const digest = await sha256(encoder.encode(canonicalManifestJson(manifest)))
  return `manifest:${hex(digest)}`
}

async function allowedManifestFingerprints(manifest, rawSignedManifest = null) {
  const algorithm = typeof manifest?.algorithm === "string" && manifest.algorithm ? manifest.algorithm : "sha384"
  const assets = sortedAssetsObject(manifest?.assets)
  const expectedCanonical = canonicalManifestJson(manifest)
  const expectedFormat = manifest?.format || MANIFEST_FORMAT
  const candidates = [
    JSON.stringify({ format: MANIFEST_FORMAT, algorithm, assets }),
    JSON.stringify({ algorithm, assets, format: MANIFEST_FORMAT })
  ]
  if (typeof rawSignedManifest === "string" && rawSignedManifest.trim() !== "") {
    try {
      const parsedRaw = JSON.parse(rawSignedManifest)
      if (
        parsedRaw &&
        typeof parsedRaw === "object" &&
        !Array.isArray(parsedRaw) &&
        (parsedRaw.format === undefined || parsedRaw.format === expectedFormat) &&
        canonicalManifestJson(parsedRaw) === expectedCanonical
      ) {
        candidates.push(rawSignedManifest)
      }
    } catch (_err) {
      // Do not include malformed or mismatched rawSignedManifest.
    }
  }
  const fingerprints = []
  for (const jsonStr of candidates) {
    const fp = `manifest:${hex(await sha256(encoder.encode(jsonStr)))}`
    if (!fingerprints.includes(fp)) fingerprints.push(fp)
  }
  return fingerprints
}

async function c2spKeyId(name, pubKeyBytes, typeByte = 0x04) {
  const nameBytes = encoder.encode(name)
  const digest = await sha256(nameBytes, new Uint8Array([0x0a, typeByte & 0xff]), pubKeyBytes)
  return digest.slice(0, 4)
}

export function parseC2spCheckpoint(noteText) {
  if (typeof noteText !== "string") return null
  const sepIndex = noteText.indexOf("\n\n")
  if (sepIndex <= 0) return null

  const bodyPart = noteText.slice(0, sepIndex)
  const body = `${bodyPart}\n`
  const lines = bodyPart.split("\n")
  if (lines.length < 3) return null

  const [origin, sizeLine, rootHash] = lines
  if (!origin || !/^\d+$/.test(sizeLine)) return null
  const treeSize = Number(sizeLine)
  if (!Number.isSafeInteger(treeSize) || treeSize < 0) return null

  let rootBytes
  try {
    rootBytes = decodeStrictBase64(rootHash)
  } catch (_err) {
    return null
  }
  if (rootBytes.length !== 32) return null

  const signatures = []
  for (const rawLine of noteText.slice(sepIndex + 2).split("\n")) {
    const line = rawLine.trim()
    if (!line) continue
    const match = /^(?:\u2014|--)\s+(\S+)\s+(\S+)$/u.exec(line)
    if (!match) continue
    const [, name, rawB64] = match
    let decoded
    try {
      decoded = decodeStrictBase64(rawB64)
    } catch (_err) {
      continue
    }
    if (decoded.length === 68) {
      signatures.push({
        name,
        keyId: decoded.slice(0, 4),
        timestamp: null,
        timestampBigInt: null,
        signature: decoded.slice(4, 68)
      })
    } else if (decoded.length === 76) {
      const tsBig = new DataView(decoded.buffer, decoded.byteOffset + 4, 8).getBigUint64(0, false)
      signatures.push({
        name,
        keyId: decoded.slice(0, 4),
        timestamp: Number(tsBig),
        timestampBigInt: tsBig,
        signature: decoded.slice(12, 76)
      })
    }
  }

  return { body, origin, tree_size: treeSize, root_hash: rootHash, signatures }
}

export async function verifyCheckpointWitnesses(
  noteText,
  expectedOrigin,
  witnesses,
  quorum,
  nowSec = Math.floor(Date.now() / 1000),
  head = null
) {
  const parsed = parseC2spCheckpoint(noteText)
  if (!parsed) return false
  if (expectedOrigin && parsed.origin !== expectedOrigin) return false
  if (head) {
    if (head.size !== undefined && parsed.tree_size !== Number(head.size)) return false
    if (head.root !== undefined) {
      try {
        if (!equalBytes(decodeStrictBase64(parsed.root_hash), decodeStrictBase64(head.root))) {
          return false
        }
      } catch (_err) {
        return false
      }
    }
  }

  const requiredQuorum = Number(quorum || 0)
  if (!Number.isFinite(requiredQuorum) || requiredQuorum < 0) return false
  if (requiredQuorum === 0) return true
  if (!Array.isArray(witnesses) || witnesses.length === 0) return false

  const bodyBytes = encoder.encode(parsed.body)
  const verifiedNames = new Set()
  const verifiedKeys = new Set()

  for (const witness of witnesses) {
    const wName = witness?.name
    const wPub = witness?.public_key ?? witness?.publicKey
    if (!wName || typeof wPub !== "string" || verifiedNames.has(wName)) continue

    let pubBytes
    try {
      pubBytes = decodeStrictBase64(wPub)
    } catch (_err) {
      continue
    }
    if (pubBytes.length !== 32) continue

    const normPub = bytesToBase64(pubBytes)
    if (verifiedKeys.has(normPub)) continue

    const [kid04, kid01] = await Promise.all([
      c2spKeyId(wName, pubBytes, 0x04),
      c2spKeyId(wName, pubBytes, 0x01)
    ])
    const candidates = parsed.signatures.filter(
      (sig) => sig.name === wName && (equalBytes(sig.keyId, kid04) || equalBytes(sig.keyId, kid01))
    )
    if (candidates.length === 0) continue

    let cryptoKey
    try {
      cryptoKey = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"])
    } catch (_err) {
      continue
    }

    for (const sig of candidates) {
      let ok = false
      if (sig.timestamp !== null && sig.timestampBigInt !== null) {
        if (
          sig.timestamp > nowSec + MAX_WITNESS_FUTURE_DRIFT_SEC ||
          sig.timestamp < nowSec - MAX_WITNESS_PAST_AGE_SEC
        ) {
          continue
        }
        const c2spMsg = encoder.encode(`cosignature/v1\ntime ${sig.timestampBigInt.toString()}\n${parsed.body}`)
        ok = await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, sig.signature, c2spMsg)
        if (!ok) {
          const compactMsg = new Uint8Array(bodyBytes.length + 8)
          compactMsg.set(bodyBytes, 0)
          new DataView(compactMsg.buffer).setBigUint64(bodyBytes.length, sig.timestampBigInt, false)
          ok = await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, sig.signature, compactMsg)
        }
      } else {
        // Reject timestamp-less witness cosignatures so stale checkpoints cannot be replayed indefinitely.
        continue
      }

      if (ok) {
        verifiedNames.add(wName)
        verifiedKeys.add(normPub)
        break
      }
    }
  }

  return verifiedNames.size >= requiredQuorum
}

async function verifyHeadSignature(head) {
  try {
    if (!Number.isSafeInteger(head?.size) || head.size < 0) return false
    if (!Number.isSafeInteger(head?.timestamp)) return false
    const pubBytes = decodeStrictBase64(head.public_key)
    const rootBytes = decodeStrictBase64(head.root)
    const sigBytes = decodeStrictBase64(head.signature)
    if (pubBytes.length !== 32 || rootBytes.length !== 32 || sigBytes.length !== 64) return false

    const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"])
    const message = new Uint8Array(20 + 8 + rootBytes.length + 8)
    const view = new DataView(message.buffer)
    message.set(encoder.encode("elektrine-kt-head-v1"), 0)
    view.setBigUint64(20, BigInt(head.size), false)
    message.set(rootBytes, 28)
    view.setBigUint64(28 + rootBytes.length, BigInt(head.timestamp), false)
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, message)
  } catch (_err) {
    return false
  }
}

async function endorsedByPinnedKey(head, pinnedKeyB64) {
  for (const endorsement of head?.endorsements || []) {
    if (endorsement?.old_key !== pinnedKeyB64) continue
    try {
      const key = await crypto.subtle.importKey("raw", decodeStrictBase64(pinnedKeyB64), { name: "Ed25519" }, false, [
        "verify"
      ])
      const label = encoder.encode(ENDORSE_LABEL)
      const newKey = decodeStrictBase64(head.public_key)
      const message = new Uint8Array(label.length + newKey.length)
      message.set(label, 0)
      message.set(newKey, label.length)
      if (await crypto.subtle.verify({ name: "Ed25519" }, key, decodeStrictBase64(endorsement.signature), message)) {
        return true
      }
    } catch (_err) {
    }
  }
  return false
}

async function signedBy(manifest, signature, publicKeys) {
  for (const publicKey of publicKeys) {
    try {
      const key = await crypto.subtle.importKey("raw", base64ToBytes(publicKey), { name: "Ed25519" }, false, ["verify"])
      if (await crypto.subtle.verify({ name: "Ed25519" }, key, base64ToBytes(signature), encoder.encode(manifest))) {
        return true
      }
    } catch (_error) {
    }
  }
  return false
}

function pqSignedBy(manifest, signature, pqPublicKeys) {
  let sigBytes
  try {
    sigBytes = decodeStrictBase64(signature)
  } catch (_error) {
    return false
  }
  if (sigBytes.length !== ML_DSA_65_SIGNATURE_LEN) return false

  const messageBytes = encoder.encode(manifest)
  for (const publicKey of pqPublicKeys) {
    try {
      const pubBytes = decodeStrictBase64(publicKey)
      if (pubBytes.length !== ML_DSA_65_PUBLIC_KEY_LEN) continue
      if (verifyMlDsa65(sigBytes, messageBytes, pubBytes)) {
        return true
      }
    } catch (_error) {
    }
  }
  return false
}

function extractConsistencyProofList(rawConsistency, oldSize, newSize) {
  if (Array.isArray(rawConsistency)) return rawConsistency
  if (!rawConsistency || typeof rawConsistency !== "object") return null

  const fromSize = rawConsistency.old_size ?? rawConsistency.from ?? rawConsistency.first
  const toSize = rawConsistency.new_size ?? rawConsistency.to ?? rawConsistency.second
  if (fromSize !== undefined && Number(fromSize) !== oldSize) return null
  if (toSize !== undefined && Number(toSize) !== newSize) return null

  const candidate = rawConsistency.proof ?? rawConsistency.consistency ?? rawConsistency.path
  return Array.isArray(candidate) ? candidate : null
}

async function checkTreeConsistency(origin, build, tofuState, head, fetchImpl, requireConsistency = true) {
  const oldSize = Number(tofuState.size)
  const newSize = Number(head.size)
  if (oldSize <= 0 || newSize <= oldSize) return { ok: true }

  let proofList = null
  let consistencyProvided = false

  if (build?.kt?.consistency !== undefined && build?.kt?.consistency !== null) {
    proofList = extractConsistencyProofList(build.kt.consistency, oldSize, newSize)
    if (proofList !== null) {
      consistencyProvided = true
    } else if (Array.isArray(build.kt.consistency) || build.kt.consistency.old_size === undefined) {
      return {
        ok: false,
        status: "invalid",
        problem: "The bundled Key Transparency consistency proof is malformed."
      }
    }
  }

  if (!consistencyProvided) {
    try {
      const params = new URLSearchParams({
        old_size: String(oldSize),
        new_size: String(newSize)
      })
      const res = await fetchImpl(`${origin}/api/kt/consistency?${params}`, { cache: "no-store" })
      if (res && res.ok !== false) {
        consistencyProvided = true
        const body = await res.json()
        proofList = extractConsistencyProofList(body, oldSize, newSize)
      } else if (res && res.status !== 404) {
        consistencyProvided = true
        proofList = null
      }
    } catch (_err) {
      if (requireConsistency) {
        return {
          ok: false,
          status: "invalid",
          problem: "The Key Transparency consistency proof could not be fetched."
        }
      }
    }
  }

  if (!consistencyProvided && !requireConsistency) {
    return { ok: true }
  }

  if (!Array.isArray(proofList)) {
    return {
      ok: false,
      status: "invalid",
      problem: "The Key Transparency consistency proof is missing or malformed."
    }
  }

  const valid = await verifyConsistencyProof(oldSize, newSize, tofuState.root, head.root, proofList)
  if (!valid) {
    return {
      ok: false,
      status: "invalid",
      problem: "The Key Transparency log failed Merkle consistency verification."
    }
  }

  return { ok: true }
}

async function verifyManifestKtInclusion(
  origin,
  build,
  manifest,
  options = {},
  existingTofu = undefined,
  existingPinnedManifest = null
) {
  const {
    fetchImpl = fetch,
    ktLogPublicKey = KT_LOG_PUBLIC_KEY,
    ktOrigin = KT_ORIGIN,
    witnesses: configuredWitnesses = KT_WITNESSES,
    witnessQuorum: configuredQuorum = KT_WITNESS_QUORUM,
    nowSec = Math.floor(Date.now() / 1000),
    ktStore = null,
    requireConsistency = true
  } = options

  const tofuState =
    existingTofu !== undefined ? existingTofu : await getPinnedKtLogState(origin, ktStore)
  const hasPinnedTofu = Boolean(tofuState && Number(tofuState.size) > 0)

  if (hasPinnedTofu && !build?.kt) {
    return {
      ok: false,
      status: "invalid",
      problem: "The server previously committed manifests to Key Transparency, but omitted build.kt."
    }
  }

  let head = build?.kt?.head || null
  if (!head) {
    try {
      const res = await fetchImpl(`${origin}/api/kt/head`, { cache: "no-store" })
      if (res?.ok === false) {
        return {
          ok: false,
          status: hasPinnedTofu ? "invalid" : "failed",
          problem: "The Key Transparency log head could not be fetched."
        }
      }
      head = await res.json()
    } catch (_err) {
      return {
        ok: false,
        status: hasPinnedTofu ? "invalid" : "failed",
        problem: "The Key Transparency log head could not be fetched."
      }
    }
  }

  if (!head || !(await verifyHeadSignature(head))) {
    return {
      ok: false,
      status: hasPinnedTofu ? "invalid" : "failed",
      problem: "The Key Transparency log head signature is invalid."
    }
  }

  const pinnedKey = ktLogPublicKey || tofuState?.log_key || null
  if (pinnedKey && head.public_key !== pinnedKey && !(await endorsedByPinnedKey(head, pinnedKey))) {
    return {
      ok: false,
      status: "failed",
      problem: "The Key Transparency log key changed without endorsement from the pinned key."
    }
  }

  if (hasPinnedTofu) {
    if (head.size < tofuState.size) {
      return {
        ok: false,
        status: "invalid",
        problem: "The Key Transparency log shrank below the previously observed size."
      }
    }
    if (head.size === tofuState.size && tofuState.root && head.root !== tofuState.root) {
      return {
        ok: false,
        status: "invalid",
        problem: "The Key Transparency log presented a conflicting root at the same size."
      }
    }
  }

  const hasPinnedWitnesses = Array.isArray(configuredWitnesses) && configuredWitnesses.length > 0
  const tofuWitnesses =
    !hasPinnedWitnesses && Array.isArray(tofuState?.witnesses) && tofuState.witnesses.length > 0
      ? tofuState.witnesses
      : null
  const effectiveWitnesses = hasPinnedWitnesses
    ? configuredWitnesses
    : tofuWitnesses
      ? tofuWitnesses
      : Array.isArray(head.witnesses)
        ? head.witnesses
        : []

  const pinnedQuorum = Number(configuredQuorum || 0)
  const serverQuorum = Number(head.witness_quorum || 0)
  const effectiveQuorum =
    pinnedQuorum > 0
      ? Math.max(
          pinnedQuorum,
          hasPinnedWitnesses ? Math.min(serverQuorum, configuredWitnesses.length) : serverQuorum
        )
      : Math.max(0, serverQuorum)

  const minQuorum = Number(tofuState?.minQuorum || 0)
  if (hasPinnedTofu && effectiveQuorum < minQuorum) {
    return {
      ok: false,
      status: "invalid",
      problem: `The Key Transparency witness quorum (${effectiveQuorum}) dropped below the pinned minimum (${minQuorum}).`
    }
  }

  if (effectiveQuorum > 0) {
    let checkpointText = build?.kt?.checkpoint || head.checkpoint || null
    if (!checkpointText) {
      try {
        const cpRes = await fetchImpl(`${origin}/api/kt/checkpoint`, { cache: "no-store" })
        if (cpRes?.ok === false) {
          return {
            ok: false,
            status: hasPinnedTofu ? "invalid" : "failed",
            problem: "The Key Transparency checkpoint could not be fetched."
          }
        }
        checkpointText = typeof cpRes.text === "function" ? await cpRes.text() : await cpRes.json()
      } catch (_err) {
        return {
          ok: false,
          status: hasPinnedTofu ? "invalid" : "failed",
          problem: "The Key Transparency checkpoint could not be fetched."
        }
      }
    }

    const expectedOrigin = ktOrigin || head.origin || null
    const witnessOk = await verifyCheckpointWitnesses(
      checkpointText,
      expectedOrigin,
      effectiveWitnesses,
      effectiveQuorum,
      nowSec,
      head
    )
    if (!witnessOk) {
      return {
        ok: false,
        status: "failed",
        problem: "The Key Transparency checkpoint failed witness cosignature quorum."
      }
    }
  }

  if (hasPinnedTofu && head.size > tofuState.size) {
    const consistency = await checkTreeConsistency(
      origin,
      build,
      tofuState,
      head,
      fetchImpl,
      requireConsistency
    )
    if (!consistency.ok) {
      return consistency
    }
  }

  const validFingerprints = await allowedManifestFingerprints(manifest, build?.signed?.manifest || null)
  const claimedFp = typeof build?.kt?.fingerprint === "string" ? build.kt.fingerprint.trim().toLowerCase() : null
  if (claimedFp && !validFingerprints.includes(claimedFp)) {
    return {
      ok: false,
      status: "failed",
      problem: "The Key Transparency manifest fingerprint does not match the build assets."
    }
  }

  const candidatesToQuery = claimedFp ? [claimedFp] : validFingerprints
  const expectedAddrHash = await addressHash(FRONTEND_MANIFEST_KT_ADDRESS)

  let verifiedInclusion = false
  let verifiedPosition = null
  let verifiedTimestampMs = null
  for (const fp of candidatesToQuery) {
    let proof = null
    if (build?.kt?.proof && (!build.kt.fingerprint || build.kt.fingerprint.trim().toLowerCase() === fp)) {
      proof = build.kt.proof
    } else {
      try {
        const params = new URLSearchParams({
          address: FRONTEND_MANIFEST_KT_ADDRESS,
          fingerprint: fp,
          size: String(head.size)
        })
        const proofRes = await fetchImpl(`${origin}/api/kt/proof?${params}`, { cache: "no-store" })
        if (proofRes?.ok !== false) {
          proof = await proofRes.json()
        }
      } catch (_err) {
        proof = null
      }
    }

    if (!proof?.leaf || !Array.isArray(proof.path) || typeof proof.position !== "number") continue

    let leafBytes
    let siblingHashes
    let headRootBytes
    try {
      leafBytes = decodeStrictBase64(proof.leaf)
      siblingHashes = proof.path.map(decodeStrictBase64)
      headRootBytes = decodeStrictBase64(head.root)
    } catch (_err) {
      continue
    }

    const parsedLeaf = parseManifestLeaf(leafBytes)
    if (!parsedLeaf || parsedLeaf.fingerprint !== fp) continue
    if (!equalBytes(parsedLeaf.addressHash, expectedAddrHash)) continue

    const computedRoot = await rootFromPath(await leafHash(leafBytes), proof.position, head.size, siblingHashes)
    if (computedRoot && equalBytes(computedRoot, headRootBytes)) {
      verifiedInclusion = true
      verifiedPosition = proof.position
      verifiedTimestampMs = parsedLeaf.timestampMs
      break
    }
  }

  if (!verifiedInclusion) {
    return {
      ok: false,
      status: "failed",
      problem: "The frontend build manifest is not committed in the Key Transparency log."
    }
  }

  const pinnedMaxPosCandidates = [
    tofuState?.maxManifestPosition,
    existingPinnedManifest?.maxManifestPosition
  ].filter((v) => Number.isSafeInteger(v) && v >= 0)
  const pinnedMaxPos = pinnedMaxPosCandidates.length > 0 ? Math.max(...pinnedMaxPosCandidates) : null

  const pinnedMaxTsCandidates = [
    tofuState?.maxManifestTimestampMs,
    existingPinnedManifest?.maxManifestTimestampMs
  ].filter((v) => Number.isSafeInteger(v) && v >= 0)
  const pinnedMaxTs = pinnedMaxTsCandidates.length > 0 ? Math.max(...pinnedMaxTsCandidates) : null

  if (pinnedMaxPos !== null && verifiedPosition < pinnedMaxPos) {
    return {
      ok: false,
      status: "invalid",
      problem: "The frontend manifest Key Transparency position rolled back below the previously verified manifest."
    }
  }
  if (pinnedMaxTs !== null && verifiedTimestampMs < pinnedMaxTs) {
    return {
      ok: false,
      status: "invalid",
      problem: "The frontend manifest Key Transparency timestamp rolled back below the previously verified manifest."
    }
  }

  const nextMaxManifestPosition =
    pinnedMaxPos !== null ? Math.max(pinnedMaxPos, verifiedPosition) : verifiedPosition
  const nextMaxManifestTimestampMs =
    pinnedMaxTs !== null ? Math.max(pinnedMaxTs, verifiedTimestampMs) : verifiedTimestampMs

  const nextMinQuorum = Math.max(minQuorum, effectiveQuorum)
  await savePinnedKtLogState(
    origin,
    {
      log_key: head.public_key,
      size: head.size,
      root: head.root,
      minQuorum: nextMinQuorum,
      maxManifestPosition: nextMaxManifestPosition,
      maxManifestTimestampMs: nextMaxManifestTimestampMs,
      ...(effectiveWitnesses.length > 0 && !hasPinnedWitnesses
        ? { witnesses: effectiveWitnesses }
        : {})
    },
    ktStore
  )
  return {
    ok: true,
    maxManifestPosition: nextMaxManifestPosition,
    maxManifestTimestampMs: nextMaxManifestTimestampMs
  }
}

const MANIFEST_ENDPOINTS = ["/.well-known/elektrine-build.json", "/api/build-manifest"]

async function fetchBuildManifestJson(origin, fetchImpl) {
  let lastError = null
  for (const path of MANIFEST_ENDPOINTS) {
    try {
      const response = await fetchImpl(`${origin}${path}`, { cache: "no-store" })
      if (response && response.ok !== false) {
        return { ok: true, build: await response.json() }
      }
    } catch (error) {
      lastError = error
    }
  }
  return { ok: false, error: lastError }
}

function extractWasmAssets(assets) {
  const out = {}
  for (const [path, sri] of Object.entries(assets || {})) {
    if (path.startsWith("/wasm/") || path.endsWith(".wasm")) {
      out[path] = sri
    }
  }
  return out
}

export async function loadSignedManifest(origin, options = {}) {
  const defaults = pinnedTrustForOrigin(origin)
  const {
    fetchImpl = fetch,
    publicKeys = defaults.publicKeys,
    ktStore = null,
    manifestStore = null
  } = options
  const pqPublicKeys =
    options.pqPublicKeys !== undefined
      ? options.pqPublicKeys
      : options.publicKeys !== undefined
        ? []
        : defaults.pqPublicKeys

  const effectiveKtOptions = {
    ...options,
    ktLogPublicKey: options.ktLogPublicKey !== undefined ? options.ktLogPublicKey : defaults.ktLogPublicKey,
    ktOrigin: options.ktOrigin !== undefined ? options.ktOrigin : defaults.ktOrigin,
    witnesses: options.witnesses !== undefined ? options.witnesses : defaults.witnesses,
    witnessQuorum: options.witnessQuorum !== undefined ? options.witnessQuorum : defaults.witnessQuorum
  }

  const [tofuState, pinnedManifest] = await Promise.all([
    getPinnedKtLogState(origin, ktStore),
    getPinnedBuildManifest(origin, manifestStore)
  ])
  const hasPinnedTofu = Boolean(tofuState && Number(tofuState.size) > 0)
  const hasPinnedManifest = Boolean(pinnedManifest && typeof pinnedManifest.fingerprint === "string")
  const hasAnyPin = hasPinnedTofu || hasPinnedManifest

  const hasReleaseKeys = Array.isArray(publicKeys) && publicKeys.length > 0
  const hasPqReleaseKeys = Array.isArray(pqPublicKeys) && pqPublicKeys.length > 0
  const hasAnyReleaseKeys = hasReleaseKeys || hasPqReleaseKeys
  const ktConfigured = Boolean(
    effectiveKtOptions.requireKt ||
      effectiveKtOptions.enableKt ||
      effectiveKtOptions.ktLogPublicKey ||
      Number(effectiveKtOptions.witnessQuorum || 0) > 0
  )

  let build
  if (hasAnyReleaseKeys || ktConfigured || hasAnyPin || options.allowBuildDrivenKt !== false) {
    const fetched = await fetchBuildManifestJson(origin, fetchImpl)
    if (!fetched.ok) {
      if (hasAnyPin) {
        return {
          status: "invalid",
          problems: ["The server previously published a verified build manifest, but it is now missing."]
        }
      }
      if (!hasAnyReleaseKeys && !ktConfigured) return { status: "unconfigured" }
      return { status: "failed", problems: ["The server did not publish its build manifest."] }
    }
    build = fetched.build
  }

  if ((hasPinnedTofu || (hasAnyReleaseKeys && pinnedManifest?.verifiedBy?.keyTransparency)) && !build?.kt) {
    return {
      status: "invalid",
      problems: [
        "The server previously published Key Transparency proofs for this origin, but build.kt is missing."
      ]
    }
  }

  if (
    hasReleaseKeys &&
    pinnedManifest?.verifiedBy?.releaseKey &&
    (!build?.signed?.manifest || !build?.signed?.signature)
  ) {
    return {
      status: "invalid",
      problems: [
        "The server previously published a release-signed frontend manifest for this origin, but the signature is missing."
      ]
    }
  }

  if (
    hasPqReleaseKeys &&
    pinnedManifest?.verifiedBy?.pqReleaseKey &&
    (!build?.signed?.manifest || !build?.signed?.pq_signature)
  ) {
    return {
      status: "invalid",
      problems: [
        "The server previously published a post-quantum release-signed frontend manifest for this origin, but the ML-DSA-65 signature is missing."
      ]
    }
  }

  const ktActive = ktConfigured || hasPinnedTofu || Boolean(build?.kt)
  if (!hasAnyReleaseKeys && !ktActive) {
    return { status: "unconfigured" }
  }

  let manifest = null
  if (hasAnyReleaseKeys) {
    const signed = build?.signed
    if (hasReleaseKeys) {
      if (!signed?.manifest || !signed?.signature) {
        return { status: "failed", problems: ["The server's frontend is not signed by the release key."] }
      }
      if (!(await signedBy(signed.manifest, signed.signature, publicKeys))) {
        return { status: "failed", problems: ["The frontend manifest signature does not match the release key."] }
      }
    }
    if (hasPqReleaseKeys) {
      if (!signed?.manifest || !signed?.pq_signature) {
        return {
          status: "failed",
          problems: ["The server's frontend is missing its post-quantum ML-DSA-65 release signature."]
        }
      }
      if (signed.pq_algorithm !== undefined && signed.pq_algorithm !== PQ_SIGNATURE_ALGORITHM) {
        return {
          status: "failed",
          problems: ["The frontend manifest post-quantum signature algorithm is unsupported."]
        }
      }
      if (!pqSignedBy(signed.manifest, signed.pq_signature, pqPublicKeys)) {
        return {
          status: "failed",
          problems: ["The frontend manifest ML-DSA-65 signature does not match the release key."]
        }
      }
    }
    try {
      manifest = JSON.parse(signed.manifest)
    } catch (_err) {
      return { status: "failed", problems: ["The signed manifest is malformed JSON."] }
    }
    if (manifest?.format !== MANIFEST_FORMAT) {
      return { status: "failed", problems: ["The signed manifest has an unknown format."] }
    }
  } else {
    let parsedSigned = null
    if (build?.signed?.manifest) {
      try {
        parsedSigned = JSON.parse(build.signed.manifest)
      } catch (_err) {
        return { status: "failed", problems: ["The build manifest is malformed JSON."] }
      }
    }

    // In KT-only mode (no pinned release signature keys), Key Transparency only
    // commits the canonical asset manifest `{ algorithm, assets, format }`, NOT
    // inline script hashes. Never trust unsigned `build.inline` or unsigned
    // `parsedSigned?.inline`; force `inline: []` so unsigned inline scripts
    // cannot bypass KT-only code verification.
    if (build?.assets && typeof build.assets === "object" && !Array.isArray(build.assets)) {
      manifest = {
        format: build.format || MANIFEST_FORMAT,
        version: build.version,
        algorithm: build.algorithm || "sha384",
        assets: build.assets,
        inline: [],
        serviceWorkers: typeof build.assets["/sw.js"] === "string" ? ["/sw.js"] : []
      }
      if (
        parsedSigned &&
        ((parsedSigned.format !== undefined && parsedSigned.format !== manifest.format) ||
          canonicalManifestJson(parsedSigned) !== canonicalManifestJson(manifest))
      ) {
        return {
          status: "failed",
          problems: ["The build assets do not match build.signed.manifest."]
        }
      }
    } else if (parsedSigned) {
      manifest = {
        ...parsedSigned,
        inline: []
      }
    } else {
      return { status: "failed", problems: ["The server did not publish frontend asset hashes."] }
    }

    if (manifest?.format !== MANIFEST_FORMAT) {
      return { status: "failed", problems: ["The signed manifest has an unknown format."] }
    }
  }

  let ktCheckResult = null
  if (ktActive) {
    const ktOptions = {
      ...effectiveKtOptions,
      requireConsistency: effectiveKtOptions.requireConsistency ?? true
    }
    const ktCheck = await verifyManifestKtInclusion(
      origin,
      build,
      manifest,
      ktOptions,
      tofuState,
      pinnedManifest
    )
    if (!ktCheck.ok) {
      return { status: ktCheck.status || "failed", problems: [ktCheck.problem] }
    }
    ktCheckResult = ktCheck
  }

  const fingerprint = await computeManifestFingerprint(manifest)
  const verifiedBy = hasPqReleaseKeys
    ? {
        releaseKey: hasReleaseKeys,
        pqReleaseKey: true,
        keyTransparency: ktActive
      }
    : {
        releaseKey: hasReleaseKeys,
        keyTransparency: ktActive
      }
  const pinnedMaxManifestPosition = Number.isSafeInteger(ktCheckResult?.maxManifestPosition)
    ? ktCheckResult.maxManifestPosition
    : Number.isSafeInteger(pinnedManifest?.maxManifestPosition)
      ? pinnedManifest.maxManifestPosition
      : null
  const pinnedMaxManifestTimestampMs = Number.isSafeInteger(ktCheckResult?.maxManifestTimestampMs)
    ? ktCheckResult.maxManifestTimestampMs
    : Number.isSafeInteger(pinnedManifest?.maxManifestTimestampMs)
      ? pinnedManifest.maxManifestTimestampMs
      : null
  await savePinnedBuildManifest(
    origin,
    {
      fingerprint,
      version: manifest.version || build?.version || null,
      wasmAssets: extractWasmAssets(manifest.assets),
      verifiedBy,
      ...(pinnedMaxManifestPosition !== null ? { maxManifestPosition: pinnedMaxManifestPosition } : {}),
      ...(pinnedMaxManifestTimestampMs !== null
        ? { maxManifestTimestampMs: pinnedMaxManifestTimestampMs }
        : {})
    },
    manifestStore
  )

  return {
    status: "ok",
    manifest,
    fingerprint,
    verifiedBy
  }
}

export function checkReport(origin, report, manifest, internalOptions = {}) {
  const swUnverifiableSet =
    internalOptions?.swUnverifiableSet instanceof Set ? internalOptions.swUnverifiableSet : null
  const problems = []
  const assets = manifest.assets || {}
  const inline = new Set(manifest.inline || [])
  const pathOf = (url) => {
    try {
      const parsed = new URL(url, origin)
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null
      return parsed.origin === origin ? parsed.pathname : null
    } catch (_err) {
      return null
    }
  }

  for (const tag of report.tags || []) {
    const path = pathOf(tag.url)
    if (!path) {
      problems.push(`Loads code from another site or unsafe URL: ${tag.url}`)
    } else if (!assets[path]) {
      problems.push(`Not in the signed release: ${path}`)
    } else {
      const isSwUnverifiable = Boolean(swUnverifiableSet?.has(tag))
      const requiresSri = tag.sriEnforced !== false
      const missingIntegrity = typeof tag.integrity !== "string" || tag.integrity.trim() === ""
      const integrityMismatch = !missingIntegrity && tag.integrity !== assets[path]
      const hashMismatch = !isSwUnverifiable && tag.hash !== undefined && tag.hash !== assets[path]
      const missingBoth = !isSwUnverifiable && missingIntegrity && tag.hash === undefined
      if ((requiresSri && missingIntegrity) || integrityMismatch || hashMismatch || missingBoth) {
        problems.push(
          requiresSri && missingIntegrity
            ? `Missing Subresource Integrity (SRI) attribute: ${path}`
            : `Differs from the signed release: ${path}`
        )
      }
    }
  }

  for (const resource of report.resources || []) {
    const path = pathOf(resource.url)
    if (!path) {
      problems.push(`Loads code from another site or unsafe URL: ${resource.url}`)
    } else if (!assets[path]) {
      problems.push(`Not in the signed release: ${path}`)
    } else if (resource.hash === "sha384-WORKER_TOCTOU_REJECTED") {
      problems.push(`Worker script cannot be verified without TOCTOU risk: ${path}`)
    } else if (!swUnverifiableSet?.has(resource) && assets[path] !== resource.hash) {
      problems.push(`Not in the signed release: ${path}`)
    }
  }

  const expectedWasmAssets = extractWasmAssets(assets)
  const isExecutableUrl = (url) => {
    const path = pathOf(url)
    return !path || /\.(m?js|wasm)$/i.test(path)
  }
  const pageLoadsCode =
    (report.tags || []).some((tag) => isExecutableUrl(tag.url)) ||
    (report.resources || []).some((resource) => isExecutableUrl(resource.url)) ||
    (report.inline || []).length > 0 ||
    (report.inlineHandlers || []).length > 0 ||
    (report.unsafeUrls || []).length > 0
  const loadedExpectedWasm =
    (report.tags || []).some((tag) => {
      const path = pathOf(tag.url)
      return Boolean(path && expectedWasmAssets[path])
    }) ||
    (report.resources || []).some((resource) => {
      const path = pathOf(resource.url)
      return Boolean(path && expectedWasmAssets[path])
    })
  const requiresWasmMeta =
    Object.keys(expectedWasmAssets).length > 0 &&
    (pageLoadsCode || Boolean(report.hasSensitiveInputs))
  let pendingWasmMeta = false

  if (report.wasmIntegrityMetaMalformed) {
    problems.push('The page <meta name="elektrine-wasm-integrity"> tag is malformed.')
  } else if (report.wasmIntegrityMeta && typeof report.wasmIntegrityMeta === "object") {
    for (const [rawPath, sri] of Object.entries(report.wasmIntegrityMeta)) {
      const path = pathOf(rawPath)
      if (!path) {
        problems.push(`WASM integrity meta tag references another site or unsafe URL: ${rawPath}`)
      } else if (!assets[path]) {
        problems.push(`WASM integrity meta tag lists an asset not in the signed release: ${path}`)
      } else if (assets[path] !== sri) {
        problems.push(`WASM integrity meta tag differs from the signed release: ${path}`)
      }
    }

    for (const [assetPath, expectedSri] of Object.entries(expectedWasmAssets)) {
      if (report.wasmIntegrityMeta[assetPath] !== expectedSri) {
        if (!(assetPath in report.wasmIntegrityMeta)) {
          problems.push(`Signed WASM asset is missing from <meta name="elektrine-wasm-integrity">: ${assetPath}`)
        }
      }
    }
  } else if (requiresWasmMeta) {
    const deferMissingWasmMeta =
      Boolean(report.headParsing) &&
      !report.hasSensitiveInputs &&
      !loadedExpectedWasm
    if (deferMissingWasmMeta) {
      pendingWasmMeta = true
    } else {
      problems.push('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
    }
  }

  if (report.importMapMalformed) {
    problems.push('The page <script type="importmap"> is malformed or contains disallowed keys.')
  } else if (report.importMapIntegrity && typeof report.importMapIntegrity === "object") {
    for (const [rawPath, sri] of Object.entries(report.importMapIntegrity)) {
      const path = pathOf(rawPath)
      if (!path) {
        problems.push(`Import map integrity entry references another site or unsafe URL: ${rawPath}`)
      } else if (!assets[path]) {
        problems.push(`Import map integrity entry lists an asset not in the signed release: ${path}`)
      } else if (assets[path] !== sri) {
        problems.push(`Import map integrity entry differs from the signed release: ${path}`)
      }
    }
  }

  for (const hash of report.inline || []) {
    if (!inline.has(hash)) problems.push(`Runs an inline script that is not in the signed release (${hash}).`)
  }

  for (const handler of report.inlineHandlers || []) {
    if (
      String(handler).includes(":password[") ||
      String(handler).startsWith("input[type=password][")
    ) {
      problems.push(`Unsafe password/vault form attribute or native submission (${handler}).`)
    } else {
      problems.push(`Runs an inline event handler attribute (${handler}).`)
    }
  }

  for (const unsafeUrl of report.unsafeUrls || []) {
    problems.push(`Loads executable code from an unsafe URL: ${unsafeUrl}`)
  }

  const allowlistedSws = new Set(
    Array.isArray(manifest.serviceWorkers)
      ? manifest.serviceWorkers
      : Array.isArray(manifest.allowedServiceWorkers)
        ? manifest.allowedServiceWorkers
        : []
  )
  let flaggedSw = false
  for (const swUrl of report.serviceWorkers || []) {
    const swPath = pathOf(swUrl)
    if (!swPath || !allowlistedSws.has(swPath)) {
      problems.push(`Active or registered Service Worker is not allowlisted in the signed manifest: ${swUrl}`)
      flaggedSw = true
    }
  }
  if (report.serviceWorkerControlled && !flaggedSw) {
    const swList = Array.isArray(report.serviceWorkers) ? report.serviceWorkers : []
    if (swList.length === 0) {
      problems.push("Page is controlled by an unallowlisted Service Worker.")
    }
  }

  // Prevent scriptless form-submission bypass on pages with sensitive password/vault inputs:
  // if the signed release ships JS assets and the page collects sensitive inputs, at least one
  // signed JS script tag must actually be loaded on the page.
  if (report.hasSensitiveInputs) {
    const manifestHasJs = Object.keys(assets).some((assetPath) => /\.m?js$/i.test(assetPath))
    const pageHasSignedJs = (report.tags || []).some((tag) => {
      const path = pathOf(tag.url)
      return Boolean(path && /\.m?js$/i.test(path) && assets[path])
    })
    if (manifestHasJs && !pageHasSignedJs) {
      problems.push("Page with sensitive inputs does not load any signed JavaScript bundle.")
    }
  }

  if (problems.length > 0) {
    return { status: "failed", version: manifest.version, problems }
  }
  if (pendingWasmMeta) {
    return { status: "pending", version: manifest.version, problems }
  }
  return { status: "verified", version: manifest.version, problems }
}

async function backgroundSha384(fetchFn, url) {
  try {
    const response = await fetchFn(url, { cache: "no-store" })
    if (!response || response.ok === false) return null
    const bytes = new Uint8Array(await response.arrayBuffer())
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-384", bytes))
    return `sha384-${bytesToBase64(digest)}`
  } catch (_err) {
    return null
  }
}

async function resolveAllowlistedServiceWorkerReport(origin, report, manifest, options) {
  const swUrls = Array.isArray(report?.serviceWorkers) ? report.serviceWorkers : []
  const hasSwRejectedHash =
    (report?.resources || []).some((r) => r?.hash === "sha384-SW_CONTROLLED_REJECTED") ||
    (report?.tags || []).some((t) => t?.hash === "sha384-SW_CONTROLLED_REJECTED")

  const emptyResult = {
    report,
    extraProblems: [],
    unverifiableProblems: [],
    unverifiableResources: [],
    swUnverifiableSet: null
  }

  if (swUrls.length === 0 && !hasSwRejectedHash) {
    return emptyResult
  }

  const allowlistedSws = new Set(
    Array.isArray(manifest?.serviceWorkers)
      ? manifest.serviceWorkers
      : Array.isArray(manifest?.allowedServiceWorkers)
        ? manifest.allowedServiceWorkers
        : []
  )
  const assets = manifest?.assets || {}
  const fetchFn = options.fetchImpl || options.fetch || globalThis.fetch
  const extraProblems = []

  const pathOf = (url) => {
    try {
      const parsed = new URL(url, origin)
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null
      return parsed.origin === origin ? parsed.pathname : null
    } catch (_err) {
      return null
    }
  }

  // Only inspect allowlisted Service Workers; any unallowlisted SW fails hard in checkReport.
  const allowlistedPaths = []
  for (const swUrl of swUrls) {
    const swPath = pathOf(swUrl)
    if (!swPath || !allowlistedSws.has(swPath)) {
      return emptyResult
    }
    allowlistedPaths.push(swPath)
  }

  if (allowlistedPaths.length === 0) {
    return emptyResult
  }

  // Verify the pinned Service Worker script itself against manifest.assets[swPath].
  for (const swPath of allowlistedPaths) {
    const expectedSwHash = assets[swPath]
    if (!expectedSwHash) {
      extraProblems.push(`Allowlisted Service Worker missing hash in signed manifest: ${swPath}`)
      continue
    }
    if (typeof fetchFn !== "function") {
      extraProblems.push(`Active Service Worker could not be verified: ${swPath}`)
      continue
    }
    const actualSwHash = await backgroundSha384(fetchFn, `${origin}${swPath}`)
    if (actualSwHash !== expectedSwHash) {
      extraProblems.push(`Active Service Worker differs from the signed release: ${swPath}`)
    }
  }

  if (extraProblems.length > 0 || !hasSwRejectedHash) {
    return {
      report,
      extraProblems,
      unverifiableProblems: [],
      unverifiableResources: [],
      swUnverifiableSet: null
    }
  }

  // Never stamp SW-controlled page scripts/resources as verified via a fresh
  // background network re-fetch (TOCTOU bypass). Only JS modules enforced by
  // browser-native `<script type="importmap">` integrity are safe; custom
  // `<meta name="elektrine-wasm-integrity">` tags are NOT browser-enforced SRI,
  // so SW-controlled `.wasm` resources and Web Workers remain explicitly
  // unverifiable_service_worker.
  const swUnverifiableSet = new Set()
  const unverifiableResources = []
  const unverifiableProblems = []
  const importMapReady =
    Boolean(report?.importMapIntegrityEnforced) &&
    !report?.importMapMalformed &&
    report?.importMapIntegrity &&
    typeof report.importMapIntegrity === "object"

  const isBrowserSriProtected = (entry, entryPath) => {
    // Browsers do not apply document `<script type="importmap">` integrity
    // to Web Workers (`new Worker(...)` / `SharedWorker`) or to `.wasm` assets.
    const initiator = String(entry?.initiatorType || "").toLowerCase()
    if (initiator === "worker" || initiator === "sharedworker") {
      return false
    }
    if (!importMapReady) return false
    let parsedUrl
    try {
      parsedUrl = new URL(entry?.url, origin)
    } catch (_err) {
      return false
    }
    if (
      parsedUrl.origin !== origin ||
      parsedUrl.pathname !== entryPath ||
      parsedUrl.search !== "" ||
      parsedUrl.hash !== ""
    ) {
      return false
    }
    if (
      /\.m?js$/i.test(entryPath) &&
      report.importMapIntegrity[entryPath] === assets[entryPath]
    ) {
      return true
    }
    return false
  }

  const inspectEntry = (entry) => {
    if (entry?.hash !== "sha384-SW_CONTROLLED_REJECTED") return
    const entryPath = pathOf(entry.url)
    if (!entryPath || !assets[entryPath]) return
    swUnverifiableSet.add(entry)
    if (isBrowserSriProtected(entry, entryPath)) return
    if (!unverifiableResources.includes(entryPath)) {
      unverifiableResources.push(entryPath)
      unverifiableProblems.push(
        `Service Worker (${allowlistedPaths.join(", ")}) controls this page; served bytes for ${entryPath} cannot be verified without TOCTOU risk.`
      )
    }
  }

  for (const resource of report.resources || []) inspectEntry(resource)
  for (const tag of report.tags || []) inspectEntry(tag)

  return {
    report,
    extraProblems,
    unverifiableProblems,
    unverifiableResources,
    swUnverifiableSet: swUnverifiableSet.size > 0 ? swUnverifiableSet : null
  }
}

export async function verifyPage(origin, report, options = {}) {
  const loaded = await loadSignedManifest(origin, options)
  if (loaded.status !== "ok") return loaded
  const {
    report: resolvedReport,
    extraProblems,
    unverifiableProblems,
    unverifiableResources,
    swUnverifiableSet
  } = await resolveAllowlistedServiceWorkerReport(origin, report, loaded.manifest, options)
  const checked = checkReport(origin, resolvedReport, loaded.manifest, { swUnverifiableSet })
  if (extraProblems.length > 0) {
    return {
      status: "failed",
      version: checked.version,
      problems: [...extraProblems, ...(checked.problems || [])]
    }
  }
  if (checked.status !== "verified") {
    return checked
  }
  if (unverifiableProblems.length > 0) {
    return {
      status: "unverifiable_service_worker",
      warning: true,
      version: checked.version,
      problems: unverifiableProblems,
      unverifiableResources
    }
  }
  return checked
}
