/**
 * Registrar-seizure-proof sovereign bootstrap manifest verifier & failover
 * resolver (`elektrine-continuity-manifest-v1`), plus client-side verifier for
 * UKI zero-logging runtime invariants (`zero-log-invariants-v1`).
 */

import { base64ToBytes, bytesToBase64 } from "./crypto.js"
import {
  PUBLIC_KEY_LEN as ML_DSA_65_PUBLIC_KEY_LEN,
  SIGNATURE_LEN as ML_DSA_65_SIGNATURE_LEN,
  verify as verifyMlDsa65
} from "./ml_dsa65.js"
import {
  RELEASE_PQ_PUBLIC_KEYS,
  RELEASE_PUBLIC_KEYS,
  isOfficialElektrineOrigin,
  normalizeOrigin
} from "./release_key.js"
import { ed25519 } from "./vendor/noble-curves/ed25519.js"
import { sha256 } from "./vendor/noble-hashes/sha2.js"

export const CONTINUITY_MANIFEST_VERSION = "elektrine-continuity-manifest-v1"
export const CONTINUITY_DOMAIN_PREFIX = "elektrine-continuity-manifest-v1\n"
export const CONTINUITY_WELL_KNOWN_PATH = "/.well-known/elektrine-continuity.json"
export const CONTINUITY_API_PATH = "/api/continuity-manifest"
export const RUNTIME_INVARIANTS_VERSION = "zero-log-invariants-v1"

const SIGNATURE_FIELDS = new Set(["signed_by", "ed25519_sig", "pq_signed_by", "mldsa65_sig"])
const CONTINUITY_STORAGE_KEY = "pinnedContinuityManifests"
const MAX_FUTURE_SKEW_MS = 300 * 1000
const DEFAULT_FETCH_TIMEOUT_MS = 12_000
const MAX_MANIFEST_BYTES = 128 * 1024

const ED25519_PUBKEY_LEN = 32
const ED25519_SIG_LEN = 64
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
])
const ML_DSA_65_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
  0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
])

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const ONION_V3_RE = /^[a-z2-7]{56}\.onion$/
const I2P_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.i2p$/
const SHA256_HEX_RE = /^[0-9a-f]{64}$/
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

const encoder = new TextEncoder()
const memoryContinuityPins = new Map()

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

function equalBytes(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array)) return false
  if (left.length !== right.length) return false
  let diff = 0
  for (let i = 0; i < left.length; i += 1) diff |= left[i] ^ right[i]
  return diff === 0
}

function equalStringsConstantTime(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false
  return equalBytes(encoder.encode(a), encoder.encode(b))
}

function startsWithBytes(buf, prefix) {
  if (buf.length < prefix.length) return false
  for (let i = 0; i < prefix.length; i += 1) {
    if (buf[i] !== prefix[i]) return false
  }
  return true
}

function decodePemOrBase64(value) {
  if (value instanceof Uint8Array) return value
  if (typeof value !== "string") throw new Error("invalid-base64")
  let body = value.trim()
  if (body.includes("-----BEGIN PUBLIC KEY-----")) {
    const match = /-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/.exec(body)
    if (!match) throw new Error("invalid-pem")
    body = match[1]
  }
  const compact = body.replace(/\s+/g, "")
  if (!compact || compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    throw new Error("invalid-base64")
  }
  return base64ToBytes(compact)
}

export function decodeEd25519PublicKey(input) {
  try {
    const raw = decodePemOrBase64(input)
    if (raw.length === ED25519_PUBKEY_LEN) return raw
    if (
      raw.length === ED25519_SPKI_PREFIX.length + ED25519_PUBKEY_LEN &&
      startsWithBytes(raw, ED25519_SPKI_PREFIX)
    ) {
      return raw.slice(ED25519_SPKI_PREFIX.length)
    }
    return null
  } catch (_err) {
    return null
  }
}

export function decodeMlDsa65PublicKey(input) {
  try {
    const raw = decodePemOrBase64(input)
    if (raw.length === ML_DSA_65_PUBLIC_KEY_LEN) return raw
    if (
      raw.length === ML_DSA_65_SPKI_PREFIX.length + ML_DSA_65_PUBLIC_KEY_LEN &&
      startsWithBytes(raw, ML_DSA_65_SPKI_PREFIX)
    ) {
      return raw.slice(ML_DSA_65_SPKI_PREFIX.length)
    }
    return null
  } catch (_err) {
    return null
  }
}

function canonicalizeValue(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue)
  }
  if (value && typeof value === "object") {
    const sorted = {}
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalizeValue(value[key])
    }
    return sorted
  }
  return value
}

/**
 * Deterministic sorted-key compact JSON representation of a continuity
 * manifest excluding signature fields (`signed_by`, `ed25519_sig`,
 * `pq_signed_by`, `mldsa65_sig`).
 */
export function canonicalContinuityJson(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("invalid-continuity-manifest")
  }
  const stripped = {}
  for (const key of Object.keys(manifest).sort()) {
    if (SIGNATURE_FIELDS.has(key)) continue
    stripped[key] = canonicalizeValue(manifest[key])
  }
  return JSON.stringify(stripped)
}

/**
 * Exact UTF-8 bytes covered by Ed25519 and ML-DSA-65 signatures:
 * `"elektrine-continuity-manifest-v1\n" + canonicalContinuityJson(manifest)`.
 */
export function canonicalContinuityPayload(manifest) {
  return encoder.encode(`${CONTINUITY_DOMAIN_PREFIX}${canonicalContinuityJson(manifest)}`)
}

// ---- Validation helpers ----------------------------------------------------

function isValidIpv4(ip) {
  return typeof ip === "string" && IPV4_RE.test(ip)
}

function isValidIpv6(ip) {
  if (typeof ip !== "string" || !ip.includes(":")) return false
  if (/[^0-9a-fA-F:.]/.test(ip)) return false
  try {
    const u = new URL(`https://[${ip}]`)
    return u.hostname.startsWith("[") && u.hostname.endsWith("]")
  } catch (_err) {
    return false
  }
}

function isForbiddenEdgeIp(ip) {
  const lower = ip.toLowerCase()
  if (lower === "::" || lower === "::1" || lower === "0:0:0:0:0:0:0:0" || lower === "0:0:0:0:0:0:0:1") {
    return true
  }
  if (isValidIpv4(lower)) {
    const first = Number(lower.split(".")[0])
    const second = Number(lower.split(".")[1])
    if (first === 0 || first === 127) return true
    if (first === 169 && second === 254) return true
  }
  return false
}

function isValidEdgeIp(ip, allowLocal = false) {
  if (typeof ip !== "string" || !ip) return false
  const valid = isValidIpv4(ip) || isValidIpv6(ip)
  if (!valid) return false
  return allowLocal || !isForbiddenEdgeIp(ip)
}

function isValidDomain(domain, allowLocal = false) {
  if (typeof domain !== "string" || !domain || domain.length > 253) return false
  if (domain !== domain.toLowerCase()) return false
  if (/[\s/:?#@*]/.test(domain)) return false
  if (domain.endsWith(".onion") || domain.endsWith(".i2p")) return false
  if (isValidIpv4(domain) || isValidIpv6(domain)) return false
  if (!allowLocal && (domain === "localhost" || domain.endsWith(".localhost"))) return false
  const labels = domain.split(".")
  if (labels.length < (allowLocal ? 1 : 2)) return false
  return labels.every((label) => DOMAIN_LABEL_RE.test(label))
}

function isValidOnionV3(host) {
  return typeof host === "string" && ONION_V3_RE.test(host)
}

function isValidI2pHost(host) {
  return typeof host === "string" && host.length <= 253 && I2P_HOST_RE.test(host)
}

function isSafeLabel(value, maxLen = 256) {
  return (
    typeof value === "string" &&
    value.trim() !== "" &&
    value.length <= maxLen &&
    !/[\r\n\0]/.test(value)
  )
}

function validateMirrors(mirrors) {
  if (!mirrors || typeof mirrors !== "object" || Array.isArray(mirrors)) return false
  if (mirrors.github !== null && mirrors.github !== undefined) {
    if (!isSafeLabel(mirrors.github, 512)) return false
    try {
      const u = new URL(mirrors.github)
      if (u.protocol !== "https:" || !u.hostname) return false
    } catch (_err) {
      return false
    }
  }
  if (mirrors.ipfs !== null && mirrors.ipfs !== undefined) {
    if (!isSafeLabel(mirrors.ipfs, 512)) return false
    if (
      !mirrors.ipfs.startsWith("ipfs://") &&
      !mirrors.ipfs.startsWith("ipns://") &&
      !mirrors.ipfs.startsWith("https://") &&
      !/^[A-Za-z0-9]{46,128}$/.test(mirrors.ipfs)
    ) {
      return false
    }
  }
  if (mirrors.nostr !== null && mirrors.nostr !== undefined) {
    if (!isSafeLabel(mirrors.nostr, 512)) return false
    if (
      !mirrors.nostr.startsWith("npub1") &&
      !mirrors.nostr.startsWith("naddr1") &&
      !mirrors.nostr.startsWith("nevent1") &&
      !mirrors.nostr.startsWith("nprofile1") &&
      !mirrors.nostr.startsWith("wss://") &&
      !SHA256_HEX_RE.test(mirrors.nostr.toLowerCase())
    ) {
      return false
    }
  }
  return true
}

function validateManifestStructure(manifest, { nowMs, allowLocal }) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return { ok: false, reason: "invalid_manifest", error: "Manifest must be a JSON object." }
  }
  if (manifest.version !== CONTINUITY_MANIFEST_VERSION) {
    return {
      ok: false,
      reason: "unsupported_version",
      error: `Unsupported continuity manifest version: ${String(manifest.version)}`
    }
  }
  if (!Number.isSafeInteger(manifest.sequence) || manifest.sequence < 1) {
    return { ok: false, reason: "invalid_sequence", error: "Manifest sequence must be an integer >= 1." }
  }
  if (typeof manifest.issued_at !== "string" || typeof manifest.expires_at !== "string") {
    return { ok: false, reason: "invalid_timestamp", error: "Missing issued_at or expires_at timestamp." }
  }
  const issuedMs = Date.parse(manifest.issued_at)
  const expiresMs = Date.parse(manifest.expires_at)
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    return { ok: false, reason: "invalid_timestamp", error: "Malformed ISO-8601 timestamp in manifest." }
  }
  if (expiresMs <= issuedMs) {
    return { ok: false, reason: "invalid_validity_window", error: "expires_at must be after issued_at." }
  }
  if (issuedMs - nowMs > MAX_FUTURE_SKEW_MS) {
    return { ok: false, reason: "issued_in_future", error: "Manifest issued_at is too far in the future." }
  }
  if (nowMs >= expiresMs) {
    return { ok: false, reason: "expired", error: "Continuity manifest has expired." }
  }
  if (!isValidDomain(manifest.primary_domain, allowLocal)) {
    return { ok: false, reason: "invalid_primary_domain", error: "Invalid primary_domain." }
  }
  if (
    !Array.isArray(manifest.backup_domains) ||
    !manifest.backup_domains.every((d) => isValidDomain(d, allowLocal)) ||
    new Set(manifest.backup_domains).size !== manifest.backup_domains.length
  ) {
    return { ok: false, reason: "invalid_backup_domains", error: "Invalid backup_domains list." }
  }
  if (
    !Array.isArray(manifest.onion_hosts) ||
    !manifest.onion_hosts.every((h) => isValidOnionV3(h)) ||
    new Set(manifest.onion_hosts).size !== manifest.onion_hosts.length
  ) {
    return { ok: false, reason: "invalid_onion_hosts", error: "Invalid Tor v3 onion_hosts list." }
  }
  if (
    !Array.isArray(manifest.i2p_hosts) ||
    !manifest.i2p_hosts.every((h) => isValidI2pHost(h)) ||
    new Set(manifest.i2p_hosts).size !== manifest.i2p_hosts.length
  ) {
    return { ok: false, reason: "invalid_i2p_hosts", error: "Invalid i2p_hosts list." }
  }
  if (!Array.isArray(manifest.pinned_edge_ips)) {
    return { ok: false, reason: "invalid_pinned_edge_ips", error: "pinned_edge_ips must be an array." }
  }
  for (const entry of manifest.pinned_edge_ips) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      return { ok: false, reason: "invalid_pinned_edge_ips", error: "Invalid pinned_edge_ips entry." }
    }
    if (!isValidEdgeIp(entry.ip, allowLocal)) {
      return { ok: false, reason: "invalid_pinned_edge_ips", error: `Invalid edge IP: ${String(entry.ip)}` }
    }
    if (
      entry.tls_spki_sha256 !== null &&
      entry.tls_spki_sha256 !== undefined &&
      (typeof entry.tls_spki_sha256 !== "string" || !SHA256_HEX_RE.test(entry.tls_spki_sha256))
    ) {
      return { ok: false, reason: "invalid_pinned_edge_ips", error: "Invalid edge tls_spki_sha256 pin." }
    }
    if (entry.site !== null && entry.site !== undefined && !isSafeLabel(entry.site, 100)) {
      return { ok: false, reason: "invalid_pinned_edge_ips", error: "Invalid edge site label." }
    }
  }
  if (
    !Array.isArray(manifest.dnssec_ds_pins) ||
    !manifest.dnssec_ds_pins.every((pin) => isSafeLabel(pin, 256) && /^[A-Za-z0-9 :._-]+$/.test(pin))
  ) {
    return { ok: false, reason: "invalid_dnssec_ds_pins", error: "Invalid dnssec_ds_pins list." }
  }
  if (!validateMirrors(manifest.mirrors)) {
    return { ok: false, reason: "invalid_mirrors", error: "Invalid mirrors object." }
  }
  return { ok: true }
}

// ---- TOFU Pin Storage ------------------------------------------------------

function readChromeLocal(key) {
  const area = globalThis.chrome?.storage?.local
  if (!area || typeof area.get !== "function") return null
  return new Promise((resolve) => {
    area.get(key, (result) => {
      void globalThis.chrome?.runtime?.lastError
      resolve(result?.[key] || null)
    })
  })
}

function writeChromeLocal(key, value) {
  const area = globalThis.chrome?.storage?.local
  if (!area || typeof area.set !== "function") return null
  return new Promise((resolve) => {
    area.set({ [key]: value }, () => {
      void globalThis.chrome?.runtime?.lastError
      resolve()
    })
  })
}

function storagePinKey(origin) {
  return normalizeOrigin(origin) || String(origin || "")
}

export async function getPinnedContinuityManifest(origin, customStore = null) {
  if (!origin) return null
  const key = storagePinKey(origin)
  if (customStore && typeof customStore.get === "function") {
    return (await customStore.get(key)) || null
  }
  const stored = await readChromeLocal(CONTINUITY_STORAGE_KEY)
  if (stored && typeof stored === "object") {
    return stored[key] || stored[origin] || null
  }
  return memoryContinuityPins.get(key) || memoryContinuityPins.get(origin) || null
}

export async function savePinnedContinuityManifest(origin, state, customStore = null) {
  if (!origin || !state) return
  const key = storagePinKey(origin)
  if (customStore && typeof customStore.set === "function") {
    await customStore.set(key, state)
    return
  }
  const stored = await readChromeLocal(CONTINUITY_STORAGE_KEY)
  if (stored !== null || globalThis.chrome?.storage?.local) {
    const next = { ...(stored && typeof stored === "object" ? stored : {}), [key]: state }
    await writeChromeLocal(CONTINUITY_STORAGE_KEY, next)
    return
  }
  memoryContinuityPins.set(key, state)
}

export function clearPinnedContinuityManifestsForTests() {
  memoryContinuityPins.clear()
}

// ---- Signature & Policy Verification ---------------------------------------

function resolveDefaultTrustedKeys(origin, options) {
  const isOfficial = Boolean(origin && isOfficialElektrineOrigin(origin))
  const trustedEd25519Keys =
    options.trustedEd25519Keys !== undefined
      ? options.trustedEd25519Keys
      : isOfficial
        ? [...RELEASE_PUBLIC_KEYS]
        : []
  const trustedPqKeys =
    options.trustedPqKeys !== undefined
      ? options.trustedPqKeys
      : isOfficial
        ? [...RELEASE_PQ_PUBLIC_KEYS]
        : []
  return { trustedEd25519Keys, trustedPqKeys }
}

/**
 * Verifies an `elektrine-continuity-manifest-v1` object:
 * - Schema, validity window, and domain/onion/edge-IP safety checks
 * - Monotonic `sequence` anti-rollback and same-sequence anti-equivocation
 * - Ed25519 signature verification (`@noble/curves` strict RFC 8032)
 * - FIPS 204 ML-DSA-65 signature verification + PQ anti-downgrade
 */
export function verifyContinuityManifest(manifest, options = {}) {
  const nowMs = options.nowMs !== undefined ? Number(options.nowMs) : Date.now()
  const allowLocal = Boolean(options.allowLocal)
  const structure = validateManifestStructure(manifest, { nowMs, allowLocal })
  if (!structure.ok) return structure

  const payload = canonicalContinuityPayload(manifest)
  const payloadSha256 = bytesToHex(sha256(payload))

  const pinnedState = options.pinnedState || null
  const pinnedSeq =
    typeof pinnedState?.sequence === "number"
      ? pinnedState.sequence
      : typeof pinnedState?.manifest?.sequence === "number"
        ? pinnedState.manifest.sequence
        : null

  if (pinnedSeq !== null) {
    if (manifest.sequence < pinnedSeq) {
      return {
        ok: false,
        reason: "sequence_rollback",
        error: `Continuity manifest sequence rollback (${manifest.sequence} < pinned ${pinnedSeq}).`
      }
    }
    if (manifest.sequence === pinnedSeq) {
      const pinnedHash =
        pinnedState?.payloadSha256 ||
        (pinnedState?.manifest ? bytesToHex(sha256(canonicalContinuityPayload(pinnedState.manifest))) : null)
      if (pinnedHash && !equalStringsConstantTime(payloadSha256, pinnedHash)) {
        return {
          ok: false,
          reason: "sequence_equivocation",
          error: `Conflicting continuity manifest content at pinned sequence ${pinnedSeq}.`
        }
      }
    }
  }

  const { trustedEd25519Keys, trustedPqKeys } = resolveDefaultTrustedKeys(options.origin, options)

  const pubBytes = decodeEd25519PublicKey(manifest.signed_by)
  if (!pubBytes) {
    return { ok: false, reason: "invalid_ed25519_public_key", error: "Invalid Ed25519 signed_by public key." }
  }

  let sigBytes
  try {
    sigBytes = decodePemOrBase64(manifest.ed25519_sig)
  } catch (_err) {
    return { ok: false, reason: "invalid_signature_encoding", error: "Invalid Ed25519 signature encoding." }
  }
  if (sigBytes.length !== ED25519_SIG_LEN) {
    return { ok: false, reason: "invalid_signature_encoding", error: "Ed25519 signature must be 64 bytes." }
  }

  const trustedDecoded = Array.isArray(trustedEd25519Keys)
    ? trustedEd25519Keys.map(decodeEd25519PublicKey).filter(Boolean)
    : []
  if (trustedDecoded.length === 0) {
    return {
      ok: false,
      reason: "no_trusted_signers",
      error: "No pinned Ed25519 continuity signing keys configured for this origin."
    }
  }
  if (!trustedDecoded.some((k) => equalBytes(k, pubBytes))) {
    return { ok: false, reason: "untrusted_signer", error: "Manifest signed_by key is not pinned." }
  }

  let edValid = false
  try {
    edValid = ed25519.verify(sigBytes, payload, pubBytes, { zip215: false }) === true
  } catch (_err) {
    edValid = false
  }
  if (!edValid) {
    return { ok: false, reason: "invalid_ed25519_signature", error: "Ed25519 signature verification failed." }
  }

  const hasPqKey = manifest.pq_signed_by !== null && manifest.pq_signed_by !== undefined
  const hasPqSig = manifest.mldsa65_sig !== null && manifest.mldsa65_sig !== undefined
  const trustedPqDecoded = Array.isArray(trustedPqKeys)
    ? trustedPqKeys.map(decodeMlDsa65PublicKey).filter(Boolean)
    : []
  const pqRequired = Boolean(
    options.requirePq ||
      trustedPqDecoded.length > 0 ||
      pinnedState?.pqVerified === true ||
      (pinnedState?.manifest?.mldsa65_sig && pinnedState?.manifest?.pq_signed_by)
  )

  let pqVerified = false
  let pqSignedBy = null

  if (!hasPqKey && !hasPqSig) {
    if (pqRequired) {
      return {
        ok: false,
        reason: "pq_downgrade_detected",
        error: "ML-DSA-65 signature omitted when post-quantum verification is pinned or required."
      }
    }
  } else if (!hasPqKey || !hasPqSig) {
    return {
      ok: false,
      reason: "incomplete_pq_signature",
      error: "Both pq_signed_by and mldsa65_sig are required when post-quantum signing is present."
    }
  } else {
    const pqPubBytes = decodeMlDsa65PublicKey(manifest.pq_signed_by)
    if (!pqPubBytes) {
      return { ok: false, reason: "invalid_mldsa65_public_key", error: "Invalid ML-DSA-65 public key." }
    }
    let pqSigBytes
    try {
      pqSigBytes = decodePemOrBase64(manifest.mldsa65_sig)
    } catch (_err) {
      return { ok: false, reason: "invalid_pq_signature_encoding", error: "Invalid ML-DSA-65 signature encoding." }
    }
    if (pqSigBytes.length !== ML_DSA_65_SIGNATURE_LEN) {
      return {
        ok: false,
        reason: "invalid_pq_signature_encoding",
        error: `ML-DSA-65 signature must be ${ML_DSA_65_SIGNATURE_LEN} bytes.`
      }
    }
    if (trustedPqDecoded.length === 0) {
      return {
        ok: false,
        reason: "no_trusted_pq_signers",
        error: "No pinned ML-DSA-65 continuity signing keys configured for this origin."
      }
    }
    if (!trustedPqDecoded.some((k) => equalBytes(k, pqPubBytes))) {
      return {
        ok: false,
        reason: "untrusted_pq_signer",
        error: "Manifest pq_signed_by key is not in pinned ML-DSA-65 release keys."
      }
    }
    if (!verifyMlDsa65(pqSigBytes, payload, pqPubBytes)) {
      return {
        ok: false,
        reason: "invalid_mldsa65_signature",
        error: "FIPS 204 ML-DSA-65 signature verification failed."
      }
    }
    pqVerified = true
    pqSignedBy = bytesToBase64(pqPubBytes)
  }

  return {
    ok: true,
    manifest,
    sequence: manifest.sequence,
    signedBy: bytesToBase64(pubBytes),
    pqVerified,
    pqSignedBy,
    payloadSha256
  }
}

// ---- Failover Resolution ---------------------------------------------------

/**
 * Returns the ordered failover endpoints derived from a verified continuity
 * manifest:
 *   1. `backup_domains` (`https://<domain>`)
 *   2. `onion_hosts` (`http://<onion>`) when `allowOnion === true`
 *   3. `pinned_edge_ips` (`https://<ip>` / `https://[<ipv6>]`) carrying signed
 *      `tls_spki_sha256` metadata for native clients.
 *
 * Note: Chrome MV3 extensions cannot inspect TLS peer certificates/SPKI hashes
 * or perform native DNSSEC validation inside `fetch()`. `tlsSpkiSha256` and
 * `dnssec_ds_pins` are verified as signed manifest fields only, not enforced on
 * browser sockets (`tlsSpkiEnforcedInBrowser: false`).
 */
export function resolveFailoverOrigins(manifest, { allowOnion = false, allowLocal = false } = {}) {
  if (!manifest || typeof manifest !== "object") return []

  const results = []
  const seen = new Set()
  const pushUnique = (entry) => {
    if (!entry?.origin || seen.has(entry.origin)) return
    seen.add(entry.origin)
    results.push(entry)
  }

  for (const domain of Array.isArray(manifest.backup_domains) ? manifest.backup_domains : []) {
    const clean = typeof domain === "string" ? domain.trim().toLowerCase().replace(/\.+$/, "") : ""
    if (!isValidDomain(clean, allowLocal)) continue
    pushUnique({
      kind: "backup_domain",
      origin: `https://${clean}`,
      host: clean,
      tlsSpkiSha256: null
    })
  }

  if (allowOnion) {
    for (const onion of Array.isArray(manifest.onion_hosts) ? manifest.onion_hosts : []) {
      const clean = typeof onion === "string" ? onion.trim().toLowerCase().replace(/\.+$/, "") : ""
      if (!isValidOnionV3(clean)) continue
      pushUnique({
        kind: "onion",
        origin: `http://${clean}`,
        host: clean,
        tlsSpkiSha256: null
      })
    }
  }

  for (const edge of Array.isArray(manifest.pinned_edge_ips) ? manifest.pinned_edge_ips : []) {
    const ip = typeof edge?.ip === "string" ? edge.ip.trim() : ""
    if (!isValidEdgeIp(ip, allowLocal)) continue
    const formattedHost = ip.includes(":") ? `[${ip}]` : ip
    const spki =
      typeof edge.tls_spki_sha256 === "string" && SHA256_HEX_RE.test(edge.tls_spki_sha256)
        ? edge.tls_spki_sha256
        : null
    pushUnique({
      kind: "edge_ip",
      origin: `https://${formattedHost}`,
      host: ip,
      ip,
      site: typeof edge.site === "string" ? edge.site : null,
      tlsSpkiSha256: spki,
      tlsSpkiEnforcedInBrowser: false,
      sevSnpAttested: edge.sev_snp_attested === true,
      measuredBootUki: edge.measured_boot_uki === true
    })
  }

  return results
}

// ---- Fetch + Verify + TOFU Pin ---------------------------------------------

async function fetchManifestJsonFromOrigin(origin, fetchImpl, timeoutMs) {
  const paths = [CONTINUITY_WELL_KNOWN_PATH, CONTINUITY_API_PATH]
  let lastError = null

  for (let i = 0; i < paths.length; i += 1) {
    const url = `${origin}${paths[i]}`
    const controller = typeof AbortController === "function" ? new AbortController() : null
    const timer =
      controller && timeoutMs > 0
        ? setTimeout(() => controller.abort(new Error("continuity-timeout")), timeoutMs)
        : null
    timer?.unref?.()

    try {
      const resp = await fetchImpl(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        cache: "no-store",
        ...(controller ? { signal: controller.signal } : {})
      })
      if (resp.status === 404 && i < paths.length - 1) {
        continue
      }
      if (!resp.ok) {
        return {
          ok: false,
          unreachable: resp.status >= 500,
          reason: `http_${resp.status}`,
          error: `Continuity endpoint returned HTTP ${resp.status}.`
        }
      }
      const text = typeof resp.text === "function" ? await resp.text() : JSON.stringify(await resp.json())
      if (encoder.encode(text).length > MAX_MANIFEST_BYTES) {
        return { ok: false, unreachable: false, reason: "manifest_too_large", error: "Manifest exceeded size limit." }
      }
      let parsed
      try {
        parsed = JSON.parse(text)
      } catch (_parseErr) {
        return { ok: false, unreachable: false, reason: "invalid_json", error: "Malformed continuity manifest JSON." }
      }
      return { ok: true, manifest: parsed }
    } catch (err) {
      lastError = err
      return {
        ok: false,
        unreachable: true,
        reason: "network_error",
        error: err?.message || "Could not reach primary origin."
      }
    } finally {
      if (timer !== null) clearTimeout(timer)
    }
  }

  return {
    ok: false,
    unreachable: true,
    reason: "not_found",
    error: lastError?.message || "Continuity manifest endpoint not found."
  }
}

/**
 * Fetches, verifies, and TOFU-pins the continuity manifest from `origin`.
 * If verification fails or the primary origin is unreachable/hijacked, retains
 * the previously pinned manifest and returns ordered `failoverOrigins`.
 */
export async function fetchAndVerifyContinuityManifest(origin, options = {}) {
  const normalized = normalizeOrigin(origin)
  const checkedAt = options.nowMs !== undefined ? Number(options.nowMs) : Date.now()
  const allowOnion = Boolean(options.allowOnion)
  const customStore = options.customStore || null

  if (!normalized) {
    return {
      ok: false,
      status: "invalid_origin",
      origin: null,
      reason: "invalid_origin",
      error: "Invalid origin URL.",
      failoverActive: false,
      failoverOrigins: [],
      checkedAt
    }
  }

  const pinned = await getPinnedContinuityManifest(normalized, customStore)
  const fetchImpl = options.fetch || globalThis.fetch
  if (typeof fetchImpl !== "function") {
    const failoverOrigins = resolveFailoverOrigins(pinned?.manifest, { allowOnion })
    return {
      ok: false,
      status: "unreachable",
      origin: normalized,
      reason: "fetch_unavailable",
      error: "fetch is not available.",
      pinned,
      sequence: pinned?.sequence ?? null,
      pqVerified: Boolean(pinned?.pqVerified),
      failoverActive: failoverOrigins.length > 0,
      failoverOrigins,
      checkedAt
    }
  }

  const fetched = await fetchManifestJsonFromOrigin(
    normalized,
    fetchImpl,
    options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS
  )

  if (!fetched.ok) {
    const failoverOrigins = resolveFailoverOrigins(pinned?.manifest, { allowOnion })
    return {
      ok: false,
      status: fetched.unreachable ? "unreachable" : "failed",
      origin: normalized,
      reason: fetched.reason,
      error: fetched.error,
      pinned,
      sequence: pinned?.sequence ?? null,
      pqVerified: Boolean(pinned?.pqVerified),
      failoverActive: failoverOrigins.length > 0,
      failoverOrigins,
      checkedAt
    }
  }

  const verified = verifyContinuityManifest(fetched.manifest, {
    ...options,
    origin: normalized,
    pinnedState: pinned,
    nowMs: checkedAt
  })

  if (!verified.ok) {
    const failoverOrigins = resolveFailoverOrigins(pinned?.manifest, { allowOnion })
    return {
      ok: false,
      status: "failed",
      origin: normalized,
      reason: verified.reason,
      error: verified.error,
      pinned,
      sequence: pinned?.sequence ?? null,
      pqVerified: Boolean(pinned?.pqVerified),
      failoverActive: true,
      failoverOrigins,
      checkedAt
    }
  }

  const nextPin = {
    origin: normalized,
    manifest: verified.manifest,
    sequence: verified.sequence,
    signedBy: verified.signedBy,
    pqVerified: verified.pqVerified,
    pqSignedBy: verified.pqSignedBy,
    payloadSha256: verified.payloadSha256,
    pinnedAt: pinned?.pinnedAt || checkedAt,
    verifiedAt: checkedAt
  }
  await savePinnedContinuityManifest(normalized, nextPin, customStore)

  return {
    ok: true,
    status: "verified",
    origin: normalized,
    manifest: verified.manifest,
    pinned: nextPin,
    sequence: verified.sequence,
    signedBy: verified.signedBy,
    pqVerified: verified.pqVerified,
    pqSignedBy: verified.pqSignedBy,
    payloadSha256: verified.payloadSha256,
    failoverActive: false,
    failoverOrigins: resolveFailoverOrigins(verified.manifest, { allowOnion }),
    checkedAt
  }
}

// ---- UKI Zero-Logging Runtime Invariants (`zero-log-invariants-v1`) --------

function uniqueSortedStrings(list) {
  return [...new Set(list.map(String))].sort()
}

function uniqueSortedPorts(list) {
  return [...new Set(list)].sort((a, b) => a - b)
}

/**
 * Produces the canonical UTF-8 digest preimage matching
 * `elektrine_core::runtime_invariants::RuntimeInvariants::canonical_digest_input`.
 */
export function canonicalRuntimeInvariantsInput(invariants) {
  if (!invariants || typeof invariants !== "object") {
    throw new Error("invalid-runtime-invariants")
  }
  const mounts = uniqueSortedStrings(
    Array.isArray(invariants.writable_non_tmpfs_mounts) ? invariants.writable_non_tmpfs_mounts : []
  )
  const shells = uniqueSortedStrings(
    Array.isArray(invariants.found_shell_paths) ? invariants.found_shell_paths : []
  )
  const ports = uniqueSortedPorts(
    Array.isArray(invariants.unauthorized_outbound_ports) ? invariants.unauthorized_outbound_ports : []
  )

  return [
    String(invariants.version ?? ""),
    `all_passed=${String(Boolean(invariants.all_passed))}`,
    `found_shell_paths=${shells.join(",")}`,
    `swap_total_kb=${String(invariants.swap_total_kb)}`,
    `unauthorized_outbound_ports=${ports.join(",")}`,
    `writable_non_tmpfs_mounts=${mounts.join(",")}`,
    `zero_shell_or_ssh_binaries=${String(Boolean(invariants.zero_shell_or_ssh_binaries))}`,
    `zero_swap=${String(Boolean(invariants.zero_swap))}`,
    `zero_unauthorized_outbound_sockets=${String(Boolean(invariants.zero_unauthorized_outbound_sockets))}`,
    `zero_writable_block_mounts=${String(Boolean(invariants.zero_writable_block_mounts))}`,
    ""
  ].join("\n")
}

export function computeRuntimeInvariantsDigestHex(invariants) {
  return bytesToHex(sha256(encoder.encode(canonicalRuntimeInvariantsInput(invariants))))
}

function decodeEd25519PubkeyBytes(rawB64) {
  if (typeof rawB64 !== "string" || !rawB64.trim()) return null
  try {
    const bytes = base64ToBytes(rawB64.trim())
    if (bytes.length === ED25519_PUBKEY_LEN) return bytes
    if (
      bytes.length === ED25519_SPKI_PREFIX.length + ED25519_PUBKEY_LEN &&
      equalBytes(bytes.subarray(0, ED25519_SPKI_PREFIX.length), ED25519_SPKI_PREFIX)
    ) {
      return bytes.subarray(ED25519_SPKI_PREFIX.length)
    }
    return null
  } catch {
    return null
  }
}

function verifyRuntimeInvariantsSignature(invariants, expectedDigestHex, attestation, options = {}) {
  const sigB64 =
    attestation?.invariants_signature ??
    attestation?.attestation_signature ??
    attestation?.ed25519_sig ??
    invariants?.ed25519_sig ??
    invariants?.signature ??
    null
  if (typeof sigB64 !== "string" || !sigB64.trim()) {
    return { present: false, valid: false, keyTrusted: false }
  }

  const pubB64 = attestation?.attestation_pubkey ?? invariants?.attestation_pubkey ?? null
  const pubBytes = decodeEd25519PubkeyBytes(pubB64)
  if (!pubBytes) {
    return { present: true, valid: false, keyTrusted: false }
  }

  let sigBytes
  try {
    sigBytes = base64ToBytes(sigB64.trim())
  } catch {
    return { present: true, valid: false, keyTrusted: false }
  }
  if (sigBytes.length !== ED25519_SIG_LEN) {
    return { present: true, valid: false, keyTrusted: false }
  }

  // Only accept exact canonical domain-separated signed payloads. Never accept
  // arbitrary server-supplied `invariants_signed_payload` substrings.
  const candidateMessages = [
    encoder.encode(`${RUNTIME_INVARIANTS_VERSION}\n${expectedDigestHex}`),
    encoder.encode(`${RUNTIME_INVARIANTS_VERSION}:${expectedDigestHex}`),
    encoder.encode(canonicalRuntimeInvariantsInput(invariants))
  ]

  let sigMathematicallyValid = false
  for (const msg of candidateMessages) {
    try {
      if (ed25519.verify(sigBytes, msg, pubBytes, { zip215: false }) === true) {
        sigMathematicallyValid = true
        break
      }
    } catch {
      // Try next canonical encoding.
    }
  }
  if (!sigMathematicallyValid) {
    return { present: true, valid: false, keyTrusted: false }
  }

  // Never trust an unverified self-supplied attestation_pubkey from the
  // untrusted JSON payload: require an explicitly pinned/verified key
  // (e.g. bound via verified SEV-SNP REPORT_DATA or verified KT ledger).
  const rawTrustedKeys = options?.trustedAttestationKeys ?? options?.trustedEd25519Keys ?? null
  const trustedDecoded = Array.isArray(rawTrustedKeys)
    ? rawTrustedKeys.map(decodeEd25519PubkeyBytes).filter(Boolean)
    : []
  const keyTrusted = trustedDecoded.length > 0 && trustedDecoded.some((k) => equalBytes(k, pubBytes))

  return { present: true, valid: true, keyTrusted }
}

/**
 * Verifies a `"zero-log-invariants-v1"` UKI runtime invariant payload:
 * - Validates version, types, and the 4 zero-logging boolean invariants plus
 *   their consistency with evidence arrays / `swap_total_kb` and `all_passed`
 * - Recomputes and constant-time compares `invariants_digest_hex` (SHA-256)
 * - Never trusts raw unverified JSON booleans (`sev_snp_attested`,
 *   `measured_boot_uki`) or self-supplied `attestation_pubkey` as trust anchors.
 * - Requires BOTH an explicitly verified hardware attestation proof passed via
 *   `options` (`verifiedHardwareAttestation: true` or `sevSnpVerified: true &&
 *   measuredBootUkiVerified: true`) AND a canonical Ed25519 signature under an
 *   explicitly pinned/verified key in `options.trustedAttestationKeys` before
 *   returning `status: "verified"` / `ok: true`.
 */
export function verifyRuntimeInvariants(invariants, attestation = null, options = {}) {
  if (!invariants || typeof invariants !== "object" || Array.isArray(invariants)) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      reason: "invalid_invariants"
    }
  }
  if (invariants.version !== RUNTIME_INVARIANTS_VERSION) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      reason: "unsupported_version"
    }
  }

  const {
    zero_writable_block_mounts: zeroMounts,
    writable_non_tmpfs_mounts: mounts,
    swap_total_kb: swapKb,
    zero_swap: zeroSwap,
    zero_shell_or_ssh_binaries: zeroShells,
    found_shell_paths: shells,
    zero_unauthorized_outbound_sockets: zeroSockets,
    unauthorized_outbound_ports: ports,
    all_passed: allPassed,
    invariants_digest_hex: digestHex
  } = invariants

  if (
    typeof zeroMounts !== "boolean" ||
    typeof zeroSwap !== "boolean" ||
    typeof zeroShells !== "boolean" ||
    typeof zeroSockets !== "boolean" ||
    typeof allPassed !== "boolean"
  ) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      reason: "invalid_boolean_checks"
    }
  }

  if (
    !Array.isArray(mounts) ||
    !mounts.every((m) => typeof m === "string") ||
    !Array.isArray(shells) ||
    !shells.every((s) => typeof s === "string") ||
    !Array.isArray(ports) ||
    !ports.every((p) => Number.isInteger(p) && p >= 0 && p <= 65_535) ||
    !Number.isSafeInteger(swapKb) ||
    swapKb < 0
  ) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      reason: "invalid_evidence_fields"
    }
  }

  if (typeof digestHex !== "string" || !SHA256_HEX_RE.test(digestHex)) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      reason: "invalid_digest_format"
    }
  }

  const expectedAll = zeroMounts && zeroSwap && zeroShells && zeroSockets
  if (
    allPassed !== expectedAll ||
    zeroMounts !== (mounts.length === 0) ||
    zeroSwap !== (swapKb === 0) ||
    zeroShells !== (shells.length === 0) ||
    zeroSockets !== (ports.length === 0)
  ) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      reason: "inconsistent_invariant_flags"
    }
  }

  const expectedDigestHex = computeRuntimeInvariantsDigestHex(invariants)
  const digestValid = equalStringsConstantTime(digestHex, expectedDigestHex)
  if (!digestValid) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: false,
      allPassed: false,
      expectedDigestHex,
      reason: "digest_mismatch"
    }
  }

  const checks = {
    zero_writable_block_mounts: zeroMounts,
    zero_swap: zeroSwap,
    zero_shell_or_ssh_binaries: zeroShells,
    zero_unauthorized_outbound_sockets: zeroSockets
  }

  if (!allPassed) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      digestValid: true,
      allPassed: false,
      checks,
      expectedDigestHex,
      reason: "invariants_failed"
    }
  }

  const sevSnpAttested = Boolean(
    (options?.verifiedHardwareAttestation === true || options?.sevSnpVerified === true) &&
      attestation?.sev_snp_attested !== false
  )
  const measuredBootUki = Boolean(
    (options?.verifiedHardwareAttestation === true || options?.measuredBootUkiVerified === true) &&
      attestation?.measured_boot_uki !== false
  )
  const sigCheck = verifyRuntimeInvariantsSignature(invariants, expectedDigestHex, attestation, options)

  if (sigCheck.present && !sigCheck.valid) {
    return {
      ok: false,
      status: "failed",
      authenticated: false,
      sevSnpAttested,
      measuredBootUki,
      digestValid: true,
      allPassed: true,
      checks,
      expectedDigestHex,
      reason: "invalid_attestation_signature"
    }
  }

  if (!sevSnpAttested || !measuredBootUki || !sigCheck.valid || !sigCheck.keyTrusted) {
    return {
      ok: false,
      status: "unauthenticated_digest",
      authenticated: false,
      sevSnpAttested,
      measuredBootUki,
      digestValid: true,
      allPassed: true,
      checks,
      expectedDigestHex,
      reason: !sigCheck.valid
        ? "unauthenticated_missing_signature"
        : !sigCheck.keyTrusted
          ? "unauthenticated_untrusted_key"
          : "unauthenticated_no_hardware_attestation"
    }
  }

  return {
    ok: true,
    status: "verified",
    authenticated: true,
    sevSnpAttested: true,
    measuredBootUki: true,
    digestValid: true,
    allPassed: true,
    checks,
    expectedDigestHex,
    reason: null
  }
}
