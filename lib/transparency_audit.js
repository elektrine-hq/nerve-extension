/**
 * Independent client-side transparency audit for Elektrine Nerve.
 *
 * Runs inside the offline-signed browser extension (outside `elektrine.com`'s
 * JavaScript trust boundary) against Nerve's statically pinned release, KT,
 * witness, canary ML-DSA-65, and AMD ARK roots.
 */

import { verify as verifyMlDsa65 } from "./ml_dsa65.js"
import {
  RELEASE_PUBLIC_KEYS,
  RELEASE_PQ_PUBLIC_KEYS,
  pinnedTrustForOrigin
} from "./release_key.js"
import {
  FRONTEND_MANIFEST_KT_ADDRESS,
  canonicalManifestJson,
  parseC2spCheckpoint,
  verifyCheckpointWitnesses,
  verifyKtManifestInclusionProof
} from "./code_verify.js"
import {
  getPinnedContinuityManifest,
  savePinnedContinuityManifest,
  verifyContinuityManifest
} from "./continuity.js"

export const PINNED_CANARY_MLDSA65_PUBKEY_SHA256 =
  "343c42e5c2ebbd654a66e5ff9ed6799bd4d5018060cf537193ef1393e1d71dfc"

export const PINNED_AMD_ARK_FINGERPRINTS = Object.freeze({
  Milan: "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
  Genoa: "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
  Turin: "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a"
})

export const MIN_TCB_FLOORS = Object.freeze({
  Milan: { blSpl: 4, teeSpl: 0, snpSpl: 24, ucodeSpl: 213 },
  Genoa: { blSpl: 10, teeSpl: 0, snpSpl: 24, ucodeSpl: 84 },
  Turin: { fmcSpl: 0, blSpl: 4, teeSpl: 0, snpSpl: 4, ucodeSpl: 16 }
})

const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8")
const HEAD_SIGNING_LABEL = encoder.encode("elektrine-kt-head-v1")

const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
const OID_RSA_PSS = "1.2.840.113549.1.1.10"
const OID_SHA384_WITH_RSA = "1.2.840.113549.1.1.12"
const OID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3"
const OID_SHA256 = "2.16.840.1.101.3.4.2.1"
const OID_SHA384 = "2.16.840.1.101.3.4.2.2"
const OID_SHA512 = "2.16.840.1.101.3.4.2.3"
const OID_BASIC_CONSTRAINTS = "2.5.29.19"
const OID_AMD_BL_SPL = "1.3.6.1.4.1.3704.1.3.1"
const OID_AMD_TEE_SPL = "1.3.6.1.4.1.3704.1.3.2"
const OID_AMD_SNP_SPL = "1.3.6.1.4.1.3704.1.3.3"
const OID_AMD_UCODE_SPL = "1.3.6.1.4.1.3704.1.3.8"
const OID_AMD_FMC_SPL = "1.3.6.1.4.1.3704.1.3.9"
const OID_AMD_HWID = "1.3.6.1.4.1.3704.1.4"

const UKI_KIND_TO_PROFILES = Object.freeze({
  mta_relay: ["mx"],
  mta_outbound_relay: ["mx"],
  edge_node: ["edge"],
  maid_node: ["maid", "mx"],
  kt_witness: ["mx", "edge", "witness"],
  dedicated_node: ["node"]
})

function isUkiPinnedForKind(ukiPins, kind, measurementHex) {
  if (!ukiPins || !measurementHex || typeof kind !== "string") return false
  const profiles = UKI_KIND_TO_PROFILES[kind]
  if (!Array.isArray(profiles)) return false
  const norm = String(measurementHex).trim().toLowerCase()
  if (ukiPins.byProfile && ukiPins.byProfile.size > 0) {
    return profiles.some((p) => Boolean(ukiPins.byProfile.get(p)?.has(norm)))
  }
  return Boolean(ukiPins.all?.has(norm))
}

function utf8(s) {
  return encoder.encode(String(s))
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const a of arrays) {
    out.set(a, off)
    off += a.length
  }
  return out
}

function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !b64.trim()) return null
  try {
    const norm = b64.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "")
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4)
    const bin = atob(pad)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

function bytesToHex(bytes) {
  let out = ""
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, "0")
  return out
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i]
  return diff === 0
}

async function sha256Hex(bytes) {
  const d = await crypto.subtle.digest("SHA-256", bytes)
  return bytesToHex(new Uint8Array(d))
}

async function sha512Bytes(bytes) {
  const d = await crypto.subtle.digest("SHA-512", bytes)
  return new Uint8Array(d)
}

async function verifyEd25519(pubB64, msgBytes, sigB64) {
  const pub = base64ToBytes(pubB64)
  const sig = base64ToBytes(sigB64)
  if (!pub || pub.length !== 32 || !sig || sig.length !== 64) return false
  try {
    const key = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"])
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msgBytes)
  } catch {
    return false
  }
}

// --- Minimal strict ASN.1 DER / X.509 / AMD SEV-SNP verifier ----------------

function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) throw new Error("der_eof")
  const tag = bytes[offset]
  const lenByte = bytes[offset + 1]
  let len = 0
  let headerLen = 2
  if (lenByte < 0x80) {
    len = lenByte
  } else {
    const n = lenByte & 0x7f
    if (n === 0 || n > 4 || offset + 2 + n > bytes.length) throw new Error("der_len")
    for (let i = 0; i < n; i += 1) len = (len << 8) | bytes[offset + 2 + i]
    headerLen = 2 + n
  }
  const valueStart = offset + headerLen
  const valueEnd = valueStart + len
  if (valueEnd > bytes.length) throw new Error("der_oob")
  return { tag, valueStart, valueEnd, nextOffset: valueEnd, raw: bytes.subarray(offset, valueEnd), value: bytes.subarray(valueStart, valueEnd) }
}

function readDerChildren(bytes, start, end) {
  const out = []
  let pos = start
  while (pos < end) {
    const c = readDerTlv(bytes, pos)
    out.push(c)
    pos = c.nextOffset
  }
  if (pos !== end) throw new Error("der_trailing")
  return out
}

function parseDerOid(val) {
  const parts = [Math.floor(val[0] / 40), val[0] % 40]
  let acc = 0n
  for (let i = 1; i < val.length; i += 1) {
    const b = val[i]
    acc = (acc << 7n) | BigInt(b & 0x7f)
    if ((b & 0x80) === 0) {
      parts.push(acc.toString())
      acc = 0n
    }
  }
  return parts.join(".")
}

function parseDerUint(der) {
  const tlv = readDerTlv(der, 0)
  if (tlv.tag !== 0x02 || tlv.value.length === 0 || (tlv.value[0] & 0x80)) throw new Error("der_uint")
  let v = 0
  for (const b of tlv.value) v = v * 256 + b
  return v
}

function parseDerTime(tlv) {
  const str = new TextDecoder("ascii").decode(tlv.value)
  if (tlv.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(str)
    if (!m) throw new Error("der_time")
    const yy = Number(m[1])
    return Date.UTC(yy >= 50 ? 1900 + yy : 2000 + yy, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]))
  }
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(str)
  if (!m) throw new Error("der_time")
  return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]))
}

function parseX509(der) {
  const outer = readDerTlv(der, 0)
  const [tbs, sigAlg, sigVal] = readDerChildren(der, outer.valueStart, outer.valueEnd)
  const sigAlgChildren = readDerChildren(der, sigAlg.valueStart, sigAlg.valueEnd)
  const sigAlgOid = parseDerOid(sigAlgChildren[0].value)
  let rsaPssParams = null
  if (sigAlgOid === OID_RSA_PSS) {
    let hashName = "SHA-384"
    let saltLength = 48
    if (sigAlgChildren.length >= 2 && sigAlgChildren[1].tag === 0x30) {
      for (const f of readDerChildren(sigAlgChildren[1].value, 0, sigAlgChildren[1].value.length)) {
        if (f.tag === 0xa0) {
          const oid = parseDerOid(readDerTlv(readDerTlv(f.value, 0).value, 0).value)
          if (oid === OID_SHA256) hashName = "SHA-256"
          else if (oid === OID_SHA384) hashName = "SHA-384"
          else if (oid === OID_SHA512) hashName = "SHA-512"
        } else if (f.tag === 0xa2) {
          saltLength = parseDerUint(f.value)
        }
      }
    }
    rsaPssParams = { hashName, saltLength }
  }
  const tbsFields = readDerChildren(der, tbs.valueStart, tbs.valueEnd)
  let idx = tbsFields[0]?.tag === 0xa0 ? 1 : 0
  const valChildren = readDerChildren(der, tbsFields[idx + 3].valueStart, tbsFields[idx + 3].valueEnd)
  const spki = tbsFields[idx + 5]
  const extensions = new Map()
  let isCa = false
  for (let i = idx + 6; i < tbsFields.length; i += 1) {
    if (tbsFields[i].tag === 0xa3) {
      const extSeq = readDerTlv(der, tbsFields[i].valueStart)
      for (const ext of readDerChildren(der, extSeq.valueStart, extSeq.valueEnd)) {
        const parts = readDerChildren(der, ext.valueStart, ext.valueEnd)
        const oid = parseDerOid(parts[0].value)
        const val = parts[parts.length - 1]
        if (val.tag === 0x04) {
          extensions.set(oid, val.value)
          if (oid === OID_BASIC_CONSTRAINTS) {
            const bcSeq = readDerTlv(val.value, 0)
            const bc = readDerChildren(val.value, bcSeq.valueStart, bcSeq.valueEnd)
            if (bc[0]?.tag === 0x01 && bc[0].value[0] !== 0) isCa = true
          }
        }
      }
    }
  }
  return {
    tbsBytes: tbs.raw,
    spkiBytes: spki.raw,
    sigAlgOid,
    rsaPssParams,
    signatureBytes: sigVal.value.subarray(1),
    notBeforeMs: parseDerTime(valChildren[0]),
    notAfterMs: parseDerTime(valChildren[1]),
    isCa,
    extensions
  }
}

function normalizeRsaSpki(spki) {
  const outer = readDerTlv(spki, 0)
  const children = readDerChildren(spki, outer.valueStart, outer.valueEnd)
  const algOid = parseDerOid(readDerChildren(spki, children[0].valueStart, children[0].valueEnd)[0].value)
  if (algOid === OID_RSA_ENCRYPTION || algOid !== OID_RSA_PSS) return spki
  const rsaAlg = new Uint8Array([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00])
  const body = concatBytes(rsaAlg, children[1].raw)
  const lenBytes = body.length < 0x80 ? new Uint8Array([body.length]) : body.length < 0x100 ? new Uint8Array([0x81, body.length]) : new Uint8Array([0x82, (body.length >> 8) & 0xff, body.length & 0xff])
  return concatBytes(new Uint8Array([0x30]), lenBytes, body)
}

function derEcdsaToP1363(derSig, coordBytes = 48) {
  const seq = readDerTlv(derSig, 0)
  const ints = readDerChildren(derSig, seq.valueStart, seq.valueEnd)
  const out = new Uint8Array(coordBytes * 2)
  for (let i = 0; i < 2; i += 1) {
    let v = ints[i].value
    while (v.length > coordBytes && v[0] === 0) v = v.subarray(1)
    out.set(v, i * coordBytes + (coordBytes - v.length))
  }
  return out
}

async function verifyX509Sig(cert, issuer) {
  if (cert.sigAlgOid === OID_RSA_PSS) {
    const key = await crypto.subtle.importKey("spki", normalizeRsaSpki(issuer.spkiBytes), { name: "RSA-PSS", hash: cert.rsaPssParams?.hashName || "SHA-384" }, false, ["verify"])
    return crypto.subtle.verify({ name: "RSA-PSS", saltLength: cert.rsaPssParams?.saltLength ?? 48 }, key, cert.signatureBytes, cert.tbsBytes)
  }
  if (cert.sigAlgOid === OID_SHA384_WITH_RSA) {
    const key = await crypto.subtle.importKey("spki", normalizeRsaSpki(issuer.spkiBytes), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, false, ["verify"])
    return crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, cert.signatureBytes, cert.tbsBytes)
  }
  if (cert.sigAlgOid === OID_ECDSA_WITH_SHA384) {
    const key = await crypto.subtle.importKey("spki", issuer.spkiBytes, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"])
    return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, key, derEcdsaToP1363(cert.signatureBytes, 48), cert.tbsBytes)
  }
  return false
}

function decodeTcb(bytes, off, gen = "Milan") {
  const s = bytes.subarray(off, off + 8)
  if (s.every((b) => b === 0)) return null
  if (gen === "Turin") {
    return { fmcSpl: s[0], blSpl: s[1], teeSpl: s[2], snpSpl: s[3], ucodeSpl: s[7] }
  }
  return { fmcSpl: null, blSpl: s[0], teeSpl: s[1], snpSpl: s[6], ucodeSpl: s[7] }
}

function tcbOk(tcb, floor) {
  if (!tcb || !floor) return true
  if (typeof floor.fmcSpl === "number" && (typeof tcb.fmcSpl !== "number" || tcb.fmcSpl < floor.fmcSpl)) {
    return false
  }
  return tcb.blSpl >= floor.blSpl && tcb.teeSpl >= floor.teeSpl && tcb.snpSpl >= floor.snpSpl && tcb.ucodeSpl >= floor.ucodeSpl
}

function parseSevSnpReport(reportB64) {
  const bytes = base64ToBytes(reportB64)
  if (!bytes || bytes.length !== 1184) return { ok: false, reason: "invalid_report_length" }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const version = view.getUint32(0, true)
  const policy = view.getBigUint64(8, true)
  const vmpl = view.getUint32(48, true)
  const sigAlgo = view.getUint32(52, true)
  const flags = view.getUint32(72, true)
  if (version < 2 || version > 5) return { ok: false, reason: "unsupported_version" }
  if ((policy & (1n << 19n)) !== 0n) return { ok: false, reason: "debug_enabled" }
  if ((policy & (1n << 18n)) !== 0n) return { ok: false, reason: "migrate_ma_enabled" }
  if (vmpl !== 0 || sigAlgo !== 1 || ((flags >>> 2) & 0x7) !== 0) return { ok: false, reason: "bad_report_flags" }
  const measurement = bytes.slice(144, 192)
  const chipId = bytes.slice(0x1a0, 0x1e0)
  if (measurement.every((b) => b === 0) || chipId.every((b) => b === 0)) return { ok: false, reason: "zero_measurement_or_chip" }
  return {
    ok: true,
    version,
    rawBytes: bytes,
    signedBody: bytes.subarray(0, 672),
    reportData: bytes.slice(80, 144),
    measurementHex: bytesToHex(measurement),
    chipId,
    currentTcb: decodeTcb(bytes, 0x38),
    reportedTcb: { blSpl: bytes[0x180], teeSpl: bytes[0x181], snpSpl: bytes[0x186], ucodeSpl: bytes[0x187] },
    committedTcb: decodeTcb(bytes, 0x1e0),
    launchTcb: decodeTcb(bytes, 0x1f0)
  }
}

async function verifySevSnpChain(parsed, certs, opts = {}) {
  const gen = certs?.generation
  const arkPins = opts?.pinnedArkFingerprints || PINNED_AMD_ARK_FINGERPRINTS
  const expectedArk = gen ? arkPins[gen] : null
  const floor = gen ? MIN_TCB_FLOORS[gen] : null
  if (!expectedArk || !floor) return { ok: false, reason: "unpinned_generation" }
  const currentTcb = decodeTcb(parsed.rawBytes, 0x38, gen)
  const reportedTcb = decodeTcb(parsed.rawBytes, 0x180, gen) || { blSpl: 0, teeSpl: 0, snpSpl: 0, ucodeSpl: 0 }
  const committedTcb = decodeTcb(parsed.rawBytes, 0x1e0, gen)
  const launchTcb = decodeTcb(parsed.rawBytes, 0x1f0, gen)
  if (!tcbOk(currentTcb, floor)) return { ok: false, reason: "current_tcb_floor_failed" }
  if (!tcbOk(committedTcb, floor) || !tcbOk(launchTcb, floor)) return { ok: false, reason: "tcb_floor_failed" }
  const reportedFloor = gen === "Milan" && committedTcb && launchTcb && floor.snpSpl === 24 ? { ...floor, snpSpl: 23 } : floor
  if (!tcbOk(reportedTcb, reportedFloor)) return { ok: false, reason: "reported_tcb_floor_failed" }

  const arkDer = base64ToBytes(certs.ark_der_b64)
  const askDer = base64ToBytes(certs.ask_der_b64)
  const vcekDer = base64ToBytes(certs.vcek_der_b64)
  if (!arkDer || !askDer || !vcekDer) return { ok: false, reason: "missing_certs" }
  if ((await sha256Hex(arkDer)) !== expectedArk) return { ok: false, reason: "ark_fingerprint_mismatch" }

  const now = Date.now()
  let ark, ask, vcek
  try {
    ark = parseX509(arkDer)
    ask = parseX509(askDer)
    vcek = parseX509(vcekDer)
  } catch {
    return { ok: false, reason: "invalid_x509" }
  }
  if (!ark.isCa || !ask.isCa || vcek.isCa) return { ok: false, reason: "invalid_ca" }
  for (const c of [ark, ask, vcek]) {
    if (now < c.notBeforeMs || now > c.notAfterMs) return { ok: false, reason: "cert_expired" }
  }
  try {
    if (!(await verifyX509Sig(ark, ark)) || !(await verifyX509Sig(ask, ark)) || !(await verifyX509Sig(vcek, ask))) {
      return { ok: false, reason: "cert_chain_sig_invalid" }
    }
    const hwid = vcek.extensions.get(OID_AMD_HWID)
    if (gen === "Turin") {
      for (let i = 8; i < parsed.chipId.length; i += 1) {
        if (parsed.chipId[i] !== 0) return { ok: false, reason: "invalid_turin_chip_id_padding" }
      }
    }
    const expectedHwid = gen === "Turin" ? parsed.chipId.subarray(0, 8) : parsed.chipId
    if (!hwid || !bytesEqual(hwid, expectedHwid)) return { ok: false, reason: "hwid_mismatch" }
    const t = reportedTcb
    if (
      parseDerUint(vcek.extensions.get(OID_AMD_BL_SPL)) !== t.blSpl ||
      parseDerUint(vcek.extensions.get(OID_AMD_TEE_SPL)) !== t.teeSpl ||
      parseDerUint(vcek.extensions.get(OID_AMD_SNP_SPL)) !== t.snpSpl ||
      parseDerUint(vcek.extensions.get(OID_AMD_UCODE_SPL)) !== t.ucodeSpl ||
      (gen === "Turin" &&
        (vcek.extensions.get(OID_AMD_FMC_SPL) == null ||
          parseDerUint(vcek.extensions.get(OID_AMD_FMC_SPL)) !== t.fmcSpl))
    ) {
      return { ok: false, reason: "vcek_tcb_mismatch" }
    }

    const rLe = parsed.rawBytes.subarray(672, 744)
    const sLe = parsed.rawBytes.subarray(744, 816)
    for (let i = 48; i < 72; i += 1) {
      if (rLe[i] !== 0 || sLe[i] !== 0) return { ok: false, reason: "bad_p384_sig" }
    }
    const p1363 = new Uint8Array(96)
    for (let i = 0; i < 48; i += 1) {
      p1363[i] = rLe[47 - i]
      p1363[48 + i] = sLe[47 - i]
    }
    const vcekKey = await crypto.subtle.importKey("spki", vcek.spkiBytes, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"])
    const valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, vcekKey, p1363, parsed.signedBody)
    return valid ? { ok: true, generation: gen } : { ok: false, reason: "invalid_report_sig" }
  } catch {
    return { ok: false, reason: "cert_or_crypto_error" }
  }
}

const LIVE_FLEET_KINDS = new Set([
  "mta_relay",
  "mta_outbound_relay",
  "edge_node",
  "maid_node",
  "kt_witness",
  "monarch_oracle"
])

function isExplicitV1ReportDataVersion(ver) {
  return ver === 1 || ver === "1" || String(ver || "").trim().toLowerCase() === "v1"
}

export async function expectedReportData(entry) {
  const kind = entry?.kind || ""
  const pub = entry?.public_key || ""
  const subject = entry?.subject || ""
  const bootId = entry?.boot_id || ""
  let manifest = {}
  try {
    if (typeof entry?.manifest_json === "string") manifest = JSON.parse(entry.manifest_json) || {}
  } catch {
    manifest = {}
  }
  const role = manifest.role || ""
  const ver = entry?.sev_snp_report_data_version ?? manifest.sev_snp_report_data_version

  // Reject v1 REPORT_DATA downgrade on all live fleet entries; require domain-separated v2/v3.
  if (LIVE_FLEET_KINDS.has(kind) && isExplicitV1ReportDataVersion(ver)) {
    return []
  }

  if (kind === "maid_node") {
    const ap = entry?.attestation_pubkey || manifest.attestation_pubkey || ""
    const bin = entry?.binary_sha256 || manifest.agent_sha256 || ""
    if (ap && bin) {
      return [await sha512Bytes(concatBytes(utf8("maid-sev-snp-v2\0"), utf8(pub), utf8("\0"), utf8(ap), utf8("\0"), utf8(bin)))]
    }
    return []
  }
  if (kind === "mta_relay") {
    if (bootId) {
      return [await sha512Bytes(concatBytes(utf8("mta-inbound-sev-snp-v2\0"), utf8(pub), utf8("\0"), utf8(subject), utf8("\0"), utf8(role), utf8("\0"), utf8(bootId)))]
    }
    return []
  }
  if (kind === "mta_outbound_relay") {
    if (bootId) {
      const seal = entry?.seal_key_sha256 || manifest.seal_key_sha256 || ""
      return [await sha512Bytes(concatBytes(utf8("mta-outbound-sev-snp-v2\0"), utf8(pub), utf8("\0"), utf8(subject), utf8("\0"), utf8(role), utf8("\0"), utf8(bootId), utf8("\0"), utf8(seal)))]
    }
    return []
  }
  if (kind === "edge_node") {
    const zero = "0".repeat(64)
    const site = String(manifest.site_name || subject).trim().toLowerCase()
    const ech = String(entry?.ech_sha256 || manifest.ech_sha256 || zero).toLowerCase()
    const ohttp = String(entry?.ohttp_sha256 || manifest.ohttp_sha256 || zero).toLowerCase()
    const tls = String(entry?.tls_spki_sha256 || manifest.tls_spki_sha256 || "").toLowerCase()
    if (tls) {
      return [await sha512Bytes(concatBytes(utf8("elektrine-edge-sev-snp-v3\0"), utf8(pub), utf8("\0"), utf8(site), utf8("\0"), utf8(bootId), utf8("\0"), utf8(ech), utf8("\0"), utf8(ohttp), utf8("\0"), utf8(tls)))]
    }
    if (bootId || ech !== zero || ohttp !== zero) {
      return [await sha512Bytes(concatBytes(utf8("elektrine-edge-sev-snp-v2\0"), utf8(pub), utf8("\0"), utf8(site), utf8("\0"), utf8(bootId), utf8("\0"), utf8(ech), utf8("\0"), utf8(ohttp)))]
    }
    return []
  }
  if (kind === "dedicated_node") {
    const host = String(manifest.hostname || subject || "").trim().replace(/\.+$/, "").toLowerCase()
    const roleMask = String(entry?.role_mask_digest || manifest.role_mask_digest || "").trim().toLowerCase()
    const isolationLevel = String(entry?.isolation_level || manifest.isolation_level || "").trim().toLowerCase()
    const adminMode = String(entry?.control_plane_admin_mode || manifest.control_plane_admin_mode || "").trim().toLowerCase()
    if (host && bootId && roleMask) {
      if (isolationLevel || adminMode) {
        return [
          await sha512Bytes(
            concatBytes(
              utf8("elektrine-dedicated-node-sev-snp-v2\0"),
              utf8(pub),
              utf8("\0"),
              utf8(host),
              utf8("\0"),
              utf8(bootId),
              utf8("\0"),
              utf8(roleMask),
              utf8("\0"),
              utf8(isolationLevel),
              utf8("\0"),
              utf8(adminMode)
            )
          )
        ]
      }
      return [await sha512Bytes(concatBytes(utf8("elektrine-dedicated-node-sev-snp-v1\0"), utf8(pub), utf8("\0"), utf8(host), utf8("\0"), utf8(bootId), utf8("\0"), utf8(roleMask)))]
    }
    return []
  }
  if (kind === "host_node") {
    const host = String(manifest.hostname || subject || "").trim().toLowerCase()
    if (host && bootId) {
      return [await sha512Bytes(concatBytes(utf8("elektrine-host-sev-snp-v1\0"), utf8(pub), utf8("\0"), utf8(host), utf8("\0"), utf8(bootId)))]
    }
    return []
  }
  return []
}

async function fetchBytes(fetchImpl, origin, path) {
  const url = `${origin}${path}`
  try {
    const res = await fetchImpl(url, { credentials: "omit", cache: "no-store" })
    const buf = await res.arrayBuffer()
    return { ok: res.ok, status: res.status, bytes: new Uint8Array(buf) }
  } catch (err) {
    return { ok: false, status: 0, bytes: new Uint8Array(), error: err?.message || String(err) }
  }
}

function hasPgpArmor(bytes) {
  const text = decoder.decode(bytes)
  return text.includes("-----BEGIN PGP SIGNATURE-----") && text.includes("-----END PGP SIGNATURE-----")
}

async function verifyKtHeadSig(head) {
  const pub = base64ToBytes(head?.public_key)
  const root = base64ToBytes(head?.root)
  const sig = base64ToBytes(head?.signature)
  const size = Number(head?.size)
  const ts = Number(head?.timestamp)
  if (!pub || pub.length !== 32 || !root || root.length !== 32 || !sig || sig.length !== 64 || !Number.isSafeInteger(size) || !Number.isSafeInteger(ts)) {
    return false
  }
  const msg = new Uint8Array(HEAD_SIGNING_LABEL.length + 8 + 32 + 8)
  const view = new DataView(msg.buffer)
  msg.set(HEAD_SIGNING_LABEL, 0)
  view.setBigUint64(HEAD_SIGNING_LABEL.length, BigInt(size), false)
  msg.set(root, HEAD_SIGNING_LABEL.length + 8)
  view.setBigUint64(HEAD_SIGNING_LABEL.length + 8 + 32, BigInt(ts), false)
  return verifyEd25519(head.public_key, msg, head.signature)
}

function parseIsoDateUtc(dateStr, endOfDay = false) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || "").trim())
  if (!m) return NaN
  const y = Number(m[1])
  const mo = Number(m[2])
  const d = Number(m[3])
  const ms = endOfDay
    ? Date.UTC(y, mo - 1, d, 23, 59, 59, 999)
    : Date.UTC(y, mo - 1, d, 0, 0, 0, 0)
  const check = new Date(ms)
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() !== mo - 1 ||
    check.getUTCDate() !== d
  ) {
    return NaN
  }
  return ms
}

export function parseSignedCanaryValidity(markdownText, nowMs = Date.now()) {
  const text = String(markdownText || "")
  const validMatch = /^[ \t]*Valid\s+until:\s*(\d{4}-\d{2}-\d{2})[ \t]*$/im.exec(text)
  if (!validMatch) return { valid: false, reason: "missing_valid_until" }
  const expiryMs = parseIsoDateUtc(validMatch[1], true)
  if (!Number.isFinite(expiryMs)) return { valid: false, reason: "invalid_valid_until" }

  const pubMatch = /^[ \t]*Published:\s*(\d{4}-\d{2}-\d{2})[ \t]*$/im.exec(text)
  let published = null
  if (pubMatch) {
    const pubMs = parseIsoDateUtc(pubMatch[1], false)
    if (!Number.isFinite(pubMs) || pubMs > expiryMs || pubMs > nowMs + 86_400_000) {
      return { valid: false, reason: "invalid_published_date" }
    }
    published = pubMatch[1]
  }
  const fresh = expiryMs >= nowMs
  return {
    valid: fresh,
    validUntil: validMatch[1],
    published,
    expiryMs,
    reason: fresh ? null : "expired"
  }
}

async function fetchAndVerifyKtInclusion({
  fetchImpl,
  origin,
  head,
  address,
  fingerprint,
  embeddedProof = null,
  expectedPosition = null
}) {
  if (!head) return { ok: false, reason: "no_verified_kt_head" }
  if (embeddedProof) {
    return verifyKtManifestInclusionProof({
      proof: embeddedProof,
      head,
      address,
      fingerprint,
      expectedPosition
    })
  }
  const params = new URLSearchParams({
    address: String(address || ""),
    fingerprint: String(fingerprint || ""),
    size: String(head.size)
  })
  const proofRes = await fetchBytes(fetchImpl, origin, `/api/kt/proof?${params}`)
  if (!proofRes.ok) {
    return { ok: false, reason: `proof_http_${proofRes.status || "err"}` }
  }
  try {
    const proof = JSON.parse(decoder.decode(proofRes.bytes))
    return verifyKtManifestInclusionProof({
      proof,
      head,
      address,
      fingerprint,
      expectedPosition
    })
  } catch {
    return { ok: false, reason: "invalid_proof_json" }
  }
}

/**
 * Runs a complete, independent cryptographic transparency audit against `origin`
 * using Nerve's statically pinned keys and AMD ARK roots.
 */
export async function runNerveTransparencyAudit(
  origin,
  {
    fetchImpl = globalThis.fetch,
    nowMs = Date.now(),
    continuityStore = null,
    releaseEdKeys: overrideReleaseEdKeys = null,
    releasePqKeys: overrideReleasePqKeys = null,
    ktLogPublicKey: overrideKtLogPublicKey = undefined,
    canaryPqPubKeySha256 = PINNED_CANARY_MLDSA65_PUBKEY_SHA256,
    pinnedArkFingerprints = null
  } = {}
) {
  const cleanOrigin = String(origin || "https://elektrine.com").trim().replace(/\/+$/, "")
  const started = Date.now()
  const trust = pinnedTrustForOrigin(cleanOrigin)
  const checks = []
  const add = (id, title, status, summary) => checks.push({ id, title, status, summary })

  const releaseEdKeys = Array.isArray(overrideReleaseEdKeys)
    ? overrideReleaseEdKeys
    : trust.publicKeys.length > 0
      ? trust.publicKeys
      : RELEASE_PUBLIC_KEYS
  const releasePqKeyStrings = Array.isArray(overrideReleasePqKeys)
    ? overrideReleasePqKeys
    : trust.pqPublicKeys.length > 0
      ? trust.pqPublicKeys
      : RELEASE_PQ_PUBLIC_KEYS
  const releasePqKeys = releasePqKeyStrings.map(base64ToBytes).filter(Boolean)
  const pinnedKtKey =
    overrideKtLogPublicKey !== undefined ? overrideKtLogPublicKey : trust.ktLogPublicKey

  // 1. Pinned Canary ML-DSA-65 Public Key
  let canaryPqPub = null
  const pqPemRes = await fetchBytes(fetchImpl, cleanOrigin, "/canary-key.mldsa65.pem")
  if (!pqPemRes.ok) {
    add("canary-pq-key", "Pinned Canary ML-DSA-65 Key", "fail", `HTTP ${pqPemRes.status || "ERR"}`)
  } else {
    const der = base64ToBytes(decoder.decode(pqPemRes.bytes).replace(/-----[^-]+-----/g, ""))
    const rawPub = der && der.length >= 1952 ? der.subarray(der.length - 1952) : null
    const hash = rawPub ? await sha256Hex(rawPub) : ""
    if (hash === canaryPqPubKeySha256) {
      canaryPqPub = rawPub
      add("canary-pq-key", "Pinned Canary ML-DSA-65 Key", "pass", `SHA-256 matches pinned key (${hash.slice(0, 16)}…)`)
    } else {
      add("canary-pq-key", "Pinned Canary ML-DSA-65 Key", "fail", "Served ML-DSA-65 public key does not match pinned SHA-256")
    }
  }

  // 2. Signing Keys Ledger
  const [keysRes, keysAscRes, keysPqRes] = await Promise.all([
    fetchBytes(fetchImpl, cleanOrigin, "/api/transparency/keys"),
    fetchBytes(fetchImpl, cleanOrigin, "/api/transparency/keys.asc"),
    fetchBytes(fetchImpl, cleanOrigin, "/api/transparency/keys.mldsa65.sig")
  ])
  if (!keysRes.ok) {
    add("signing-keys", "Signing Keys Ledger", "fail", `HTTP ${keysRes.status || "ERR"}`)
  } else {
    const pqOk = Boolean(canaryPqPub && keysPqRes.ok && verifyMlDsa65(keysPqRes.bytes, keysRes.bytes, canaryPqPub))
    const ascOk = keysAscRes.ok && hasPgpArmor(keysAscRes.bytes)
    add("signing-keys", "Signing Keys Ledger (ML-DSA-65 + .asc)", pqOk && ascOk ? "pass" : "fail", pqOk && ascOk ? "ML-DSA-65 verified · OpenPGP .asc armor present" : `Failed (mldsa65=${pqOk}, ascArmor=${ascOk})`)
  }

  // 3. Pinned UKI Measurements
  let ukiPins = null
  const [pinsRes, pinsAscRes, pinsPqRes] = await Promise.all([
    fetchBytes(fetchImpl, cleanOrigin, "/api/attestations/uki-pins"),
    fetchBytes(fetchImpl, cleanOrigin, "/api/attestations/uki-pins.asc"),
    fetchBytes(fetchImpl, cleanOrigin, "/api/attestations/uki-pins.mldsa65.sig")
  ])
  if (!pinsRes.ok) {
    add("uki-pins", "Pinned UKI Measurements", "fail", `HTTP ${pinsRes.status || "ERR"}`)
  } else {
    const pqOk = Boolean(canaryPqPub && pinsPqRes.ok && verifyMlDsa65(pinsPqRes.bytes, pinsRes.bytes, canaryPqPub))
    const ascOk = pinsAscRes.ok && hasPgpArmor(pinsAscRes.bytes)
    if (pqOk) {
      try {
        const parsed = JSON.parse(decoder.decode(pinsRes.bytes))
        const all = new Set()
        const byProfile = new Map()
        for (const item of parsed.measurements || []) {
          const hex = String(item?.measurement || "").trim().toLowerCase()
          if (hex.length !== 96) continue
          all.add(hex)
          const profile = String(item?.profile || "").trim().toLowerCase()
          if (profile) {
            if (!byProfile.has(profile)) byProfile.set(profile, new Set())
            byProfile.get(profile).add(hex)
          }
        }
        ukiPins = { all, byProfile }
      } catch {}
    }
    const ok = Boolean(pqOk && ascOk && ukiPins && ukiPins.all.size > 0)
    add("uki-pins", "Pinned UKI Measurements (ML-DSA-65 + .asc)", ok ? "pass" : "fail", ok ? `${ukiPins.all.size} pinned measurement(s) verified (ML-DSA-65 · .asc armor present)` : `Failed (mldsa65=${pqOk}, ascArmor=${ascOk})`)
  }

  // 4. Warrant Canary (validity dates parsed directly from ML-DSA-65-signed /canary/current.md)
  const [canaryRes, canaryPqRes] = await Promise.all([
    fetchBytes(fetchImpl, cleanOrigin, "/canary/current.md"),
    fetchBytes(fetchImpl, cleanOrigin, "/canary/current.md.mldsa65.sig")
  ])
  if (!canaryRes.ok) {
    add("canary", "Warrant Canary", "fail", `HTTP ${canaryRes.status || "ERR"}`)
  } else {
    const pqOk = Boolean(canaryPqPub && canaryPqRes.ok && verifyMlDsa65(canaryPqRes.bytes, canaryRes.bytes, canaryPqPub))
    const validity = pqOk ? parseSignedCanaryValidity(decoder.decode(canaryRes.bytes), nowMs) : { valid: false, reason: "unverified_signature" }
    const fresh = validity.valid === true
    add(
      "canary",
      "Warrant Canary (ML-DSA-65 + Freshness)",
      pqOk && fresh ? "pass" : "fail",
      pqOk && fresh
        ? `ML-DSA-65 verified, valid until ${validity.validUntil}`
        : `Failed (mldsa65=${pqOk}, fresh=${fresh}${validity.reason ? `, reason=${validity.reason}` : ""})`
    )
  }

  // 5. Key Transparency Head + C2SP Witness Quorum
  let verifiedHead = null
  const [headRes, cpRes] = await Promise.all([
    fetchBytes(fetchImpl, cleanOrigin, "/api/kt/head"),
    fetchBytes(fetchImpl, cleanOrigin, "/api/kt/checkpoint")
  ])
  if (!headRes.ok) {
    add("kt-head", "Key Transparency Tree Head", "fail", `HTTP ${headRes.status || "ERR"}`)
  } else {
    try {
      const head = JSON.parse(decoder.decode(headRes.bytes))
      const sigOk = await verifyKtHeadSig(head)
      const pinOk = Boolean(pinnedKtKey && head.public_key === pinnedKtKey)
      if (sigOk && pinOk) {
        verifiedHead = head
      }
      add(
        "kt-head",
        "Key Transparency Tree Head (Ed25519)",
        sigOk && pinOk ? "pass" : "fail",
        sigOk && pinOk
          ? `Tree #${head.size} verified against pinned KT key`
          : `Failed (sig=${sigOk}, pinMatch=${pinOk})`
      )
    } catch {
      add("kt-head", "Key Transparency Tree Head", "fail", "Invalid JSON")
    }
  }

  if (cpRes.ok) {
    const noteText = decoder.decode(cpRes.bytes)
    const parsed = parseC2spCheckpoint(noteText)
    const witnesses = trust.witnesses.length > 0 ? trust.witnesses : verifiedHead?.witnesses || []
    const quorum = trust.witnessQuorum > 0 ? trust.witnessQuorum : Number(verifiedHead?.witness_quorum || 0)
    if (!parsed) {
      add("kt-witnesses", "C2SP Witness Checkpoint", "fail", "Malformed checkpoint note")
    } else if (!verifiedHead) {
      add("kt-witnesses", "C2SP Witness Checkpoint", "fail", "Cannot verify checkpoint without a pinned KT tree head")
    } else if (quorum <= 0 || witnesses.length === 0) {
      add("kt-witnesses", "C2SP Witness Checkpoint", "warn", `Checkpoint #${parsed.tree_size ?? "?"} parsed (no witness quorum pinned for this origin)`)
    } else {
      const wOk = await verifyCheckpointWitnesses(noteText, trust.ktOrigin || verifiedHead?.origin, witnesses, quorum, Math.floor(nowMs / 1000), verifiedHead)
      add("kt-witnesses", "C2SP Witness Checkpoint", wOk ? "pass" : "fail", wOk ? `Quorum ${quorum}/${witnesses.length} verified on tree #${parsed.tree_size ?? verifiedHead?.size ?? "?"}` : "Witness quorum failed")
    }
  } else {
    add("kt-witnesses", "C2SP Witness Checkpoint", "fail", `HTTP ${cpRes.status || "ERR"}`)
  }

  // 6. Live AMD SEV-SNP Hardware Attestations
  const [logRes, monarchRes] = await Promise.all([
    fetchBytes(fetchImpl, cleanOrigin, "/api/attestations/log?limit=25&include_reports=1"),
    fetchBytes(fetchImpl, cleanOrigin, "/health/monarch")
  ])
  if (!logRes.ok) {
    add("sev-snp", "AMD SEV-SNP Fleet Attestations", "fail", `HTTP ${logRes.status || "ERR"}`)
  } else {
    try {
      const entries = JSON.parse(decoder.decode(logRes.bytes))?.entries || []
      if (!Array.isArray(entries) || entries.length === 0) {
        add("sev-snp", "AMD SEV-SNP Fleet Attestations", "fail", "No SEV-SNP fleet attestation entries returned")
      } else {
        const latest = new Map()
        for (const e of entries) {
          const k = `${e.kind}:${e.subject}`
          if (!latest.has(k)) latest.set(k, e)
        }
        let verifiedSevSnpCount = 0
        for (const entry of latest.values()) {
          const title = `Hardware · ${entry.kind} (${entry.subject})`
          if (!entry.sev_snp_report) {
            add(`hw-${entry.kind}-${entry.subject}`, title, entry.amd_sev_snp ? "fail" : "warn", entry.amd_sev_snp ? "Claims SEV-SNP without report" : "RAM-only self-attested (No SEV-SNP)")
            continue
          }
          const parsed = parseSevSnpReport(entry.sev_snp_report)
          if (!parsed.ok) {
            add(`hw-${entry.kind}-${entry.subject}`, title, "fail", `Report rejected (${parsed.reason})`)
            continue
          }
          const expectedRds = await expectedReportData(entry)
          const rdOk = expectedRds.length > 0 && expectedRds.some((exp) => bytesEqual(parsed.reportData, exp))
          const certsRes = await fetchBytes(fetchImpl, cleanOrigin, `/api/attestations/log/${entry.kt_position}/certs`)
          let chain = { ok: false, reason: `certs_http_${certsRes.status}` }
          if (certsRes.ok) {
            try {
              chain = await verifySevSnpChain(
                parsed,
                JSON.parse(decoder.decode(certsRes.bytes)),
                pinnedArkFingerprints ? { pinnedArkFingerprints } : {}
              )
            } catch {
              chain = { ok: false, reason: "invalid_certs_json" }
            }
          }
          let manifestOk = false
          if (typeof entry.manifest_json === "string" && entry.manifest_json.length > 0 && typeof entry.manifest_fingerprint === "string") {
            const computedFp = `manifest:${await sha256Hex(utf8(entry.manifest_json))}`
            if (entry.manifest_fingerprint.trim().toLowerCase() === computedFp) {
              try {
                const m = JSON.parse(entry.manifest_json)
                const mPub = m?.wg_public_key || m?.public_key || ""
                const mHost = String(m?.site_name || m?.hostname || "").trim().toLowerCase()
                const eSubj = String(entry.subject || "").trim().toLowerCase()
                const pubOk = !entry.public_key || mPub === entry.public_key
                const hostOk = !mHost || mHost === eSubj
                const measOk = !m?.sev_snp_measurement || String(m.sev_snp_measurement).trim().toLowerCase() === parsed.measurementHex
                manifestOk = pubOk && hostOk && measOk
              } catch {
                manifestOk = false
              }
            }
          }
          const ktCheck = await fetchAndVerifyKtInclusion({
            fetchImpl,
            origin: cleanOrigin,
            head: verifiedHead,
            address: entry.kt_address,
            fingerprint: entry.manifest_fingerprint,
            embeddedProof: entry.kt_proof || null,
            expectedPosition: Number.isSafeInteger(entry.kt_position) ? entry.kt_position : null
          })
          const ktOk = ktCheck.ok === true
          // Strictly restrict per-VM UKI pin exemptions to `entry.kind === "dedicated_node"`
          // and disk-backed `entry.kind === "host_node"`, downgrading unpinned dedicated/host
          // entries to "warn" instead of "pass". Fleet roles (`mta_relay`, `mta_outbound_relay`,
          // `edge_node`, `maid_node`, `kt_witness`) MUST always match an ML-DSA-65 signed UKI pin.
          const isDedicatedEntry = entry.kind === "dedicated_node"
          const isHostEntry = entry.kind === "host_node"
          const inStaticPins = isHostEntry
            ? false
            : isUkiPinnedForKind(ukiPins, entry.kind, parsed.measurementHex)
          const hwOk = rdOk && chain.ok && manifestOk && ktOk
          const status =
            hwOk && inStaticPins
              ? "pass"
              : hwOk && (isDedicatedEntry || isHostEntry)
                ? "warn"
                : "fail"
          if (status === "pass") {
            verifiedSevSnpCount += 1
          }
          add(
            `hw-${entry.kind}-${entry.subject}`,
            title,
            status,
            status === "pass"
              ? `AMD ${chain.generation} ARK->VCEK P-384 + REPORT_DATA + UKI pin + manifest + KT inclusion (KT #${entry.kt_position})`
              : status === "warn"
                ? `AMD ${chain.generation} ARK->VCEK P-384 + REPORT_DATA + manifest + KT inclusion · unpinned ${isHostEntry ? "host_node" : "dedicated_node"} measurement (KT #${entry.kt_position})`
                : `Failed (rd=${rdOk}, chain=${chain.reason || "ok"}, manifest=${manifestOk}, kt=${ktCheck.reason || "ok"}, ukiPin=${inStaticPins})`
          )
        }
        if (verifiedSevSnpCount === 0) {
          add("sev-snp", "AMD SEV-SNP Fleet Attestations", "fail", "No AMD SEV-SNP hardware-attested nodes verified")
        }
      }
    } catch (err) {
      add("sev-snp", "AMD SEV-SNP Fleet Attestations", "fail", err?.message || "parse_error")
    }
  }

  if (monarchRes.ok) {
    try {
      const m = JSON.parse(decoder.decode(monarchRes.bytes))
      const st = m.status === "unsealed" && m.quorum_met ? "pass" : m.status === "not_configured" ? "warn" : "fail"
      add("monarch", "Monarch Key Servers", st, `${m.status} · ${m.unsealed_nodes ?? 0}/${m.total_nodes ?? 0} unsealed · ${m.sev_snp_nodes ?? 0} SEV-SNP`)
    } catch {
      add("monarch", "Monarch Key Servers", "fail", "Invalid JSON")
    }
  } else if (monarchRes.status !== 404) {
    add("monarch", "Monarch Key Servers", "fail", `HTTP ${monarchRes.status || "ERR"}`)
  }

  // 7. Frontend Build Manifest & Continuity Manifest
  const [buildRes, contRes, sumsRes, sumsSigRes, sumsPqRes] = await Promise.all([
    fetchBytes(fetchImpl, cleanOrigin, "/.well-known/elektrine-build.json"),
    fetchBytes(fetchImpl, cleanOrigin, "/.well-known/elektrine-continuity.json"),
    fetchBytes(fetchImpl, cleanOrigin, "/elektrined/SHA256SUMS"),
    fetchBytes(fetchImpl, cleanOrigin, "/elektrined/SHA256SUMS.sig"),
    fetchBytes(fetchImpl, cleanOrigin, "/elektrined/SHA256SUMS.mldsa65.sig")
  ])

  const pqReleaseRequired = releasePqKeys.length > 0

  if (buildRes.ok) {
    try {
      const build = JSON.parse(decoder.decode(buildRes.bytes))
      const expectedSha = String(build.manifest_sha256 || "").toLowerCase().replace(/^manifest:/, "")
      const sortedAssets = {}
      for (const k of Object.keys(build.assets || {}).sort()) sortedAssets[k] = build.assets[k]
      const alg = typeof build.algorithm === "string" && build.algorithm ? build.algorithm : "sha384"
      const cand1 = await sha256Hex(utf8(JSON.stringify({ algorithm: alg, assets: sortedAssets, format: "elektrine-frontend-manifest-v1" })))
      const cand2 = await sha256Hex(utf8(canonicalManifestJson(build)))
      const hashOk = Boolean(expectedSha && (cand1 === expectedSha || cand2 === expectedSha))
      let edOk = false
      let pqOk = false
      let signedMatchesAssets = false
      const hasSigned = Boolean(build.signed?.manifest)
      if (hasSigned) {
        const msg = utf8(build.signed.manifest)
        try {
          const signedObj = JSON.parse(build.signed.manifest)
          const sAssets = {}
          for (const k of Object.keys(signedObj?.assets || {}).sort()) sAssets[k] = signedObj.assets[k]
          const sAlg = typeof signedObj?.algorithm === "string" && signedObj.algorithm ? signedObj.algorithm : alg
          const sCand1 = await sha256Hex(utf8(JSON.stringify({ algorithm: sAlg, assets: sAssets, format: "elektrine-frontend-manifest-v1" })))
          const sCand2 = await sha256Hex(utf8(canonicalManifestJson(signedObj)))
          signedMatchesAssets = Boolean(expectedSha && (sCand1 === expectedSha || sCand2 === expectedSha))
        } catch {
          signedMatchesAssets = false
        }
        for (const k of releaseEdKeys) {
          if (await verifyEd25519(k, msg, build.signed.signature)) edOk = true
        }
        if (build.signed.pq_signature) {
          const sigBytes = base64ToBytes(build.signed.pq_signature)
          pqOk = Boolean(sigBytes && releasePqKeys.some((pk) => verifyMlDsa65(sigBytes, msg, pk)))
        }
      }
      const pqPass = pqReleaseRequired ? pqOk : (!build.signed?.pq_signature || pqOk)
      let ktOk = false
      let ktReason = "no_verified_kt_head"
      if (verifiedHead && hashOk) {
        const claimedFp = typeof build.kt?.fingerprint === "string" ? build.kt.fingerprint.trim().toLowerCase() : null
        const allowedFps = Array.from(new Set([`manifest:${expectedSha}`, `manifest:${cand1}`, `manifest:${cand2}`]))
        if (claimedFp && !allowedFps.includes(claimedFp)) {
          ktOk = false
          ktReason = "fingerprint_mismatch"
        } else {
          const fpCandidates = claimedFp ? [claimedFp] : allowedFps
          for (const fp of fpCandidates) {
            const check = await fetchAndVerifyKtInclusion({
              fetchImpl,
              origin: cleanOrigin,
              head: verifiedHead,
              address: FRONTEND_MANIFEST_KT_ADDRESS,
              fingerprint: fp,
              embeddedProof: build.kt?.proof || null
            })
            if (check.ok) {
              ktOk = true
              ktReason = "ok"
              break
            }
            ktReason = check.reason || "kt_inclusion_failed"
          }
        }
      }
      const ok = hashOk && signedMatchesAssets && edOk && pqPass && ktOk
      const status = ok ? "pass" : "fail"
      add(
        "build-manifest",
        "Frontend Build Manifest (Offline Ed25519 + ML-DSA-65 + KT)",
        status,
        ok
          ? `Canonical SHA-256 + offline Ed25519${pqOk ? " + ML-DSA-65" : ""} + KT inclusion verified (${FRONTEND_MANIFEST_KT_ADDRESS})`
          : `Failed (hash=${hashOk}, signedMatch=${signedMatchesAssets}, ed25519=${edOk}, mldsa65=${pqOk}, kt=${ktOk ? "ok" : ktReason})`
      )
    } catch {
      add("build-manifest", "Frontend Build Manifest", "fail", "Invalid JSON")
    }
  } else {
    add("build-manifest", "Frontend Build Manifest", "fail", `HTTP ${buildRes.status || "ERR"}`)
  }

  if (contRes.ok) {
    try {
      const m = JSON.parse(decoder.decode(contRes.bytes))
      const pinnedState = await getPinnedContinuityManifest(cleanOrigin, continuityStore)
      const verified = verifyContinuityManifest(m, {
        origin: cleanOrigin,
        nowMs,
        pinnedState,
        trustedEd25519Keys: releaseEdKeys,
        trustedPqKeys: releasePqKeyStrings,
        requirePq: releasePqKeyStrings.length > 0
      })
      if (verified.ok) {
        await savePinnedContinuityManifest(
          cleanOrigin,
          {
            origin: cleanOrigin,
            manifest: verified.manifest,
            sequence: verified.sequence,
            signedBy: verified.signedBy,
            pqVerified: verified.pqVerified,
            pqSignedBy: verified.pqSignedBy,
            payloadSha256: verified.payloadSha256,
            pinnedAt: pinnedState?.pinnedAt || nowMs,
            verifiedAt: nowMs
          },
          continuityStore
        )
        add(
          "continuity",
          "Sovereign Continuity Manifest",
          "pass",
          `seq #${verified.sequence} · Ed25519${verified.pqVerified ? " + ML-DSA-65" : ""} verified`
        )
      } else {
        add(
          "continuity",
          "Sovereign Continuity Manifest",
          "fail",
          `Failed (${verified.reason || "invalid"}: ${verified.error || "verification failed"})`
        )
      }
    } catch {
      add("continuity", "Sovereign Continuity Manifest", "fail", "Invalid JSON")
    }
  } else {
    add("continuity", "Sovereign Continuity Manifest", "fail", `HTTP ${contRes.status || "ERR"}`)
  }

  if (sumsRes.ok) {
    const msg = concatBytes(utf8("elektrine-release-sums-v1\n"), sumsRes.bytes)
    let edOk = false
    if (sumsSigRes.ok) {
      const sigB64 = decoder.decode(sumsSigRes.bytes).trim()
      for (const k of releaseEdKeys) {
        if (await verifyEd25519(k, msg, sigB64)) edOk = true
      }
    }
    let pqOk = false
    if (sumsPqRes.ok) {
      const rawSig = sumsPqRes.bytes.length === 3309 ? sumsPqRes.bytes : base64ToBytes(decoder.decode(sumsPqRes.bytes).trim())
      pqOk = Boolean(rawSig && releasePqKeys.some((pk) => verifyMlDsa65(rawSig, msg, pk)))
    }
    const pqPass = pqReleaseRequired ? pqOk : (!sumsPqRes.ok || pqOk)
    add(
      "elektrined-sums",
      "elektrined Release SHA256SUMS",
      edOk && pqPass ? "pass" : "fail",
      edOk && pqPass
        ? `Ed25519${pqOk ? " + ML-DSA-65" : ""} verified`
        : `Release signature verification failed (ed25519=${edOk}, mldsa65=${pqOk})`
    )
  } else if (sumsRes.status === 404) {
    add("elektrined-sums", "elektrined Release SHA256SUMS", "warn", "No elektrined binaries published on this host")
  } else {
    add("elektrined-sums", "elektrined Release SHA256SUMS", "fail", `HTTP ${sumsRes.status || "ERR"}`)
  }

  const pass = checks.filter((c) => c.status === "pass").length
  const warn = checks.filter((c) => c.status === "warn").length
  const fail = checks.filter((c) => c.status === "fail").length

  return {
    origin: cleanOrigin,
    durationMs: Date.now() - started,
    summary: { pass, warn, fail, total: checks.length },
    checks
  }
}
