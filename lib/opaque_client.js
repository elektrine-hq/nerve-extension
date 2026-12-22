/**
 * RFC 9807 OPAQUE (`OPAQUE-Ristretto255-SHA512`, 3DH AKE, Argon2id KSF) client
 * for the Nerve browser extension (Monarch accounts).
 *
 * Uses WebCrypto SHA-512 / HMAC-SHA-512 / HKDF-SHA-256 + vendored Argon2id so
 * the extension needs no extra third-party bundles. Matches the Elektrine
 * server and web OPAQUE client bit-for-bit.
 */

import { argon2idAsync } from "./vendor/noble-hashes/argon2.js"
import { base64ToBytes, bytesToBase64 } from "./crypto.js"
import {
  XWING_PUBLIC_KEY_LEN,
  xwingEncapsulate,
  xwingEncapsulateDeterministic
} from "./xwing.js"

const encoder = new TextEncoder()

// RFC 9496 Ristretto255 constants
const P = (1n << 255n) - 19n
const P_MINUS_5_DIV_8 = (P - 5n) / 8n
const L = (1n << 252n) + 27742317777372353535851937790883648493n

const D = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3n
const TWO_D = (2n * D) % P
const SQRT_M1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0n
const INVSQRT_A_MINUS_D = 0x786c8905cfaffca216c27b91fe01d8409d2f16175a4172be99c8fdaa805d40ean
const SQRT_AD_MINUS_ONE = 0x376931bf2b8348ac0f3cfcc931f5d1fdaf9d8e0c1b7854bd7e97f6a0497b2e1bn
const ONE_MINUS_D_SQ = (((1n - ((D * D) % P)) % P) + P) % P
const D_MINUS_ONE_SQ = ((D - 1n) * (D - 1n)) % P

const BASE_X = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51an
const BASE_Y = 0x6666666666666666666666666666666666666666666666666666666666666658n
const BASEPOINT = [BASE_X, BASE_Y, 1n, (BASE_X * BASE_Y) % P]
const IDENTITY = [0n, 1n, 1n, 0n]

const OPRF_CONTEXT = new Uint8Array([
  ...encoder.encode("OPRFV1-"),
  0x00,
  ...encoder.encode("-ristretto255-SHA512")
])
const H2G_DST = concatBytes(encoder.encode("HashToGroup-"), OPRF_CONTEXT)
const DERIVE_KP_DST = concatBytes(encoder.encode("DeriveKeyPair"), OPRF_CONTEXT)

const OPAQUE_CONTEXT = encoder.encode("elektrine-monarch-opaque-v1")
const OPAQUE_SERVER_IDENTITY = encoder.encode("elektrine-monarch-opaque-v1")
const PQ_PREAMBLE_DOMAIN = encoder.encode("elektrine-pq-opaque-xwing-v1:")
const KSF_SALT = encoder.encode("elektrine-opaque")
const KSF_PARAMS = { t: 3, m: 32768, p: 1, dkLen: 32 }

const NOE = 32
const NPK = 32
const NH = 64
const NN = 32
const N_ENVELOPE = NN + NH
const N_MASKED_RESPONSE = NPK + N_ENVELOPE

function concatBytes(...arrays) {
  let total = 0
  for (const arr of arrays) total += arr.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const arr of arrays) {
    out.set(arr, offset)
    offset += arr.length
  }
  return out
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length)
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i]
  return out
}

function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false
  }
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

function bytesToHex(bytes) {
  let out = ""
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0")
  }
  return out
}

function i2osp2(bytes) {
  const len = bytes.length
  return concatBytes(new Uint8Array([(len >> 8) & 0xff, len & 0xff]), bytes)
}

function leBytesToBigInt(bytes) {
  let val = 0n
  for (let i = bytes.length - 1; i >= 0; i--) {
    val = (val << 8n) | BigInt(bytes[i])
  }
  return val
}

function bigIntToLe32(val) {
  const out = new Uint8Array(32)
  let x = val
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn)
    x >>= 8n
  }
  return out
}

function isAllZero(bytes) {
  let acc = 0
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i]
  return acc === 0
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length))
}

async function sha512(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-512", bytes))
}

async function hmacSha512(keyBytes, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"]
  )
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data))
}

async function hkdfExtractSha512(salt, ikm) {
  const effSalt = salt && salt.length > 0 ? salt : new Uint8Array(64)
  return hmacSha512(effSalt, ikm)
}

async function hkdfExpandSha512(prk, info, length) {
  const n = Math.ceil(length / 64)
  const blocks = []
  let prev = new Uint8Array(0)
  for (let i = 1; i <= n; i++) {
    prev = await hmacSha512(prk, concatBytes(prev, info, new Uint8Array([i])))
    blocks.push(prev)
  }
  return concatBytes(...blocks).subarray(0, length)
}

async function hkdfExpandLabel(secret, labelStr, contextBytes, length) {
  const fullLabel = encoder.encode(`OPAQUE-${labelStr}`)
  const hkdfLabel = concatBytes(
    new Uint8Array([(length >> 8) & 0xff, length & 0xff, fullLabel.length]),
    fullLabel,
    new Uint8Array([contextBytes.length]),
    contextBytes
  )
  return hkdfExpandSha512(secret, hkdfLabel, length)
}

export async function opaqueKekFromExportKey(exportKey) {
  const base = await crypto.subtle.importKey("raw", exportKey, { name: "HKDF" }, false, [
    "deriveBits"
  ])
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode("elektrine:opaque-vault-kek:v1")
    },
    base,
    256
  )
  return new Uint8Array(bits)
}

// --- Field & Scalar Arithmetic -----------------------------------------------

function fadd(a, b) {
  const s = a + b
  return s >= P ? s - P : s
}

function fsub(a, b) {
  const d = a - b
  return d < 0n ? d + P : d
}

function fneg(a) {
  return a === 0n ? 0n : P - a
}

function fmul(a, b) {
  return (a * b) % P
}

function isNegative(a) {
  return (a & 1n) === 1n
}

function fabs(a) {
  return isNegative(a) ? fneg(a) : a
}

function modPow(base, exp, mod) {
  let res = 1n
  let b = ((base % mod) + mod) % mod
  let e = exp
  while (e > 0n) {
    if ((e & 1n) === 1n) res = (res * b) % mod
    b = (b * b) % mod
    e >>= 1n
  }
  return res
}

function invsqrtRatio(u, v) {
  const v3 = fmul(fmul(v, v), v)
  const v7 = fmul(fmul(v3, v3), v)
  const uv3 = fmul(u, v3)
  const uv7 = fmul(u, v7)
  let r = fmul(uv3, modPow(uv7, P_MINUS_5_DIV_8, P))
  const check = fmul(v, fmul(r, r))

  const negU = fneg(u)
  const correctSign = check === u
  const flippedSign = check === negU
  const flippedSignI = check === fmul(negU, SQRT_M1)

  if (flippedSign || flippedSignI) r = fmul(SQRT_M1, r)
  if (isNegative(r)) r = fneg(r)

  return [correctSign || flippedSign, r]
}

function scalarMod(s) {
  const r = s % L
  return r < 0n ? r + L : r
}

function scalarFromWide(bytes64) {
  return leBytesToBigInt(bytes64) % L
}

function randomScalar() {
  for (;;) {
    const s = scalarFromWide(randomBytes(64))
    if (s !== 0n) return s
  }
}

function scalarInv(s) {
  const k = scalarMod(s)
  if (k === 0n) throw new Error("zero-scalar-inverse")
  return modPow(k, L - 2n, L)
}

// --- Ristretto255 Group Operations -------------------------------------------

function addPoints([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = fmul(fsub(y1, x1), fsub(y2, x2))
  const b = fmul(fadd(y1, x1), fadd(y2, x2))
  const c = fmul(fmul(TWO_D, t1), t2)
  const d = fmul(fmul(2n, z1), z2)
  const e = fsub(b, a)
  const f = fsub(d, c)
  const g = fadd(d, c)
  const h = fadd(b, a)
  return [fmul(e, f), fmul(g, h), fmul(f, g), fmul(e, h)]
}

function doublePoint([x1, y1, z1]) {
  const a = fmul(x1, x1)
  const b = fmul(y1, y1)
  const c = fmul(2n, fmul(z1, z1))
  const d = fneg(a)
  const xy = fadd(x1, y1)
  const e = fsub(fsub(fmul(xy, xy), a), b)
  const g = fadd(d, b)
  const f = fsub(g, c)
  const h = fsub(d, b)
  return [fmul(e, f), fmul(g, h), fmul(f, g), fmul(e, h)]
}

function scalarMul(point, scalar) {
  let k = scalarMod(scalar)
  let base = point
  let acc = IDENTITY
  while (k > 0n) {
    if ((k & 1n) === 1n) acc = addPoints(acc, base)
    base = doublePoint(base)
    k >>= 1n
  }
  return acc
}

function encodePoint([x0, y0, z0, t0]) {
  const u1 = fmul(fadd(z0, y0), fsub(z0, y0))
  const u2 = fmul(x0, y0)
  const [, invsqrt] = invsqrtRatio(1n, fmul(u1, fmul(u2, u2)))
  const den1 = fmul(invsqrt, u1)
  const den2 = fmul(invsqrt, u2)
  const zInv = fmul(fmul(den1, den2), t0)

  const ix0 = fmul(x0, SQRT_M1)
  const iy0 = fmul(y0, SQRT_M1)
  const enchantedDen = fmul(den1, INVSQRT_A_MINUS_D)

  const rotate = isNegative(fmul(t0, zInv))
  const x = rotate ? iy0 : x0
  let y = rotate ? ix0 : y0
  const denInv = rotate ? enchantedDen : den2

  if (isNegative(fmul(x, zInv))) y = fneg(y)
  const s = fabs(fmul(denInv, fsub(z0, y)))
  return bigIntToLe32(s)
}

function decodePoint(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) {
    throw new Error("invalid-ristretto-point")
  }
  const s = leBytesToBigInt(bytes)
  if (s >= P || isNegative(s)) {
    throw new Error("invalid-ristretto-point")
  }
  const ss = fmul(s, s)
  const u1 = fsub(1n, ss)
  const u2 = fadd(1n, ss)
  const u2Sqr = fmul(u2, u2)
  const v = fsub(fneg(fmul(D, fmul(u1, u1))), u2Sqr)
  const [wasSquare, invsqrt] = invsqrtRatio(1n, fmul(v, u2Sqr))
  const denX = fmul(invsqrt, u2)
  const denY = fmul(fmul(invsqrt, denX), v)
  const x = fabs(fmul(fmul(2n, s), denX))
  const y = fmul(u1, denY)
  const t = fmul(x, y)

  if (!wasSquare || isNegative(t) || y === 0n) {
    throw new Error("invalid-ristretto-point")
  }
  return [x, y, 1n, t]
}

function decodeNonzeroPoint(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32 || isAllZero(bytes)) {
    throw new Error("invalid-ristretto-point")
  }
  const pt = decodePoint(bytes)
  if (isAllZero(encodePoint(pt))) {
    throw new Error("invalid-ristretto-point")
  }
  return pt
}

function elligatorMap(bytes32) {
  const mask = (1n << 255n) - 1n
  const r0 = (leBytesToBigInt(bytes32) & mask) % P
  const r = fmul(SQRT_M1, fmul(r0, r0))
  const nS = fmul(fadd(r, 1n), ONE_MINUS_D_SQ)
  const c = P - 1n
  const dVal = fmul(fsub(c, fmul(D, r)), fadd(r, D))
  const [wasSquare, s] = invsqrtRatio(nS, dVal)
  const sPrime = fneg(fabs(fmul(s, r0)))
  const sSel = wasSquare ? s : sPrime
  const cSel = wasSquare ? c : r
  const nT = fsub(fmul(fmul(cSel, fsub(r, 1n)), D_MINUS_ONE_SQ), dVal)

  const w0 = fmul(fmul(2n, sSel), dVal)
  const w1 = fmul(nT, SQRT_AD_MINUS_ONE)
  const sSq = fmul(sSel, sSel)
  const w2 = fsub(1n, sSq)
  const w3 = fadd(1n, sSq)

  return [fmul(w0, w3), fmul(w2, w1), fmul(w1, w3), fmul(w0, w2)]
}

function fromUniformBytes(bytes64) {
  return addPoints(elligatorMap(bytes64.subarray(0, 32)), elligatorMap(bytes64.subarray(32, 64)))
}

async function expandMessageXmdSha512(msg, dst, lenInBytes) {
  const dstPrime = concatBytes(dst, new Uint8Array([dst.length]))
  const zPad = new Uint8Array(128)
  const lIbStr = new Uint8Array([(lenInBytes >> 8) & 0xff, lenInBytes & 0xff])
  const msgPrime = concatBytes(zPad, msg, lIbStr, new Uint8Array([0]), dstPrime)

  const b0 = await sha512(msgPrime)
  const b1 = await sha512(concatBytes(b0, new Uint8Array([1]), dstPrime))
  const ell = Math.ceil(lenInBytes / 64)
  const blocks = [b1]
  let prev = b1
  for (let i = 2; i <= ell; i++) {
    prev = await sha512(concatBytes(xorBytes(b0, prev), new Uint8Array([i]), dstPrime))
    blocks.push(prev)
  }
  return concatBytes(...blocks).subarray(0, lenInBytes)
}

async function hashToGroup(msgBytes) {
  return fromUniformBytes(await expandMessageXmdSha512(msgBytes, H2G_DST, 64))
}

async function deriveKeyPair(seed, infoStr) {
  const info = encoder.encode(infoStr)
  const deriveInput = concatBytes(seed, i2osp2(info))
  for (let counter = 0; counter <= 255; counter++) {
    const uniform = await expandMessageXmdSha512(
      concatBytes(deriveInput, new Uint8Array([counter])),
      DERIVE_KP_DST,
      64
    )
    const sk = scalarFromWide(uniform)
    if (sk !== 0n) {
      const pk = encodePoint(scalarMul(BASEPOINT, sk))
      return { sk, pk }
    }
  }
  throw new Error("derive-key-pair-failed")
}

function cleartextCredentials(serverPk, serverIdentity, clientIdentity) {
  return concatBytes(serverPk, i2osp2(serverIdentity), i2osp2(clientIdentity))
}

async function finalizeOprf(passwordBytes, blind, evaluatedPt) {
  const invBlind = scalarInv(blind)
  const unblinded = encodePoint(scalarMul(evaluatedPt, invBlind))
  return sha512(concatBytes(i2osp2(passwordBytes), i2osp2(unblinded), encoder.encode("Finalize")))
}

async function deriveRandomizedPwd(oprfOutput) {
  const oprfHexBytes = encoder.encode(bytesToHex(oprfOutput))
  const hardened = await argon2idAsync(oprfHexBytes, KSF_SALT, KSF_PARAMS)
  return hkdfExtractSha512(new Uint8Array(0), concatBytes(oprfOutput, hardened))
}

async function computeAkeMacs(
  ikm,
  clientIdentity,
  serverIdentity,
  ke1,
  credentialResponse,
  serverNonce,
  serverEphemPk,
  pqBinding = new Uint8Array(0)
) {
  const preamble = concatBytes(
    encoder.encode("RFCXXXX"),
    i2osp2(OPAQUE_CONTEXT),
    i2osp2(clientIdentity),
    ke1,
    i2osp2(serverIdentity),
    credentialResponse,
    serverNonce,
    serverEphemPk,
    pqBinding
  )

  const transcript2 = await sha512(preamble)
  const prk = await hkdfExtractSha512(new Uint8Array(0), ikm)
  const handshakeSecret = await hkdfExpandLabel(prk, "HandshakeSecret", transcript2, NH)
  const sessionKey = await hkdfExpandLabel(prk, "SessionKey", transcript2, NH)
  const km2 = await hkdfExpandLabel(handshakeSecret, "ServerMAC", new Uint8Array(0), NH)
  const km3 = await hkdfExpandLabel(handshakeSecret, "ClientMAC", new Uint8Array(0), NH)
  try {
    const serverMac = await hmacSha512(km2, transcript2)
    const transcript3 = await sha512(concatBytes(preamble, serverMac))
    const clientMac = await hmacSha512(km3, transcript3)

    return { serverMac, clientMac, sessionKey }
  } finally {
    prk.fill(0)
    handshakeSecret.fill(0)
    km2.fill(0)
    km3.fill(0)
  }
}

function parseOptionalXwingPk(raw, { requireXwing = false } = {}) {
  if (raw == null || raw === "") {
    if (requireXwing) {
      throw new Error("invalid-server-xwing-pk")
    }
    return null
  }
  let bytes
  if (raw instanceof Uint8Array) {
    bytes = raw
  } else if (typeof raw === "string") {
    try {
      bytes = base64ToBytes(raw)
    } catch {
      throw new Error("invalid-server-xwing-pk")
    }
  } else {
    throw new Error("invalid-server-xwing-pk")
  }
  if (bytes.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error("invalid-server-xwing-pk")
  }
  return bytes
}

export const PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE = "pq-opaque-downgrade-blocked"

export function resolveServerXwingPk(params, { requireXwing = false } = {}) {
  if (!params || params.pq_ake !== "xwing") {
    if (requireXwing) {
      const error = new Error(
        "Security warning: server previously negotiated post-quantum X-Wing OPAQUE. Refusing classical downgrade."
      )
      error.code = PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE
      error.reason = "pq_opaque_downgrade_blocked"
      throw error
    }
    return null
  }
  return parseOptionalXwingPk(params.server_xwing_pk, { requireXwing: true })
}

export async function opaqueLoginStart(password, options = {}) {
  const xwingPk = parseOptionalXwingPk(options.serverXwingPk, {
    requireXwing: options.requireXwing === true
  })
  const passwordBytes = encoder.encode(password)
  try {
    const blind = options.blind ?? randomScalar()
    const pt = await hashToGroup(passwordBytes)
    const blinded = encodePoint(scalarMul(pt, blind))
    const clientNonce = options.clientNonce ?? randomBytes(NN)
    const clientEphemSk = options.clientEphemSk ?? randomScalar()
    const clientEphemPk = encodePoint(scalarMul(BASEPOINT, clientEphemSk))
    const ke1Bytes = concatBytes(blinded, clientNonce, clientEphemPk)

    let pqCtx = null
    if (xwingPk) {
      const { ciphertext, sharedSecret } = options.xwingEseed
        ? xwingEncapsulateDeterministic(xwingPk, options.xwingEseed)
        : xwingEncapsulate(xwingPk)
      pqCtx = {
        ct: ciphertext,
        ss: sharedSecret,
        ctB64: bytesToBase64(ciphertext)
      }
    }

    return {
      state: {
        passwordBytes,
        blind,
        clientEphemSk,
        ke1Bytes,
        pqCtx
      },
      ke1: bytesToBase64(ke1Bytes),
      pqCt: pqCtx ? pqCtx.ctB64 : null
    }
  } catch (error) {
    passwordBytes.fill(0)
    throw error
  }
}

export async function opaqueLoginFinish(state, ke2B64) {
  let oprfOutput = null
  let randomizedPwd = null
  let maskingKey = null
  let pad = null
  let unmasked = null
  let authKey = null
  let seed = null
  let dh1 = null
  let dh2 = null
  let dh3 = null
  let ikm3dh = null
  let ikm = null
  try {
    const ke2 = base64ToBytes(ke2B64)
    const expectedLen = NOE + NN + N_MASKED_RESPONSE + NN + NPK + NH
    if (ke2.length !== expectedLen) {
      throw new Error("invalid-opaque-ke2")
    }

    let off = 0
    const evaluatedBytes = ke2.subarray(off, off + NOE)
    off += NOE
    const maskingNonce = ke2.subarray(off, off + NN)
    off += NN
    const maskedResponse = ke2.subarray(off, off + N_MASKED_RESPONSE)
    off += N_MASKED_RESPONSE
    const serverNonce = ke2.subarray(off, off + NN)
    off += NN
    const serverEphemPk = ke2.subarray(off, off + NPK)
    off += NPK
    const serverMac = ke2.subarray(off, off + NH)

    const evaluatedPt = decodeNonzeroPoint(evaluatedBytes)
    const serverEphemPt = decodeNonzeroPoint(serverEphemPk)

    oprfOutput = await finalizeOprf(state.passwordBytes, state.blind, evaluatedPt)
    randomizedPwd = await deriveRandomizedPwd(oprfOutput)
    maskingKey = await hkdfExpandSha512(randomizedPwd, encoder.encode("MaskingKey"), NH)

    pad = await hkdfExpandSha512(
      maskingKey,
      concatBytes(maskingNonce, encoder.encode("CredentialResponsePad")),
      N_MASKED_RESPONSE
    )
    unmasked = xorBytes(maskedResponse, pad)
    const serverPk = unmasked.subarray(0, NPK)
    const envelopeNonce = unmasked.subarray(NPK, NPK + NN)
    const authTag = unmasked.subarray(NPK + NN, NPK + N_ENVELOPE)

    const serverPkPt = decodeNonzeroPoint(serverPk)
    authKey = await hkdfExpandSha512(
      randomizedPwd,
      concatBytes(envelopeNonce, encoder.encode("AuthKey")),
      NH
    )
    const exportKey = await hkdfExpandSha512(
      randomizedPwd,
      concatBytes(envelopeNonce, encoder.encode("ExportKey")),
      NH
    )
    seed = await hkdfExpandSha512(
      randomizedPwd,
      concatBytes(envelopeNonce, encoder.encode("PrivateKey")),
      32
    )
    const { sk: clientSk, pk: clientPk } = await deriveKeyPair(seed, "OPAQUE-DeriveAuthKeyPair")

    const creds = cleartextCredentials(serverPk, OPAQUE_SERVER_IDENTITY, clientPk)
    const expectedTag = await hmacSha512(authKey, concatBytes(envelopeNonce, creds))
    if (!constantTimeEqual(authTag, expectedTag)) {
      throw new Error("opaque-invalid-credentials")
    }

    const credentialResponse = concatBytes(evaluatedBytes, maskingNonce, maskedResponse)
    dh1 = encodePoint(scalarMul(serverEphemPt, state.clientEphemSk))
    dh2 = encodePoint(scalarMul(serverPkPt, state.clientEphemSk))
    dh3 = encodePoint(scalarMul(serverEphemPt, clientSk))
    ikm3dh = concatBytes(dh1, dh2, dh3)
    ikm = state.pqCtx ? concatBytes(ikm3dh, state.pqCtx.ss) : ikm3dh
    const pqBinding = state.pqCtx
      ? await sha512(concatBytes(PQ_PREAMBLE_DOMAIN, state.pqCtx.ct))
      : new Uint8Array(0)

    const {
      serverMac: expectedServerMac,
      clientMac,
      sessionKey
    } = await computeAkeMacs(
      ikm,
      clientPk,
      OPAQUE_SERVER_IDENTITY,
      state.ke1Bytes,
      credentialResponse,
      serverNonce,
      serverEphemPk,
      pqBinding
    )

    if (!constantTimeEqual(serverMac, expectedServerMac)) {
      throw new Error("opaque-invalid-server-proof")
    }

    return {
      ke3: bytesToBase64(clientMac),
      sessionKey,
      exportKey,
      kek: await opaqueKekFromExportKey(exportKey),
      pqAke: Boolean(state.pqCtx)
    }
  } finally {
    for (const buf of [
      state?.passwordBytes,
      state?.pqCtx?.ss,
      oprfOutput,
      randomizedPwd,
      maskingKey,
      pad,
      unmasked,
      authKey,
      seed,
      dh1,
      dh2,
      dh3,
      ikm3dh,
      ikm
    ]) {
      if (buf instanceof Uint8Array) buf.fill(0)
    }
  }
}
