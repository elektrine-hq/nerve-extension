/**
 * Pure-JavaScript CFRG X-Wing Hybrid Post-Quantum KEM (`draft-connolly-cfrg-xwing-kem`).
 *
 * Combines FIPS 203 ML-KEM-768 (`./ml_kem768.js`) and RFC 7748 X25519 with the
 * formally proven IND-CCA2 binding combiner:
 *   `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`.
 *
 * Matches `elektrine_core::xwing` (Rust) and `Elektrine.Crypto.XWing` (Elixir) bit-for-bit.
 */

import { x25519 as nobleX25519 } from "./vendor/noble-curves/ed25519.js"
import { sha3_256, shake256 } from "./vendor/noble-hashes/sha3.js"
import {
  decapsulate as mlkemDecapsulate,
  encapsulate as mlkemEncapsulateDeterministic,
  generateKeypair as mlkemKeygenFromSeed,
  validatePublicKey as mlkemValidatePublicKey
} from "./ml_kem768.js"

const XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c])
export const MLKEM768_EK_LEN = 1184
export const MLKEM768_CT_LEN = 1088
export const X25519_LEN = 32
export const XWING_PUBLIC_KEY_LEN = MLKEM768_EK_LEN + X25519_LEN
export const XWING_CIPHERTEXT_LEN = MLKEM768_CT_LEN + X25519_LEN

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length))
}

// --- RFC 7748 X25519 backed by Cure53-audited @noble/curves ------------------

export function x25519(scalarBytes, uBytes) {
  if (!scalarBytes || scalarBytes.length !== 32 || !uBytes || uBytes.length !== 32) {
    throw new Error("invalid-x25519-input")
  }
  try {
    return nobleX25519.scalarMult(scalarBytes, uBytes)
  } catch (_err) {
    throw new Error("low-order-x25519-shared-secret")
  }
}

export function x25519PublicKey(secretBytes) {
  if (!secretBytes || secretBytes.length !== 32) {
    throw new Error("invalid-x25519-input")
  }
  return nobleX25519.getPublicKey(secretBytes)
}

function isAllZero32(bytes) {
  let diff = 0
  for (let i = 0; i < 32; i++) diff |= bytes[i]
  return diff === 0
}

// RFC 8410 PKCS#8 ASN.1 prefix wrapping a raw 32-byte X25519 private key seed.
const PKCS8_X25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20
])

// --- CFRG X-Wing Combiner & KEM --------------------------------------------

export function xwingCombine(ssM, ssX, ctX, pkX) {
  const buf = new Uint8Array(32 + 32 + 32 + 32 + XWING_LABEL.length)
  buf.set(ssM, 0)
  buf.set(ssX, 32)
  buf.set(ctX, 64)
  buf.set(pkX, 96)
  buf.set(XWING_LABEL, 128)
  const out = sha3_256(buf)
  buf.fill(0)
  return out
}

export function xwingKeygenFromSeed(seed32) {
  if (!seed32 || seed32.length !== 32) {
    throw new Error("invalid-xwing-seed")
  }
  const expanded = shake256(seed32, { dkLen: 96 })
  const d = expanded.subarray(0, 32)
  const z = expanded.subarray(32, 64)
  const skX = new Uint8Array(expanded.subarray(64, 96))
  const { ek: ekM, dk: dkM } = mlkemKeygenFromSeed(d, z)
  const pkX = x25519PublicKey(skX)
  expanded.fill(0)

  const publicKey = new Uint8Array(XWING_PUBLIC_KEY_LEN)
  publicKey.set(ekM, 0)
  publicKey.set(pkX, MLKEM768_EK_LEN)

  return {
    publicKey,
    mlkemDk: dkM,
    x25519Priv: skX,
    x25519Pub: pkX
  }
}

export function xwingEncapsulateDeterministic(publicKey, eseed64) {
  if (!publicKey || publicKey.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error("invalid-xwing-public-key")
  }
  if (!eseed64 || eseed64.length !== 64) {
    throw new Error("invalid-xwing-eseed")
  }
  const ekM = publicKey.subarray(0, MLKEM768_EK_LEN)
  const pkX = publicKey.subarray(MLKEM768_EK_LEN, XWING_PUBLIC_KEY_LEN)
  if (!mlkemValidatePublicKey(ekM)) {
    throw new Error("invalid-mlkem-public-key")
  }

  const m = eseed64.subarray(0, 32)
  const ekX = eseed64.subarray(32, 64)
  const { ct: ctM, ss: ssM } = mlkemEncapsulateDeterministic(ekM, m)
  const ctX = x25519PublicKey(ekX)
  const ssX = x25519(ekX, pkX)
  if (isAllZero32(ssX)) {
    ssM.fill(0)
    throw new Error("low-order-x25519-shared-secret")
  }

  const sharedSecret = xwingCombine(ssM, ssX, ctX, pkX)
  ssM.fill(0)
  ssX.fill(0)

  const ciphertext = new Uint8Array(XWING_CIPHERTEXT_LEN)
  ciphertext.set(ctM, 0)
  ciphertext.set(ctX, MLKEM768_CT_LEN)
  return { ciphertext, sharedSecret }
}

export function xwingEncapsulate(publicKey) {
  const eseed = randomBytes(64)
  try {
    return xwingEncapsulateDeterministic(publicKey, eseed)
  } finally {
    eseed.fill(0)
  }
}

export function xwingDecapsulate(ciphertext, keypairOrSeed) {
  if (!ciphertext || ciphertext.length !== XWING_CIPHERTEXT_LEN) {
    throw new Error("invalid-xwing-ciphertext")
  }
  const kp =
    keypairOrSeed instanceof Uint8Array && keypairOrSeed.length === 32
      ? xwingKeygenFromSeed(keypairOrSeed)
      : keypairOrSeed

  const ctM = ciphertext.subarray(0, MLKEM768_CT_LEN)
  const ctX = ciphertext.subarray(MLKEM768_CT_LEN, XWING_CIPHERTEXT_LEN)
  const ssM = mlkemDecapsulate(kp.mlkemDk, ctM)
  const ssX = x25519(kp.x25519Priv, ctX)
  if (isAllZero32(ssX)) {
    ssM.fill(0)
    throw new Error("low-order-x25519-shared-secret")
  }
  const sharedSecret = xwingCombine(ssM, ssX, ctX, kp.x25519Pub)
  ssM.fill(0)
  ssX.fill(0)
  return sharedSecret
}
