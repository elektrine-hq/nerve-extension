/**
 * FIPS 203 ML-KEM-768 wrapper backed by Cure53-audited `@noble/post-quantum`.
 *
 * Preserves the exact `{ ek, dk }` / `{ ct, ss }` / `decapsulate(dk, ct)` API
 * used by `xwing.js`.
 */

import { ml_kem768 } from "./vendor/noble-post-quantum/ml-kem.js"

const Q = 3329
export const EK_LEN = 1184
export const DK_LEN = 2400
export const CT_LEN = 1088

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length))
}

function requireRandom32(input, label) {
  if (input === undefined || input === null) {
    return randomBytes(32)
  }
  if (!(input instanceof Uint8Array) || input.length !== 32) {
    throw new Error(`invalid-mlkem-${label}`)
  }
  return new Uint8Array(input)
}

export function generateKeypair(seedD, seedZ) {
  const d = requireRandom32(seedD, "d")
  const z = requireRandom32(seedZ, "z")
  const seed = new Uint8Array(64)
  seed.set(d, 0)
  seed.set(z, 32)
  try {
    const { publicKey, secretKey } = ml_kem768.keygen(seed)
    return { ek: publicKey, dk: secretKey }
  } finally {
    d.fill(0)
    z.fill(0)
    seed.fill(0)
  }
}

export function validatePublicKey(ek) {
  if (!(ek instanceof Uint8Array) || ek.length !== EK_LEN) return false
  // FIPS 203 §7.2 modulus check: every 12-bit coefficient of t_hat must be < q (3329).
  for (let offset = 0; offset < 1152; offset += 3) {
    const b0 = ek[offset]
    const b1 = ek[offset + 1]
    const b2 = ek[offset + 2]
    const c0 = b0 | ((b1 & 0x0f) << 8)
    const c1 = (b1 >> 4) | (b2 << 4)
    if (c0 >= Q || c1 >= Q) return false
  }
  return true
}

export function encapsulate(ek, mRand) {
  if (!validatePublicKey(ek)) throw new Error("invalid-mlkem-public-key")
  const m = requireRandom32(mRand, "m")
  try {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(ek, m)
    return { ct: cipherText, ss: sharedSecret }
  } finally {
    m.fill(0)
  }
}

export function decapsulate(dk, ct) {
  if (!(dk instanceof Uint8Array) || dk.length !== DK_LEN || !(ct instanceof Uint8Array) || ct.length !== CT_LEN) {
    throw new Error("invalid-mlkem-ciphertext")
  }
  const ek = dk.subarray(1152, 2336)
  if (!validatePublicKey(ek)) {
    throw new Error("invalid-mlkem-decapsulation-key")
  }
  return ml_kem768.decapsulate(ct, dk)
}
