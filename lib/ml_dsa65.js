/**
 * FIPS 204 ML-DSA-65 wrapper backed by Cure53-audited `@noble/post-quantum`.
 *
 * Used by Nerve's code verifier to verify hybrid post-quantum offline release
 * signatures alongside Ed25519.
 */

import { ml_dsa65 } from "./vendor/noble-post-quantum/ml-dsa.js"

export const PUBLIC_KEY_LEN = 1952
export const SECRET_KEY_LEN = 4032
export const SIGNATURE_LEN = 3309

export function keygen(seed) {
  return ml_dsa65.keygen(seed)
}

export function sign(message, secretKey) {
  if (!(message instanceof Uint8Array)) {
    throw new Error("invalid-mldsa65-message")
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== SECRET_KEY_LEN) {
    throw new Error("invalid-mldsa65-secret-key")
  }
  return ml_dsa65.sign(message, secretKey)
}

export function verify(signature, message, publicKey) {
  if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LEN) {
    return false
  }
  if (!(message instanceof Uint8Array)) {
    return false
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_LEN) {
    return false
  }
  try {
    return ml_dsa65.verify(signature, message, publicKey) === true
  } catch (_err) {
    return false
  }
}
