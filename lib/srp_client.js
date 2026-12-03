import { concatBytes } from "./crypto.js"

// RFC 5054 / RFC 3526 4096-bit group (group 16), g = 5. Must match Elektrine.Auth.SRP.
const RFC_N_HEX =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
const GROUPS = {
  3: BigInt(`0x${RFC_N_HEX}`)
}
const G = 5n
const N_LEN = 512
const encoder = new TextEncoder()

/** The prime a verifier of `version` is made with. */
export function groupPrime(version) {
  const prime = GROUPS[Number(version)]
  if (!prime) throw new Error("unknown-srp-version")
  return prime
}
function hexToBytes(hex) {
  const clean = String(hex || "").replace(/[^0-9a-fA-F]/g, "")
  const padded = clean.length % 2 ? `0${clean}` : clean
  const bytes = new Uint8Array(padded.length / 2)
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = parseInt(padded.slice(index * 2, index * 2 + 2), 16)
  }
  return bytes
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

function bytesToBigInt(bytes) {
  return BigInt(`0x${bytesToHex(bytes) || "00"}`)
}

function i2osp(value, length) {
  let hex = value.toString(16)
  if (hex.length % 2) hex = `0${hex}`
  const bin = hexToBytes(hex)
  const out = new Uint8Array(length)
  out.set(bin, length - bin.length)
  return out
}

function xorBytes(left, right) {
  const out = new Uint8Array(left.length)
  for (let index = 0; index < left.length; index += 1) out[index] = left[index] ^ right[index]
  return out
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))
}

function modPow(base, exp, mod) {
  let result = 1n
  let b = ((base % mod) + mod) % mod
  let e = exp
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod
    e >>= 1n
    b = (b * b) % mod
  }
  return result
}

async function kValue(N) {
  return bytesToBigInt(await sha256(concatBytes([i2osp(N, N_LEN), i2osp(G, N_LEN)])))
}

async function xValue(identity, password, saltBytes) {
  const inner = await sha256(encoder.encode(`${identity}:${password}`))
  return bytesToBigInt(await sha256(concatBytes([saltBytes, inner])))
}

export function normalizeIdentity(value) {
  return String(value || "").trim().toLowerCase()
}

// `password` is the SRP secret: the raw password for version 1, or
// srpSecret(accountKey) for versions 2 and 3 (account_key.js), whose salt the
// caller already chose for the Argon2id run. `version` picks the group.
export async function createVerifier(identity, password, salt, version) {
  const N = groupPrime(version)
  const x = await xValue(identity, password, salt)
  const verifier = i2osp(modPow(G, x, N), N_LEN)
  return {
    salt: btoa(String.fromCharCode(...salt)),
    verifier: btoa(String.fromCharCode(...verifier)),
    identity
  }
}

export function verifyServerProof(expectedM2, serverM2) {
  if (typeof expectedM2 !== "string" || typeof serverM2 !== "string") return false
  const cleanExpected = expectedM2.trim().toLowerCase()
  const cleanActual = serverM2.trim().toLowerCase()
  if (cleanExpected.length !== 64 || cleanActual.length !== 64) return false
  if (!/^[0-9a-f]{64}$/.test(cleanActual)) return false
  let diff = 0
  for (let index = 0; index < 64; index += 1) {
    diff |= cleanExpected.charCodeAt(index) ^ cleanActual.charCodeAt(index)
  }
  return diff === 0
}

export async function clientProof(identity, password, saltB64, bHex, version, m1Identity = identity) {
  const N = groupPrime(version)
  const trimmedBHex = typeof bHex === "string" ? bHex.trim() : ""
  const salt = Uint8Array.from(atob(saltB64), (char) => char.charCodeAt(0))
  const bPub =
    trimmedBHex.length > 0 &&
    trimmedBHex.length <= N_LEN * 2 &&
    /^[0-9a-fA-F]+$/.test(trimmedBHex)
      ? bytesToBigInt(hexToBytes(trimmedBHex))
      : 0n
  if (bPub <= 0n || bPub >= N || bPub % N === 0n) {
    throw new Error("invalid-srp-B")
  }
  let aSecret = 0n
  while (aSecret === 0n) {
    aSecret = bytesToBigInt(crypto.getRandomValues(new Uint8Array(32)))
  }
  const aPub = modPow(G, aSecret, N)
  if (aPub <= 0n || aPub >= N) {
    throw new Error("invalid-srp-A")
  }
  const x = await xValue(identity, password, salt)
  const k = await kValue(N)
  const u = bytesToBigInt(await sha256(concatBytes([i2osp(aPub, N_LEN), i2osp(bPub, N_LEN)])))
  if (u === 0n) {
    throw new Error("invalid-srp-u")
  }
  const gx = modPow(G, x, N)
  const kgx = (k * gx) % N
  const base = (bPub - kgx + N) % N
  if (base === 0n) {
    throw new Error("invalid-srp-S")
  }
  const s = modPow(base, aSecret + u * x, N)
  if (s === 0n) {
    throw new Error("invalid-srp-S")
  }
  const kSess = await sha256(i2osp(s, N_LEN))
  const hn = await sha256(i2osp(N, N_LEN))
  const hg = await sha256(i2osp(G, N_LEN))
  const m1Id = typeof m1Identity === "string" && m1Identity !== "" ? m1Identity : identity
  const m1 = await sha256(
    concatBytes([
      xorBytes(hn, hg),
      await sha256(encoder.encode(m1Id)),
      salt,
      i2osp(aPub, N_LEN),
      i2osp(bPub, N_LEN),
      kSess
    ])
  )
  const m2 = await sha256(concatBytes([i2osp(aPub, N_LEN), m1, kSess]))
  return { A: bytesToHex(i2osp(aPub, N_LEN)), M1: bytesToHex(m1), expectedM2: bytesToHex(m2) }
}
