import { argon2idAsync } from "./vendor/noble-hashes/argon2.js"
import { ristretto255, ristretto255_hasher } from "./vendor/noble-curves/ed25519.js"
import { base64ToBytes, bytesToBase64 } from "./crypto.js"
import { opaqueKekFromExportKey } from "./opaque_client.js"
import { xwingDecapsulate, xwingKeygenFromSeed } from "./xwing.js"

const encoder = new TextEncoder()
const Point = ristretto255.Point
const Fn = Point.Fn
const L = Fn.ORDER
const BASEPOINT = Point.BASE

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
  for (let i = 0; i < a.length; i += 1) out[i] = a[i] ^ b[i]
  return out
}

function i2osp2(bytes) {
  const len = bytes.length
  return concatBytes(new Uint8Array([(len >> 8) & 0xff, len & 0xff]), bytes)
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

function leBytesToBigInt(bytes) {
  let val = 0n
  for (let i = bytes.length - 1; i >= 0; i -= 1) val = (val << 8n) | BigInt(bytes[i])
  return val
}

function scalarFromWide(bytes64) {
  return Fn.create(leBytesToBigInt(bytes64))
}

function randomScalar() {
  for (;;) {
    const s = scalarFromWide(crypto.getRandomValues(new Uint8Array(64)))
    if (s !== 0n) return s
  }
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
  for (let i = 1; i <= n; i += 1) {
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
  for (let i = 2; i <= ell; i += 1) {
    prev = await sha512(concatBytes(xorBytes(b0, prev), new Uint8Array([i]), dstPrime))
    blocks.push(prev)
  }
  return concatBytes(...blocks).subarray(0, lenInBytes)
}

async function deriveKeyPair(seed, infoStr) {
  const info = encoder.encode(infoStr)
  const deriveInput = concatBytes(seed, i2osp2(info))
  for (let counter = 0; counter <= 255; counter += 1) {
    const uniform = await expandMessageXmdSha512(
      concatBytes(deriveInput, new Uint8Array([counter])),
      DERIVE_KP_DST,
      64
    )
    const sk = scalarFromWide(uniform)
    if (sk !== 0n) {
      const pk = BASEPOINT.multiply(sk).toBytes()
      return { sk, pk }
    }
  }
  throw new Error("derive-key-pair-failed")
}

export async function createMockOpaqueServer(password, { xwingSeed = null } = {}) {
  const passwordBytes = encoder.encode(password)
  const oprfKey = randomScalar()
  const serverSk = randomScalar()
  const serverPk = BASEPOINT.multiply(serverSk).toBytes()
  const serverXwingKp = xwingSeed ? xwingKeygenFromSeed(xwingSeed) : null

  // Simulate OPAQUE registration record for `password`
  const pt = ristretto255_hasher.deriveToCurve(await expandMessageXmdSha512(passwordBytes, H2G_DST, 64))
  const unblinded = pt.multiply(oprfKey).toBytes()
  const oprfOutput = await sha512(
    concatBytes(i2osp2(passwordBytes), i2osp2(unblinded), encoder.encode("Finalize"))
  )
  const oprfHexBytes = encoder.encode(bytesToHex(oprfOutput))
  const hardened = await argon2idAsync(oprfHexBytes, KSF_SALT, KSF_PARAMS)
  const randomizedPwd = await hkdfExtractSha512(new Uint8Array(0), concatBytes(oprfOutput, hardened))
  const maskingKey = await hkdfExpandSha512(randomizedPwd, encoder.encode("MaskingKey"), 64)
  const envelopeNonce = crypto.getRandomValues(new Uint8Array(32))
  const authKey = await hkdfExpandSha512(
    randomizedPwd,
    concatBytes(envelopeNonce, encoder.encode("AuthKey")),
    64
  )
  const exportKey = await hkdfExpandSha512(
    randomizedPwd,
    concatBytes(envelopeNonce, encoder.encode("ExportKey")),
    64
  )
  const seed = await hkdfExpandSha512(
    randomizedPwd,
    concatBytes(envelopeNonce, encoder.encode("PrivateKey")),
    32
  )
  const { pk: clientPk } = await deriveKeyPair(seed, "OPAQUE-DeriveAuthKeyPair")
  const creds = concatBytes(serverPk, i2osp2(OPAQUE_SERVER_IDENTITY), i2osp2(clientPk))
  const authTag = await hmacSha512(authKey, concatBytes(envelopeNonce, creds))
  const envelope = concatBytes(envelopeNonce, authTag)
  const expectedKek = await opaqueKekFromExportKey(exportKey)

  const clientPkPt = Point.fromBytes(clientPk)
  const challenges = new Map()

  return {
    expectedKek,
    serverXwingPkB64: serverXwingKp ? bytesToBase64(serverXwingKp.publicKey) : null,
    async beginAuth(ke1B64, pqCtB64 = null) {
      const ke1 = base64ToBytes(ke1B64)
      const blindedBytes = ke1.subarray(0, 32)
      const clientEphemPk = ke1.subarray(64, 96)
      const blindedPt = Point.fromBytes(blindedBytes)
      const clientEphemPt = Point.fromBytes(clientEphemPk)

      const evaluatedBytes = blindedPt.multiply(oprfKey).toBytes()
      const maskingNonce = crypto.getRandomValues(new Uint8Array(32))
      const pad = await hkdfExpandSha512(
        maskingKey,
        concatBytes(maskingNonce, encoder.encode("CredentialResponsePad")),
        128
      )
      const maskedResponse = xorBytes(concatBytes(serverPk, envelope), pad)
      const credentialResponse = concatBytes(evaluatedBytes, maskingNonce, maskedResponse)

      const serverNonce = crypto.getRandomValues(new Uint8Array(32))
      const serverEphemSk = randomScalar()
      const serverEphemPk = BASEPOINT.multiply(serverEphemSk).toBytes()

      const dh1 = clientEphemPt.multiply(serverEphemSk).toBytes()
      const dh2 = clientEphemPt.multiply(serverSk).toBytes()
      const dh3 = clientPkPt.multiply(serverEphemSk).toBytes()
      const ikm3dh = concatBytes(dh1, dh2, dh3)

      let ikm = ikm3dh
      let pqBinding = new Uint8Array(0)
      if (pqCtB64 && serverXwingKp) {
        const pqCt = base64ToBytes(pqCtB64)
        const pqSs = xwingDecapsulate(pqCt, serverXwingKp)
        ikm = concatBytes(ikm3dh, pqSs)
        pqBinding = await sha512(concatBytes(PQ_PREAMBLE_DOMAIN, pqCt))
      }

      const preamble = concatBytes(
        encoder.encode("RFCXXXX"),
        i2osp2(OPAQUE_CONTEXT),
        i2osp2(clientPk),
        ke1,
        i2osp2(OPAQUE_SERVER_IDENTITY),
        credentialResponse,
        serverNonce,
        serverEphemPk,
        pqBinding
      )
      const transcript2 = await sha512(preamble)
      const prk = await hkdfExtractSha512(new Uint8Array(0), ikm)
      const handshakeSecret = await hkdfExpandLabel(prk, "HandshakeSecret", transcript2, 64)
      const km2 = await hkdfExpandLabel(handshakeSecret, "ServerMAC", new Uint8Array(0), 64)
      const km3 = await hkdfExpandLabel(handshakeSecret, "ClientMAC", new Uint8Array(0), 64)

      const serverMac = await hmacSha512(km2, transcript2)
      const transcript3 = await sha512(concatBytes(preamble, serverMac))
      const expectedKe3 = bytesToBase64(await hmacSha512(km3, transcript3))
      const challengeId = crypto.randomUUID()
      challenges.set(challengeId, expectedKe3)

      const ke2 = concatBytes(
        evaluatedBytes,
        maskingNonce,
        maskedResponse,
        serverNonce,
        serverEphemPk,
        serverMac
      )
      return {
        mode: "opaque",
        challenge_id: challengeId,
        ke2: bytesToBase64(ke2),
        pq_ake: Boolean(pqCtB64 && serverXwingKp)
      }
    },
    verifyKe3(challengeId, ke3B64) {
      const expected = challenges.get(challengeId)
      if (!expected || expected !== ke3B64) {
        throw new Error("invalid-ke3")
      }
      challenges.delete(challengeId)
      return true
    }
  }
}
