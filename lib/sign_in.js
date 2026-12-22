// Signs in from the extension itself, without opening the website. SRP proves
// the password to the server without sending it. Legacy accounts with no SRP v3
// verifier require explicit user confirmation on first sign-in and are strictly
// blocked from downgrading once SRP has completed for an identity.

import { loginWithAccount, opaqueParams, opaqueVerify, srpChallenge, srpVerify } from "./api.js"
import { accountSrpSecret, base64ToBytes, bytesToBase64 } from "./crypto.js"
import {
  PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE,
  opaqueLoginFinish,
  opaqueLoginStart,
  resolveServerXwingPk
} from "./opaque_client.js"
import { isOfficialElektrineOrigin, normalizeOrigin } from "./release_key.js"
import { clientProof, createVerifier, normalizeIdentity, verifyServerProof } from "./srp_client.js"

export const SRP_VERSION = 3
export const LEGACY_UPGRADE_CONFIRMATION_CODE = "legacy-upgrade-confirmation-required"
export const SRP_DOWNGRADE_BLOCKED_CODE = "srp-downgrade-blocked"
export { PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE }

const SRP_REMEMBERED_PREFIX = "elektrine:srp:"
const SRP_HASHED_V3_PREFIX = "elektrine:srp-h3:"
const OPAQUE_HASHED_PREFIX = "elektrine:opaque-h1:"
const OPAQUE_PQ_ORIGIN_PREFIX = "elektrine:opaque-pq-v1:"
const encoder = new TextEncoder()

function legacyStorageKey(identity) {
  return `${SRP_REMEMBERED_PREFIX}${identity}`
}

async function hashedStorageKey(identity) {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(`elektrine-srp-pin-v1:${identity}`))
  )
  const hex = Array.from(digest.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("")
  return `${SRP_HASHED_V3_PREFIX}${hex}`
}

async function hashedOpaqueStorageKey(identity) {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(`elektrine-opaque-pin-v1:${identity}`))
  )
  const hex = Array.from(digest.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("")
  return `${OPAQUE_HASHED_PREFIX}${hex}`
}

async function hashedOpaquePqOriginKey(serverUrl) {
  const origin = normalizeOrigin(serverUrl) || String(serverUrl || "").trim().toLowerCase()
  if (!origin) return null
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(`elektrine-opaque-pq-pin-v1:${origin}`))
  )
  const hex = Array.from(digest.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("")
  return `${OPAQUE_PQ_ORIGIN_PREFIX}${hex}`
}

export async function getPinnedOpaquePq(serverUrl) {
  const key = await hashedOpaquePqOriginKey(serverUrl)
  if (!key) return null
  const stored = await readLocalValue(key)
  if (stored === "xwing" || stored?.pq_ake === "xwing") return "xwing"
  return null
}

export async function rememberOpaquePq(serverUrl, pqAke = "xwing") {
  if (pqAke !== "xwing") return
  const key = await hashedOpaquePqOriginKey(serverUrl)
  if (!key) return
  await writeLocalValues({ [key]: "xwing" })
}

export async function resolvePinnedOpaquePqParams(serverUrl, params, { requireXwing: explicitRequire = false } = {}) {
  const pinned = await getPinnedOpaquePq(serverUrl)
  const requireXwing = Boolean(
    explicitRequire || pinned === "xwing" || isOfficialElektrineOrigin(serverUrl)
  )
  const serverXwingPk = resolveServerXwingPk(params, { requireXwing })
  return {
    serverXwingPk,
    requireXwing: Boolean(requireXwing || params?.pq_ake === "xwing"),
    usedXwing: Boolean(serverXwingPk)
  }
}

async function readLocalAll() {
  const storage = globalThis.chrome?.storage?.local
  if (!storage?.get) return {}

  if (storage.get.length >= 2) {
    return new Promise((resolve) => {
      storage.get(null, (result) => {
        void globalThis.chrome?.runtime?.lastError
        resolve(result || {})
      })
    })
  }

  return (await storage.get(null)) || {}
}

async function readLocalValue(key) {
  const storage = globalThis.chrome?.storage?.local
  if (!storage?.get) return undefined

  if (storage.get.length >= 2) {
    return new Promise((resolve) => {
      storage.get(key, (result) => {
        void globalThis.chrome?.runtime?.lastError
        resolve(result?.[key])
      })
    })
  }

  const stored = await storage.get(key)
  return stored?.[key]
}

async function writeLocalValues(values) {
  const storage = globalThis.chrome?.storage?.local
  if (!storage?.set) return

  if (storage.set.length >= 2) {
    await new Promise((resolve) => {
      storage.set(values, () => {
        void globalThis.chrome?.runtime?.lastError
        resolve()
      })
    })
    return
  }

  await storage.set(values)
}

async function removeLocalKeys(keys) {
  const storage = globalThis.chrome?.storage?.local
  if (!storage?.remove || !keys || (Array.isArray(keys) && keys.length === 0)) return

  if (storage.remove.length >= 2) {
    await new Promise((resolve) => {
      storage.remove(keys, () => {
        void globalThis.chrome?.runtime?.lastError
        resolve()
      })
    })
    return
  }

  await storage.remove(keys)
}

function parseSrpVersion(raw) {
  if (raw === "3" || raw === "2" || raw === "1" || raw === 3 || raw === 2 || raw === 1 || raw === true) {
    return String(raw === true ? "1" : raw)
  }
  return null
}

export async function purgeLegacyPlaintextSrpKeys() {
  try {
    const all = await readLocalAll()
    const legacyKeys = Object.keys(all).filter((key) => key.startsWith(SRP_REMEMBERED_PREFIX))
    if (legacyKeys.length === 0) return

    const migrated = {}
    for (const key of legacyKeys) {
      const normalized = normalizeIdentity(key.slice(SRP_REMEMBERED_PREFIX.length))
      const version = parseSrpVersion(all[key])
      if (normalized && version) {
        const hashedKey = await hashedStorageKey(normalized)
        if (!all[hashedKey]) {
          migrated[hashedKey] = version
        }
      }
    }

    if (Object.keys(migrated).length > 0) {
      await writeLocalValues(migrated)
    }
    await removeLocalKeys(legacyKeys)
  } catch (_error) {
    // Ignore storage enumeration errors.
  }
}

export async function srpCompleted(identity) {
  const normalized = normalizeIdentity(identity)
  if (!normalized) return null

  const hashedKey = await hashedStorageKey(normalized)
  const hashedVersion = parseSrpVersion(await readLocalValue(hashedKey))
  if (hashedVersion) return hashedVersion

  const legacyKey = legacyStorageKey(normalized)
  const legacyVersion = parseSrpVersion(await readLocalValue(legacyKey))
  if (legacyVersion) {
    // Migrate legacy plaintext pin to hashed key and immediately scrub plaintext identity.
    await writeLocalValues({ [hashedKey]: legacyVersion })
    await removeLocalKeys(legacyKey)
    return legacyVersion
  }

  return null
}

export async function rememberSrp(identity, version = SRP_VERSION) {
  const normalized = normalizeIdentity(identity)
  if (!normalized) return
  const hashedKey = await hashedStorageKey(normalized)
  await writeLocalValues({ [hashedKey]: String(version) })
  await removeLocalKeys(legacyStorageKey(normalized))
}

async function rememberCompletedIdentities(primaryIdentity, secondaryIdentity, version = SRP_VERSION) {
  await rememberSrp(primaryIdentity, version)
  if (secondaryIdentity && normalizeIdentity(secondaryIdentity) !== normalizeIdentity(primaryIdentity)) {
    await rememberSrp(secondaryIdentity, version)
  }
}

function downgradeError(message) {
  const error = new Error(message)
  error.code = SRP_DOWNGRADE_BLOCKED_CODE
  error.reason = "srp_downgrade_blocked"
  return error
}

function legacyConfirmationError() {
  const error = new Error(
    "The server says this account is a legacy pre-SRP account and wants to migrate your sign-in. Never continue if you created this account with Zero-Knowledge encryption."
  )
  error.code = LEGACY_UPGRADE_CONFIRMATION_CODE
  error.reason = LEGACY_UPGRADE_CONFIRMATION_CODE
  return error
}

async function currentVerifier(identity, secret, salt) {
  return { ...(await createVerifier(identity, secret, salt, SRP_VERSION)), version: SRP_VERSION }
}

// A fresh salt is a fresh account key, so an account that has one keeps its salt.
async function newVerifier(identity, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  return currentVerifier(identity, await accountSrpSecret(password, bytesToBase64(salt)), salt)
}

function upgradedVerifier(version, identity, secret, password, salt) {
  if (version === SRP_VERSION) return null
  if (version === 2) return currentVerifier(identity, secret, base64ToBytes(salt))
  return newVerifier(identity, password)
}

export async function signIn(
  { serverUrl, username, password, twoFactorCode, allowLegacyUpgrade = false },
  extraOptions = {}
) {
  const allowLegacy = Boolean(allowLegacyUpgrade || extraOptions?.allowLegacyUpgrade)
  const requestOptions = {
    client: "nerve_extension",
    ...(twoFactorCode ? { two_factor_code: twoFactorCode } : {})
  }
  const params = await opaqueParams(serverUrl).catch((err) =>
    err?.status === 404 || err?.status === 405 ? null : Promise.reject(err)
  )
  const { serverXwingPk, requireXwing, usedXwing } = await resolvePinnedOpaquePqParams(
    serverUrl,
    params,
    { requireXwing: Boolean(extraOptions?.requireXwing) }
  )
  const opaqueStart = await opaqueLoginStart(password, {
    serverXwingPk,
    requireXwing
  })
  let challenge
  try {
    challenge = await srpChallenge(serverUrl, username, {
      ke1: opaqueStart.ke1,
      ...(opaqueStart.pqCt ? { pq_ct: opaqueStart.pqCt } : {})
    })
  } catch (error) {
    if (opaqueStart.state?.passwordBytes instanceof Uint8Array) opaqueStart.state.passwordBytes.fill(0)
    if (opaqueStart.state?.pqCtx?.ss instanceof Uint8Array) opaqueStart.state.pqCtx.ss.fill(0)
    throw error
  }
  const normalizedUsername = normalizeIdentity(username)

  if (challenge?.mode === "opaque") {
    const finished = await opaqueLoginFinish(opaqueStart.state, challenge.ke2)
    try {
      const session = await opaqueVerify(serverUrl, {
        username,
        challenge_id: challenge.challenge_id,
        ke3: finished.ke3,
        ...requestOptions
      })
      await rememberSrp(normalizedUsername, SRP_VERSION)
      await writeLocalValues({ [await hashedOpaqueStorageKey(normalizedUsername)]: 1 })
      if (usedXwing) {
        await rememberOpaquePq(serverUrl, "xwing")
      }
      Object.defineProperty(session, "_opaqueKek", {
        value: finished.kek,
        enumerable: false,
        configurable: true
      })
      return session
    } catch (error) {
      if (finished.kek instanceof Uint8Array) finished.kek.fill(0)
      throw error
    } finally {
      if (finished.sessionKey instanceof Uint8Array) finished.sessionKey.fill(0)
      if (finished.exportKey instanceof Uint8Array) finished.exportKey.fill(0)
    }
  }

  if (opaqueStart.state?.passwordBytes instanceof Uint8Array) opaqueStart.state.passwordBytes.fill(0)
  if (opaqueStart.state?.pqCtx?.ss instanceof Uint8Array) opaqueStart.state.pqCtx.ss.fill(0)

  const identity = normalizeIdentity(challenge?.identity || normalizedUsername) || normalizedUsername

  const localAllForOpaque = await readLocalAll()
  const opaquePinned =
    Boolean(localAllForOpaque[await hashedOpaqueStorageKey(identity)]) ||
    (identity !== normalizedUsername &&
      Boolean(localAllForOpaque[await hashedOpaqueStorageKey(normalizedUsername)]))
  if (opaquePinned) {
    throw downgradeError(
      "Security warning: this account uses OPAQUE sign-in. Refusing SRP downgrade."
    )
  }

  const completedIdentity = await srpCompleted(identity)
  const completedUsername =
    identity !== normalizedUsername ? await srpCompleted(normalizedUsername) : null
  const previouslyCompleted = completedIdentity || completedUsername

  if (challenge?.enroll) {
    if (previouslyCompleted) {
      throw downgradeError(
        "Security warning: this account previously completed zero-knowledge SRP sign-in, but the server asked for a plaintext password enrollment (possible downgrade attack)."
      )
    }

    if (!allowLegacy) {
      throw legacyConfirmationError()
    }

    const session = await loginWithAccount(serverUrl, username, password, {
      ...requestOptions,
      srp: await newVerifier(identity, password)
    })
    await rememberCompletedIdentities(identity, normalizedUsername, SRP_VERSION)
    return session
  }

  const version = Number(challenge?.version)
  if (![1, 2, SRP_VERSION].includes(version)) {
    throw new Error("Unsupported SRP protocol version from server.")
  }

  if (version < SRP_VERSION) {
    if (previouslyCompleted) {
      throw downgradeError(
        `Security warning: this account previously completed SRP sign-in, but the server offered legacy SRP v${version} (possible downgrade attack).`
      )
    }

    if (!allowLegacy) {
      throw legacyConfirmationError()
    }
  }

  const secret =
    version === 2 || version === SRP_VERSION
      ? await accountSrpSecret(password, challenge.salt, challenge.kdf)
      : password
  const proof = await clientProof(
    identity,
    secret,
    challenge.salt,
    challenge.B,
    version,
    challenge.m1_identity || identity
  )
  const upgrade = await upgradedVerifier(version, identity, secret, password, challenge.salt)

  const session = await srpVerify(serverUrl, {
    username,
    challenge_id: challenge.challenge_id,
    A: proof.A,
    M1: proof.M1,
    ...(upgrade ? { upgrade } : {}),
    ...requestOptions
  })
  if (!verifyServerProof(proof.expectedM2, session?.M2)) {
    throw new Error("Server SRP mutual authentication proof (M2) failed.")
  }
  await rememberCompletedIdentities(identity, normalizedUsername, SRP_VERSION)
  return session
}
