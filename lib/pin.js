// PIN unlock, as Bitwarden does it with "lock with master password on browser
// restart": the disk holds only the PIN encrypted under the vault key, and the
// vault key encrypted under the PIN lives in session storage (memory). After a
// restart the account password or passkey unlocks once and the PIN copy is made again.
import { argon2idAsync } from "./vendor/noble-hashes/argon2.js"
import {
  base64ToBytes,
  bytesToBase64,
  decryptValue,
  deriveFeatureKey,
  deriveFeatureKeyBytes,
  encryptValue
} from "./crypto.js"
import { storageGet, storageRemove, storageSet } from "./storage.js"

const PIN_LOCAL_KEY = "pinEncrypted"
const PIN_SESSION_KEY = "pinEnvelope"
const MAX_ATTEMPTS = 5
const KDF = { t: 3, m: 65536, p: 1, dkLen: 32 }
const PIN_AAD = { purpose: "elektrine-nerve-pin" }
const ENVELOPE_AAD = { purpose: "elektrine-nerve-pin-envelope" }

export async function pinStatus() {
  const [local, session] = await Promise.all([
    storageGet("local", PIN_LOCAL_KEY),
    storageGet("session", PIN_SESSION_KEY)
  ])

  return { enabled: Boolean(local[PIN_LOCAL_KEY]), available: Boolean(session[PIN_SESSION_KEY]) }
}

// Derives the PIN wrapping key from the "nerve" subkey so a PIN set under
// passkey pairing ("nerve" scope) and a PIN set under password unlock ("mdk"
// scope) share the exact same wrapping key seamlessly.
async function deriveUnifiedPinVaultKey(keyBytes, keyScope = "mdk") {
  if (keyScope === "nerve") {
    return deriveFeatureKey(keyBytes, "nerve-pin")
  }
  const nerveBytes = await deriveFeatureKeyBytes(keyBytes, "nerve")
  try {
    return await deriveFeatureKey(nerveBytes, "nerve-pin")
  } finally {
    nerveBytes.fill(0)
  }
}

export async function setPin(
  mdk,
  pin,
  { keyScope = "mdk", engramKey = null, somaKey = null } = {}
) {
  if (!/^\d{4,32}$/.test(String(pin))) throw new Error("Use 4 or more digits.")

  const vaultKey = await deriveUnifiedPinVaultKey(mdk, keyScope)
  await storageSet("local", { [PIN_LOCAL_KEY]: await encryptValue(String(pin), vaultKey, PIN_AAD) })
  await sealEnvelope(mdk, String(pin), { keyScope, engramKey, somaKey })
}

// After an account-password or passkey unlock: rebuild the in-memory PIN copy.
export async function restorePin(
  mdk,
  { keyScope = "mdk", engramKey = null, somaKey = null } = {}
) {
  const local = await storageGet("local", PIN_LOCAL_KEY)
  if (!local[PIN_LOCAL_KEY]) return

  let pin = null
  let migratedLegacy = false
  try {
    const unifiedKey = await deriveUnifiedPinVaultKey(mdk, keyScope)
    try {
      pin = await decryptValue(local[PIN_LOCAL_KEY], unifiedKey, PIN_AAD)
    } catch (_unifiedError) {
      if (keyScope !== "mdk") throw _unifiedError
      // Backwards compatibility for PINs encrypted directly under MDK.
      const legacyKey = await deriveFeatureKey(mdk, "nerve-pin")
      pin = await decryptValue(local[PIN_LOCAL_KEY], legacyKey, PIN_AAD)
      migratedLegacy = true
    }

    if (migratedLegacy) {
      await storageSet("local", { [PIN_LOCAL_KEY]: await encryptValue(pin, unifiedKey, PIN_AAD) })
    }
    await sealEnvelope(mdk, pin, { keyScope, engramKey, somaKey })
  } catch (_error) {
    // Encrypted under an older vault key: PIN unlock has to be set up again.
    await clearPin()
  }
}

let pinUnlockQueue = Promise.resolve()

export function unlockBundleWithPin(pin) {
  const run = pinUnlockQueue.then(() => doUnlockBundleWithPin(pin))
  pinUnlockQueue = run.catch(() => {})
  return run
}

export async function unlockWithPin(pin) {
  const bundle = await unlockBundleWithPin(pin)
  if (bundle.engramKeyBytes) bundle.engramKeyBytes.fill(0)
  if (bundle.somaKeyBytes) bundle.somaKeyBytes.fill(0)
  return bundle.bytes
}

export async function getPinKeyScope() {
  const session = await storageGet("session", PIN_SESSION_KEY)
  return session?.[PIN_SESSION_KEY]?.keyScope === "nerve" ? "nerve" : "mdk"
}

function normalizeOptionalSubkeyBase64(value) {
  if (value instanceof Uint8Array && value.byteLength === 32) {
    return bytesToBase64(value)
  }
  if (typeof value === "string" && value.trim() !== "") {
    return value.trim()
  }
  return null
}

function decodeOptionalKeyBytes(value) {
  if (typeof value !== "string" || !value.trim()) return null
  try {
    const bytes = base64ToBytes(value.trim())
    if (bytes.byteLength === 32) return bytes
    bytes.fill(0)
    return null
  } catch (_error) {
    return null
  }
}

async function doUnlockBundleWithPin(pin) {
  const session = await storageGet("session", PIN_SESSION_KEY)
  const envelope = session[PIN_SESSION_KEY]

  if (!envelope) {
    throw new Error("Unlock with your account password or passkey once after the browser restarts.")
  }

  // Increment and persist attempt counter BEFORE running Argon2id so concurrent
  // or crashed attempts cannot bypass the lockout budget.
  const nextAttempts = (envelope.attempts || 0) + 1
  if (nextAttempts > MAX_ATTEMPTS) {
    await storageRemove("session", PIN_SESSION_KEY)
    throw new Error("Too many wrong PINs. Unlock with your account password or passkey.")
  }
  await storageSet("session", { [PIN_SESSION_KEY]: { ...envelope, attempts: nextAttempts } })

  try {
    const key = await pinKey(String(pin), base64ToBytes(envelope.salt))
    const decrypted = await decryptValue(envelope.payload, key, ENVELOPE_AAD)
    await storageSet("session", { [PIN_SESSION_KEY]: { ...envelope, attempts: 0 } })
    const keyScope = envelope.keyScope === "nerve" ? "nerve" : "mdk"

    if (envelope.format === "bundle") {
      const parsed = JSON.parse(decrypted)
      return {
        bytes: base64ToBytes(parsed.mdk),
        keyScope,
        engramKeyBytes: decodeOptionalKeyBytes(parsed.engramKey),
        somaKeyBytes: decodeOptionalKeyBytes(parsed.somaKey)
      }
    }

    return {
      bytes: base64ToBytes(decrypted),
      keyScope,
      engramKeyBytes: null,
      somaKeyBytes: null
    }
  } catch (_error) {
    if (nextAttempts >= MAX_ATTEMPTS) {
      await storageRemove("session", PIN_SESSION_KEY)
      throw new Error("Too many wrong PINs. Unlock with your account password or passkey.")
    }

    throw new Error(
      `Wrong PIN. ${MAX_ATTEMPTS - nextAttempts} ${MAX_ATTEMPTS - nextAttempts === 1 ? "try" : "tries"} left.`
    )
  }
}

export async function clearPin() {
  await Promise.all([storageRemove("local", PIN_LOCAL_KEY), storageRemove("session", PIN_SESSION_KEY)])
}

export const clearPinState = clearPin

async function sealEnvelope(
  mdk,
  pin,
  { keyScope = "mdk", engramKey = null, somaKey = null } = {}
) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const encodedEngram = normalizeOptionalSubkeyBase64(engramKey)
  const encodedSoma = normalizeOptionalSubkeyBase64(somaKey)
  const useBundle = Boolean(encodedEngram || encodedSoma)
  const plaintext = useBundle
    ? JSON.stringify({
        mdk: bytesToBase64(mdk),
        ...(encodedEngram ? { engramKey: encodedEngram } : {}),
        ...(encodedSoma ? { somaKey: encodedSoma } : {})
      })
    : bytesToBase64(mdk)
  const payload = await encryptValue(plaintext, await pinKey(pin, salt), ENVELOPE_AAD)
  await storageSet("session", {
    [PIN_SESSION_KEY]: {
      salt: bytesToBase64(salt),
      payload,
      keyScope: keyScope === "nerve" ? "nerve" : "mdk",
      ...(useBundle ? { format: "bundle" } : {}),
      attempts: 0
    }
  })
}

async function pinKey(pin, salt) {
  const pinBytes = new TextEncoder().encode(pin)
  let bytes = null
  try {
    bytes = await argon2idAsync(pinBytes, salt, KDF)
    return await crypto.subtle.importKey("raw", bytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"])
  } finally {
    pinBytes.fill(0)
    if (bytes) bytes.fill(0)
  }
}
