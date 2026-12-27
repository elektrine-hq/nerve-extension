// PIN unlock, as Bitwarden does it with "lock with master password on browser
// restart": the disk holds only the PIN encrypted under the vault key, and the
// vault key encrypted under the PIN lives in session storage (memory). After a
// restart the account password unlocks once and the PIN copy is made again.
import { argon2idAsync } from "./vendor/noble-hashes/argon2.js"
import { base64ToBytes, bytesToBase64, decryptValue, deriveFeatureKey, encryptValue } from "./crypto.js"

const PIN_LOCAL_KEY = "pinEncrypted"
const PIN_SESSION_KEY = "pinEnvelope"
const MAX_ATTEMPTS = 5
const KDF = { t: 3, m: 65536, p: 1, dkLen: 32 }
const PIN_AAD = { purpose: "elektrine-nerve-pin" }
const ENVELOPE_AAD = { purpose: "elektrine-nerve-pin-envelope" }

export async function pinStatus() {
  const [local, session] = await Promise.all([
    chrome.storage.local.get(PIN_LOCAL_KEY),
    chrome.storage.session.get(PIN_SESSION_KEY)
  ])

  return { enabled: Boolean(local[PIN_LOCAL_KEY]), available: Boolean(session[PIN_SESSION_KEY]) }
}

export async function setPin(mdk, pin, { keyScope = "mdk" } = {}) {
  if (!/^\d{4,32}$/.test(String(pin))) throw new Error("Use 4 or more digits.")

  const vaultKey = await deriveFeatureKey(mdk, "nerve-pin")
  await chrome.storage.local.set({ [PIN_LOCAL_KEY]: await encryptValue(String(pin), vaultKey, PIN_AAD) })
  await sealEnvelope(mdk, String(pin), keyScope)
}

// After an account-password unlock: rebuild the in-memory PIN copy.
export async function restorePin(mdk, { keyScope = "mdk" } = {}) {
  const local = await chrome.storage.local.get(PIN_LOCAL_KEY)
  if (!local[PIN_LOCAL_KEY]) return

  try {
    const pin = await decryptValue(local[PIN_LOCAL_KEY], await deriveFeatureKey(mdk, "nerve-pin"), PIN_AAD)
    await sealEnvelope(mdk, pin, keyScope)
  } catch (_error) {
    // Encrypted under an older vault key: PIN unlock has to be set up again.
    await clearPin()
  }
}

let pinUnlockQueue = Promise.resolve()

export function unlockWithPin(pin) {
  const run = pinUnlockQueue.then(() => doUnlockWithPin(pin))
  pinUnlockQueue = run.catch(() => {})
  return run
}

export async function getPinKeyScope() {
  const session = await chrome.storage.session.get(PIN_SESSION_KEY)
  return session?.[PIN_SESSION_KEY]?.keyScope === "nerve" ? "nerve" : "mdk"
}

async function doUnlockWithPin(pin) {
  const session = await chrome.storage.session.get(PIN_SESSION_KEY)
  const envelope = session[PIN_SESSION_KEY]

  if (!envelope) {
    throw new Error("Unlock with your account password once after the browser restarts.")
  }

  // Increment and persist attempt counter BEFORE running Argon2id so concurrent
  // or crashed attempts cannot bypass the lockout budget.
  const nextAttempts = (envelope.attempts || 0) + 1
  if (nextAttempts > MAX_ATTEMPTS) {
    await chrome.storage.session.remove(PIN_SESSION_KEY)
    throw new Error("Too many wrong PINs. Unlock with your account password.")
  }
  await chrome.storage.session.set({ [PIN_SESSION_KEY]: { ...envelope, attempts: nextAttempts } })

  try {
    const key = await pinKey(String(pin), base64ToBytes(envelope.salt))
    const mdk = base64ToBytes(await decryptValue(envelope.payload, key, ENVELOPE_AAD))
    await chrome.storage.session.set({ [PIN_SESSION_KEY]: { ...envelope, attempts: 0 } })
    return mdk
  } catch (_error) {
    if (nextAttempts >= MAX_ATTEMPTS) {
      await chrome.storage.session.remove(PIN_SESSION_KEY)
      throw new Error("Too many wrong PINs. Unlock with your account password.")
    }

    throw new Error(
      `Wrong PIN. ${MAX_ATTEMPTS - nextAttempts} ${MAX_ATTEMPTS - nextAttempts === 1 ? "try" : "tries"} left.`
    )
  }
}

export async function clearPin() {
  await Promise.all([chrome.storage.local.remove(PIN_LOCAL_KEY), chrome.storage.session.remove(PIN_SESSION_KEY)])
}

export const clearPinState = clearPin

async function sealEnvelope(mdk, pin, keyScope = "mdk") {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const payload = await encryptValue(bytesToBase64(mdk), await pinKey(pin, salt), ENVELOPE_AAD)
  await chrome.storage.session.set({
    [PIN_SESSION_KEY]: {
      salt: bytesToBase64(salt),
      payload,
      keyScope: keyScope === "nerve" ? "nerve" : "mdk",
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
