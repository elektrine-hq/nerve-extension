// A local copy of the vault so Nerve opens instantly and works offline, as
// Bitwarden's does. It holds only what the server holds: ciphertext and the
// wrapped vault key. It is keyed to the server and account, so a different
// sign-in never reads another's copy, and signing out removes it.
import { listAllEntries } from "./api.js"
import { storageGet, storageRemove, storageSet } from "./storage.js"

const CACHE_KEY = "vaultCache"
const PASSKEY_SUMMARY_KEY = "vaultPasskeySummary"

export async function cachedVault(settings) {
  const values = await storageGet("local", CACHE_KEY)
  const cache = values[CACHE_KEY]

  if (!cache || cache.account !== (await accountId(settings))) return null
  return cache
}

// Fetches every entry with its ciphertext and stores it. Throws when offline.
export async function syncVault(settings) {
  const data = await listAllEntries(settings, { secrets: true })
  const cache = { account: await accountId(settings), syncedAt: Date.now(), data }
  await storageSet("local", { [CACHE_KEY]: cache })
  return cache
}

// The vault listing: the cached copy when it is fresh enough, else a sync,
// falling back to the cached copy when the server can't be reached.
export async function vaultListing(settings, { maxAgeMs = 0 } = {}) {
  const cache = await cachedVault(settings)

  if (cache && maxAgeMs > 0 && Date.now() - cache.syncedAt <= maxAgeMs) {
    return { data: cache.data, syncedAt: cache.syncedAt, offline: false }
  }

  try {
    const fresh = await syncVault(settings)
    return { data: fresh.data, syncedAt: fresh.syncedAt, offline: false }
  } catch (error) {
    if (!cache || !offlineError(error)) throw error
    return { data: cache.data, syncedAt: cache.syncedAt, offline: true }
  }
}

// An entry with its ciphertext from the cached copy, or null.
export async function cachedEntry(settings, entryId) {
  const cache = await cachedVault(settings)
  const entry = cache?.data?.entries?.find((item) => item.id === entryId)
  return entry?.encrypted_password ? entry : null
}

export async function getCachedPasskeyCount(settings) {
  const values = await storageGet("local", PASSKEY_SUMMARY_KEY)
  const summary = values[PASSKEY_SUMMARY_KEY]

  if (!summary || summary.account !== (await accountId(settings))) return null
  return Number.isInteger(summary.count) && summary.count >= 0 ? summary.count : null
}

export async function setCachedPasskeyCount(settings, count) {
  const normalized = Number.isInteger(count) && count >= 0 ? count : 0
  await storageSet("local", {
    [PASSKEY_SUMMARY_KEY]: {
      account: await accountId(settings),
      count: normalized,
      updatedAt: Date.now()
    }
  })
}

export async function clearVaultCache() {
  await storageRemove("local", [CACHE_KEY, PASSKEY_SUMMARY_KEY])
}

// Only an unreachable server falls back to the copy; a refused token or a
// server error must still surface.
export function offlineError(error) {
  return /could not reach/i.test(String(error?.message || ""))
}

async function accountId(settings) {
  const text = `${settings.serverUrl || ""}\n${settings.apiToken || ""}`
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("")
}
