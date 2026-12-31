import { wipeDpopKey } from "./dpop.js"

const SETTINGS_KEYS = ["serverUrl", "apiToken", "theme", "userId", "username", "monarchMode", "dpopBound"]
const TOKEN_KEY = "apiToken"
const THEME_KEY = "theme"
const USER_ID_KEY = "userId"
const USERNAME_KEY = "username"
const MONARCH_MODE_KEY = "monarchMode"
const DPOP_BOUND_KEY = "dpopBound"
const SESSION_MONARCH_USERNAME_KEY = "monarchSessionUsername"
const LEGACY_PASSPHRASE_KEY = "vaultPassphrase"
const VAULT_SESSION_KEY = "vaultSession"
const VAULT_TIMEOUT_KEY = "vaultTimeout"
const STAGED_FILLS_KEY = "stagedEntryFills"
const PENDING_SAVE_MEMORY_TTL_MS = 5 * 60 * 1000
const pendingLoginSaves = new Map()

function getArea(areaName) {
  const area = chrome?.storage?.[areaName]

  if (!area) {
    throw new Error(`Storage area "${areaName}" is not available in this browser.`)
  }

  return area
}

function invokeStorage(areaName, method, arg) {
  const area = getArea(areaName)

  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (err, result) => {
      if (settled) return
      settled = true
      if (err) reject(err)
      else resolve(result)
    }

    try {
      const maybePromise = area[method](arg, (result) => {
        if (chrome?.runtime?.lastError) {
          finish(new Error(chrome.runtime.lastError.message))
          return
        }
        finish(null, result)
      })
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (result) => finish(null, result),
          (err) => finish(err)
        )
      }
    } catch (error) {
      finish(error)
    }
  })
}

export function storageGet(areaName, keys) {
  return invokeStorage(areaName, "get", keys).then((result) => result || {})
}

export function storageSet(areaName, values) {
  return invokeStorage(areaName, "set", values).then(() => undefined)
}

export function storageRemove(areaName, keys) {
  return invokeStorage(areaName, "remove", keys).then(() => undefined)
}

export const DEFAULT_SERVER_URL = "https://elektrine.com"

function normalizeUserId(value) {
  const num = typeof value === "number" ? value : Number.parseInt(String(value ?? ""), 10)
  return Number.isInteger(num) && num > 0 ? num : null
}

function isMonarchPseudonymValue(value) {
  return typeof value === "string" && /^a[0-9a-f]{14}$/i.test(value.trim())
}

function normalizeStoredUsername(value) {
  if (typeof value !== "string") return null
  const trimmed = value.trim()
  if (!trimmed) return null
  return isMonarchPseudonymValue(trimmed) ? "Monarch" : trimmed
}

export async function getMonarchSessionUsername() {
  try {
    const values = await storageGet("session", [VAULT_SESSION_KEY, SESSION_MONARCH_USERNAME_KEY])
    const session = values[VAULT_SESSION_KEY]
    if (!session || typeof session.mdk !== "string" || !session.mdk) return null
    if (session.expiresAt && Date.now() >= session.expiresAt) return null
    const raw = values[SESSION_MONARCH_USERNAME_KEY]
    return typeof raw === "string" && raw.trim() && !isMonarchPseudonymValue(raw)
      ? raw.trim()
      : null
  } catch (_error) {
    return null
  }
}

export async function setMonarchSessionUsername(username) {
  const clean =
    typeof username === "string" && username.trim() && !isMonarchPseudonymValue(username)
      ? username.trim()
      : null
  if (!clean || clean === "Monarch") {
    await storageRemove("session", SESSION_MONARCH_USERNAME_KEY).catch(() => {})
    return
  }
  await storageSet("session", { [SESSION_MONARCH_USERNAME_KEY]: clean })
}

export async function getSettings() {
  await migrateSessionTokenToLocal()

  const values = await storageGet("local", SETTINGS_KEYS)
  const apiToken = (values[TOKEN_KEY] || "").trim()
  const userId = apiToken ? normalizeUserId(values[USER_ID_KEY]) : null
  const rawStoredUsername = values[USERNAME_KEY]
  const monarchMode = Boolean(
    apiToken &&
      (values[MONARCH_MODE_KEY] === true ||
        rawStoredUsername === "Monarch" ||
        isMonarchPseudonymValue(rawStoredUsername))
  )
  let username = apiToken ? normalizeStoredUsername(rawStoredUsername) : null
  if (monarchMode) {
    // Plaintext Monarch username is held ONLY in session memory while unlocked
    // and never persisted to chrome.storage.local.
    const sessionUsername = await getMonarchSessionUsername()
    username = sessionUsername || "Monarch"
  }

  return {
    serverUrl: values.serverUrl || DEFAULT_SERVER_URL,
    apiToken,
    theme: apiToken ? values[THEME_KEY] || null : null,
    userId,
    username,
    monarchMode,
    dpopBound: Boolean(apiToken && values[DPOP_BOUND_KEY] === true)
  }
}

export async function saveSettings(settings) {
  const existing = await storageGet("local", [
    TOKEN_KEY,
    USER_ID_KEY,
    USERNAME_KEY,
    MONARCH_MODE_KEY,
    DPOP_BOUND_KEY
  ]).catch(() => ({}))
  const prevToken = (existing[TOKEN_KEY] || "").trim()
  const apiToken = (settings.apiToken || "").trim()
  const tokenChanged = !apiToken || (prevToken && prevToken !== apiToken)
  const localValues = {
    serverUrl: (settings.serverUrl || "").trim(),
    [TOKEN_KEY]: apiToken
  }

  if (Object.prototype.hasOwnProperty.call(settings, "theme")) {
    localValues[THEME_KEY] = settings.theme || null
  }

  const hasExplicitUid =
    Object.prototype.hasOwnProperty.call(settings, "userId") ||
    Object.prototype.hasOwnProperty.call(settings, "user_id") ||
    Object.prototype.hasOwnProperty.call(settings, "uid")
  const explicitUid = normalizeUserId(settings.userId ?? settings.user_id ?? settings.uid)

  if (apiToken && hasExplicitUid) {
    localValues[USER_ID_KEY] = explicitUid
  } else if (tokenChanged) {
    localValues[USER_ID_KEY] = null
  }

  const hasExplicitMonarch = Object.prototype.hasOwnProperty.call(settings, "monarchMode")
  const hasExplicitUsername = Object.prototype.hasOwnProperty.call(settings, "username")
  const explicitUsername = normalizeStoredUsername(settings.username)
  const inferredMonarch =
    isMonarchPseudonymValue(settings.username) ||
    (!tokenChanged &&
      (existing[MONARCH_MODE_KEY] === true || isMonarchPseudonymValue(existing[USERNAME_KEY])))
  const monarchMode = apiToken
    ? hasExplicitMonarch
      ? Boolean(settings.monarchMode)
      : Boolean(inferredMonarch)
    : false

  if (apiToken) {
    localValues[MONARCH_MODE_KEY] = monarchMode
  } else {
    localValues[MONARCH_MODE_KEY] = null
  }

  if (apiToken && monarchMode) {
    // Never persist a decrypted Monarch username to chrome.storage.local.
    localValues[USERNAME_KEY] = "Monarch"
  } else if (apiToken && hasExplicitUsername) {
    localValues[USERNAME_KEY] = explicitUsername
  } else if (tokenChanged) {
    localValues[USERNAME_KEY] = null
  }

  const hasExplicitDpop = Object.prototype.hasOwnProperty.call(settings, "dpopBound")
  if (apiToken && hasExplicitDpop) {
    localValues[DPOP_BOUND_KEY] = Boolean(settings.dpopBound)
  } else if (tokenChanged) {
    localValues[DPOP_BOUND_KEY] = false
  }

  await storageSet("local", localValues)

  const sessionRemovals = [TOKEN_KEY, THEME_KEY, USER_ID_KEY, USERNAME_KEY]
  if (tokenChanged || !monarchMode) {
    sessionRemovals.push(SESSION_MONARCH_USERNAME_KEY)
  }
  await storageRemove("session", sessionRemovals)

  if (!apiToken) {
    await storageRemove("local", [THEME_KEY, USER_ID_KEY, USERNAME_KEY, MONARCH_MODE_KEY, DPOP_BOUND_KEY])
    await wipeDpopKey().catch(() => {})
  } else {
    if (localValues[USER_ID_KEY] === null) {
      await storageRemove("local", USER_ID_KEY)
    }
    if (localValues[USERNAME_KEY] === null) {
      await storageRemove("local", USERNAME_KEY)
    }
    if (!monarchMode) {
      await storageRemove("local", MONARCH_MODE_KEY)
    }
  }
}

async function migrateSessionTokenToLocal() {
  try {
    const local = await storageGet("local", [TOKEN_KEY, THEME_KEY, "serverUrl"])
    if ((local[TOKEN_KEY] || "").trim()) return

    const session = await storageGet("session", [TOKEN_KEY, THEME_KEY])
    const sessionToken = (session[TOKEN_KEY] || "").trim()
    if (!sessionToken) return

    await storageSet("local", {
      [TOKEN_KEY]: sessionToken,
      [THEME_KEY]: session[THEME_KEY] || null
    })
    await storageRemove("session", [TOKEN_KEY, THEME_KEY])
  } catch (_error) {
  }
}

// The unlocked vault key lives in session storage, which the browser keeps in
// memory only: it survives the background worker being suspended and is gone
// when the browser closes or the extension reloads. Content scripts cannot
// read it (see restrictSessionStorage).
export async function getVaultSession() {
  const values = await storageGet("session", VAULT_SESSION_KEY)
  const session = values[VAULT_SESSION_KEY]

  return typeof session?.mdk === "string" && session.mdk ? session : null
}

export async function setVaultSession(session) {
  await storageSet("session", { [VAULT_SESSION_KEY]: session })
}

export async function clearVaultSession() {
  await storageRemove("session", [
    VAULT_SESSION_KEY,
    LEGACY_PASSPHRASE_KEY,
    SESSION_MONARCH_USERNAME_KEY
  ])
}

export async function restrictSessionStorage() {
  await chrome.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" })
}

export const VAULT_TIMEOUTS = [
  { value: "1", label: "1 minute" },
  { value: "5", label: "5 minutes" },
  { value: "15", label: "15 minutes" },
  { value: "30", label: "30 minutes" },
  { value: "60", label: "1 hour" },
  { value: "240", label: "4 hours" },
  { value: "restart", label: "On browser restart" }
]
const DEFAULT_VAULT_TIMEOUT = "15"

export async function getVaultTimeout() {
  const values = await storageGet("local", VAULT_TIMEOUT_KEY)
  const value = values[VAULT_TIMEOUT_KEY]

  return VAULT_TIMEOUTS.some((option) => option.value === value) ? value : DEFAULT_VAULT_TIMEOUT
}

export async function setVaultTimeout(value) {
  if (!VAULT_TIMEOUTS.some((option) => option.value === value)) {
    throw new Error("Unknown vault timeout.")
  }

  await storageSet("local", { [VAULT_TIMEOUT_KEY]: value })
}

function pendingSaveKey(tabId) {
  return tabId ? String(tabId) : null
}

function pendingSaveExpired(value) {
  return !value?.recordedAt || Date.now() - value.recordedAt > PENDING_SAVE_MEMORY_TTL_MS
}

async function sessionMapValues(storageKey) {
  const values = await storageGet("session", storageKey)
  return values[storageKey] || {}
}

async function getSessionMapEntry(storageKey, entryKey) {
  if (!entryKey) return null

  const values = await sessionMapValues(storageKey)
  return values[String(entryKey)] || null
}

async function setSessionMapEntry(storageKey, entryKey, value) {
  if (!entryKey) return

  const values = await sessionMapValues(storageKey)
  values[String(entryKey)] = value

  await storageSet("session", {
    [storageKey]: values
  })
}

async function clearSessionMapEntry(storageKey, entryKey) {
  if (!entryKey) return

  const values = await sessionMapValues(storageKey)
  delete values[String(entryKey)]

  await storageSet("session", {
    [storageKey]: values
  })
}

export async function getPendingSave(tabId) {
  const key = pendingSaveKey(tabId)
  if (!key) return null

  const value = pendingLoginSaves.get(key) || null

  if (pendingSaveExpired(value)) {
    pendingLoginSaves.delete(key)
    return null
  }

  return value
}

export async function setPendingSave(tabId, value) {
  const key = pendingSaveKey(tabId)
  if (!key) return

  pendingLoginSaves.set(key, value)
}

export async function clearPendingSave(tabId) {
  const key = pendingSaveKey(tabId)
  if (!key) return

  pendingLoginSaves.delete(key)
}

export async function getStagedFill(tabId) {
  return getSessionMapEntry(STAGED_FILLS_KEY, tabId)
}

export async function setStagedFill(tabId, value) {
  await setSessionMapEntry(STAGED_FILLS_KEY, tabId, value)
}

export async function clearStagedFill(tabId) {
  await clearSessionMapEntry(STAGED_FILLS_KEY, tabId)
}

const PASSKEYS_ENABLED_KEY = "passkeysEnabled"

// On unless turned off in settings.
export async function getPasskeysEnabled() {
  const values = await storageGet("local", PASSKEYS_ENABLED_KEY)
  return values[PASSKEYS_ENABLED_KEY] !== false
}

export async function setPasskeysEnabled(enabled) {
  await storageSet("local", { [PASSKEYS_ENABLED_KEY]: Boolean(enabled) })
}

const PENDING_PAIRING_KEY = "pendingPairing"
const PENDING_PAIRING_TTL_MS = 10 * 60 * 1000

export async function setPendingPairing({ pairingId, pairingSecret, origin }) {
  await storageSet("session", {
    [PENDING_PAIRING_KEY]: {
      pairingId,
      pairingSecret,
      origin,
      expiresAt: Date.now() + PENDING_PAIRING_TTL_MS
    }
  })
}

export async function getPendingPairing() {
  const result = await storageGet("session", [PENDING_PAIRING_KEY])
  const pairing = result?.[PENDING_PAIRING_KEY]

  if (!pairing || typeof pairing.expiresAt !== "number" || pairing.expiresAt < Date.now()) {
    return null
  }

  return pairing
}

export async function clearPendingPairing() {
  await storageRemove("session", [PENDING_PAIRING_KEY])
}

// The derived scoped subkeys the connect page handed over, held only until the token arrives.
export async function setPendingPairingKey(vaultKey, meta = {}) {
  const pairing = await getPendingPairing()
  if (!pairing) return false

  const pairingUsername = normalizeStoredUsername(meta?.username)
  const pairingKeyScope = meta?.keyScope === "mdk" ? "mdk" : "nerve"
  const pairingEngramKey =
    typeof meta?.engramKey === "string" && meta.engramKey.trim() !== ""
      ? meta.engramKey.trim()
      : null
  const pairingSomaKey =
    typeof meta?.somaKey === "string" && meta.somaKey.trim() !== ""
      ? meta.somaKey.trim()
      : null
  await storageSet("session", {
    [PENDING_PAIRING_KEY]: {
      ...pairing,
      vaultKey,
      pairingKeyScope,
      ...(pairingEngramKey ? { pairingEngramKey } : {}),
      ...(pairingSomaKey ? { pairingSomaKey } : {}),
      ...(pairingUsername ? { pairingUsername } : {})
    }
  })
  return true
}

export async function takePendingPairingHandoff() {
  const result = await storageGet("session", [PENDING_PAIRING_KEY])
  const {
    vaultKey = null,
    pairingUsername = null,
    pairingKeyScope = "nerve",
    pairingEngramKey = null,
    pairingSomaKey = null,
    ...pairing
  } = result?.[PENDING_PAIRING_KEY] || {}

  if (vaultKey || pairingUsername || pairingEngramKey || pairingSomaKey) {
    await storageSet("session", { [PENDING_PAIRING_KEY]: pairing })
  }
  return {
    key: vaultKey,
    engramKey: pairingEngramKey,
    somaKey: pairingSomaKey,
    username: pairingUsername,
    keyScope: pairingKeyScope || "nerve"
  }
}

export async function takePendingPairingKey() {
  const { key } = await takePendingPairingHandoff()
  return key
}

const GENERATOR_OPTIONS_KEY = "generatorOptions"

export async function getGeneratorOptions() {
  const values = await storageGet("local", GENERATOR_OPTIONS_KEY)
  const options = values[GENERATOR_OPTIONS_KEY]
  return options && typeof options === "object" ? options : {}
}

export async function setGeneratorOptions(options) {
  await storageSet("local", { [GENERATOR_OPTIONS_KEY]: options })
}

const NEVER_SAVE_HOSTS_KEY = "neverSaveHosts"

function normalizedHost(host) {
  return String(host || "").trim().toLowerCase()
}

export async function getNeverSaveHosts() {
  const values = await storageGet("local", NEVER_SAVE_HOSTS_KEY)
  const hosts = values[NEVER_SAVE_HOSTS_KEY]
  return Array.isArray(hosts) ? hosts.filter((host) => typeof host === "string" && host) : []
}

export async function addNeverSaveHost(host) {
  const value = normalizedHost(host)
  if (!value) return

  const hosts = await getNeverSaveHosts()
  if (hosts.includes(value)) return

  await storageSet("local", { [NEVER_SAVE_HOSTS_KEY]: [...hosts, value].sort() })
}

export async function removeNeverSaveHost(host) {
  const value = normalizedHost(host)
  const hosts = await getNeverSaveHosts()

  await storageSet("local", { [NEVER_SAVE_HOSTS_KEY]: hosts.filter((candidate) => candidate !== value) })
}

export const CLIPBOARD_CLEAR_OPTIONS = [
  { value: 0, label: "Never" },
  { value: 10, label: "10 seconds" },
  { value: 20, label: "20 seconds" },
  { value: 30, label: "30 seconds" },
  { value: 60, label: "1 minute" },
  { value: 120, label: "2 minutes" },
  { value: 300, label: "5 minutes" }
]
const CLIPBOARD_CLEAR_KEY = "clipboardClearSeconds"
const DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30

export async function getClipboardClearSeconds() {
  const values = await storageGet("local", CLIPBOARD_CLEAR_KEY)
  const value = values[CLIPBOARD_CLEAR_KEY]

  return CLIPBOARD_CLEAR_OPTIONS.some((option) => option.value === value) ? value : DEFAULT_CLIPBOARD_CLEAR_SECONDS
}

export async function setClipboardClearSeconds(seconds) {
  const value = Number(seconds)

  if (!CLIPBOARD_CLEAR_OPTIONS.some((option) => option.value === value)) {
    throw new Error("Unknown clipboard clear delay.")
  }

  await storageSet("local", { [CLIPBOARD_CLEAR_KEY]: value })
}

const ENTRY_LAST_USED_KEY = "entryLastUsed"
const ENTRY_LAST_USED_LIMIT = 500

// { [entryId]: timestamp } of the last fill, used to pick a login for the shortcut.
export async function getEntryLastUsed() {
  const values = await storageGet("local", ENTRY_LAST_USED_KEY)
  const map = values[ENTRY_LAST_USED_KEY]
  return map && typeof map === "object" ? map : {}
}

export async function recordEntryUsed(entryId) {
  if (!entryId) return

  const map = await getEntryLastUsed()
  map[String(entryId)] = Date.now()

  const recent = Object.entries(map)
    .sort((left, right) => right[1] - left[1])
    .slice(0, ENTRY_LAST_USED_LIMIT)

  await storageSet("local", { [ENTRY_LAST_USED_KEY]: Object.fromEntries(recent) })
}
