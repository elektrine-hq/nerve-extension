import {
  createEngramFileSource,
  createEngramSource,
  getVaultStatus,
  isOnionHostname,
  listEntries,
  listPasskeyEntries,
  normalizeServerUrl,
  opaqueConfirm,
  opaqueConfirmVerify,
  opaqueParams
} from "./lib/api.js"
import {
  base64ToBytes,
  bytesToBase64,
  clearAccountKeyCache,
  createPassphrase,
  createPassword,
  deriveFeatureKey,
  importFeatureKey,
  isClientPayload,
  isOpaqueExportPayload,
  resolveFeatureKey,
  unwrapOpaquePayload,
  unwrapWithSecret
} from "./lib/crypto.js"
import { opaqueLoginFinish, opaqueLoginStart } from "./lib/opaque_client.js"
import { createPasskeyFlow, openPasskeys } from "./lib/passkey_flow.js"
import {
  decryptMonarchIdentity,
  encryptEngramFileUpload,
  isMonarchPseudonym,
  loadItem,
  normalizeUserId,
  openMetadata,
  resolveUserId,
  sanitizeDisplayUsername,
  saveItem
} from "./lib/vault.js"
import { WORDS } from "./lib/wordlist.js"
import {
  addNeverSaveHost,
  clearPendingSave,
  clearStagedFill,
  clearVaultSession,
  getClipboardClearSeconds,
  getEntryLastUsed,
  getGeneratorOptions,
  getNeverSaveHosts,
  getPasskeysEnabled,
  getPendingPairing,
  setPendingPairingKey,
  takePendingPairingHandoff,
  takePendingPairingKey,
  getPendingSave,
  getStagedFill,
  getSettings,
  getVaultSession,
  getVaultTimeout,
  recordEntryUsed,
  saveSettings,
  restrictSessionStorage,
  setMonarchSessionUsername,
  setPendingSave,
  setStagedFill,
  setVaultSession
} from "./lib/storage.js"
import { engramErrorMessage, prepareEncryptedEngramSource } from "./lib/engram_capture.js"
import { verifyPage } from "./lib/code_verify.js"
import {
  fetchAndVerifyContinuityManifest,
  getPinnedContinuityManifest,
  resolveFailoverOrigins,
  verifyRuntimeInvariants
} from "./lib/continuity.js"
import { isOfficialElektrineOrigin, normalizeOrigin, sameNormalizedOrigin } from "./lib/release_key.js"
import {
  verifyRemoteFileSize,
  fetchRemoteFile,
  readResponseBytesWithinLimit,
  assertContentLengthWithinLimit,
  allowedRemoteFileUrl,
  normalizedContentType,
  downloadFilename,
  ENGRAM_CAPTURE_MAX_FILE_BYTES
} from "./lib/remote_file.js"
import {
  shouldPromptForPendingSave,
  findExistingEntry,
  rankEntries,
  entryAllowedForPage,
  entryFillable,
  defaultTitle,
  hostsRelated
} from "./lib/entry_match.js"
import { safeHost, webHost } from "./lib/url.js"
import { clearClipboard } from "./lib/clipboard_clear.js"
import {
  clearPin,
  pinStatus,
  restorePin,
  setPin,
  unlockBundleWithPin
} from "./lib/pin.js"
import {
  LEGACY_UPGRADE_CONFIRMATION_CODE,
  PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE,
  purgeLegacyPlaintextSrpKeys,
  rememberOpaquePq,
  resolvePinnedOpaquePqParams,
  signIn
} from "./lib/sign_in.js"
import {
  cachedVault,
  getCachedPasskeyCount,
  offlineError,
  setCachedPasskeyCount,
  vaultListing
} from "./lib/cache.js"

const PENDING_SAVE_EXPIRY_MS = 5 * 60 * 1000
const STAGED_FILL_EXPIRY_MS = 3 * 60 * 1000
const FEATURE = "nerve"
const ENGRAM_CONTEXT_MENUS = {
  PAGE: "engram-capture-page",
  SELECTION: "engram-capture-selection",
  FILE: "engram-capture-file"
}
const AUTOFILL_CONTEXT_MENU = "nerve-autofill"
const OFFSCREEN_URL = "offscreen.html"
const CLIPBOARD_CLEAR_ALARM = "nerve-clipboard-clear"
const PAIRING_KEY_ALARM = "nerve-pairing-key"
const VAULT_LOCK_ALARM = "nerve-vault-lock"
const CONTINUITY_REFRESH_ALARM = "nerve-continuity-refresh"
const CONTINUITY_REFRESH_PERIOD_MINUTES = 360
const CONTINUITY_STATUS_STORAGE_KEY = "continuityStatus"
const DEFAULT_CONTINUITY_ORIGIN = "https://elektrine.com"
const VAULT_LOCK_EARLY_TOLERANCE_MS = 500
const PAIRING_KEY_TTL_MS = 5 * 60 * 1000
const SEND_TAB_MESSAGE_TIMEOUT_MS = 2_500
const TAB_REQUEST_TIMEOUT_MS = 4_000
const ALLOWED_PAGE_PATTERNS = [
  "https://*/*",
  "http://*.onion/*",
  "http://localhost/*",
  "http://127.0.0.1/*",
  "http://[::1]/*"
]
let vaultLockTimer = null
let clipboardClearTimer = null
let clipboardTask = Promise.resolve()
const failedCodeVerifyTabs = new Map()
const codeVerifyReportedTabs = new Set()
const codeVerifyTabGeneration = new Map()
const codeVerifyTimers = new Map()
const CODE_VERIFY_ENABLED_TIMEOUT_MS = 15_000
const CODE_VERIFY_COMPLETE_TIMEOUT_MS = 5_000
const CODE_VERIFY_VERIFYING_TIMEOUT_MS = 25_000

const MESSAGE_TYPES = {
  OPEN_OPTIONS: "ui:open-options",
  OPEN_MANAGER: "ui:open-manager",
  GET_THEME: "nerve:get-theme",
  GET_SUGGESTIONS: "nerve:get-suggestions",
  FILL_ENTRY: "nerve:fill-entry",
  STAGE_ENTRY_FILL: "nerve:stage-entry-fill",
  RESOLVE_STAGED_FILL: "nerve:resolve-staged-fill",
  CLEAR_STAGED_FILL: "nerve:clear-staged-fill",
  RECORD_SUBMISSION: "nerve:record-submission",
  RESOLVE_PENDING_SAVE: "nerve:resolve-pending-save",
  SAVE_PENDING: "nerve:save-pending",
  DISMISS_PENDING_SAVE: "nerve:dismiss-pending-save",
  NEVER_SAVE_SITE: "nerve:never-save-site",
  AUTOFILL: "nerve:autofill",
  CLIPBOARD_SCHEDULE_CLEAR: "clipboard:schedule-clear",
  OFFSCREEN_CLIPBOARD_CLEARED: "offscreen:clipboard-cleared",
  GET_VAULT_KEY: "nerve:get-vault-key",
  UNLOCK_VAULT: "nerve:unlock-vault",
  LOCK_VAULT: "nerve:lock-vault",
  PIN_STATUS: "nerve:pin-status",
  PIN_SET: "nerve:pin-set",
  PIN_UNLOCK: "nerve:pin-unlock",
  PIN_CLEAR: "nerve:pin-clear",
  PAIRING_UNLOCK: "nerve:pairing-unlock",
  SIGN_IN: "nerve:sign-in",
  SESSION_CHANGED: "nerve:session-changed",
  GET_FILL_ITEMS: "nerve:get-fill-items",
  FILL_ITEM: "nerve:fill-item",
  FILL_FORM: "nerve:fill-form",
  GENERATE_PASSWORD: "nerve:generate-password",
  PASSKEY_REQUEST: "passkey:request",
  PASSKEY_ABORT: "passkey:abort",
  PASSKEY_PROMPT: "passkey:prompt",
  PASSKEY_PROMPT_UNLOCK: "passkey:prompt-unlock",
  PASSKEY_PROMPT_RESOLVE: "passkey:prompt-resolve",
  PASSKEY_PROMPT_PING: "passkey:prompt-ping",
  CONTINUITY_STATUS: "continuity:status",
  CONTINUITY_CHECK_FAILOVER: "continuity:check-failover",
  CONTINUITY_VERIFY_INVARIANTS: "continuity:verify-invariants"
}

const passkeys = createPasskeyFlow({
  getNerveSession: () => getNerveSession(),
  unlockSession: (passphrase) => unlockSession(passphrase),
  getSettings,
  passkeysEnabled: getPasskeysEnabled,
  passkeyEntries: async (session) => {
    const data = await listPasskeyEntries(session.settings)
    const entries = Array.isArray(data.entries) ? data.entries : []
    const uid = normalizeUserId(data.user_id ?? session.userId ?? session.settings?.userId)
    if (!session.key) return entries
    const hydrated = await hydrateEntries(entries, session.key, uid)
    const count = await countDecryptedPasskeys(hydrated, session.key, uid)
    await setCachedPasskeyCount(session.settings, count).catch(() => {})
    return hydrated
  },
  hasSavedPasskeys: async (session) => {
    const cachedCount = await getCachedPasskeyCount(session.settings).catch(() => null)
    if (cachedCount !== null) return cachedCount > 0
    const entries = Array.isArray(session.entries) ? session.entries : []
    return entries.some((entry) => hasLegacyPasskeyEnvelope(entry))
  },
  onPasskeysChanged: async (session) => {
    const current = (await getCachedPasskeyCount(session.settings).catch(() => 0)) || 0
    await setCachedPasskeyCount(session.settings, Math.max(1, current)).catch(() => {})
  }
})

void restrictSessionStorage()
void purgeLegacyPlaintextSrpKeys()
void getVaultSession().then((session) => scheduleVaultLock(session?.expiresAt))

chrome.storage?.onChanged?.addListener((changes, areaName) => {
  if (areaName === "local" && changes.vaultTimeout) {
    void touchVaultSession()
  }
})

chrome.runtime?.onMessage?.addListener((message, sender, sendResponse) => {
  handleMessage(message || {}, sender)
    .then((result) => sendResponse({ ok: true, ...result }))
    .catch((error) => sendResponse({ ok: false, error: error.message }))

  return true
})

if (chrome.tabs?.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "loading") {
      resetCodeVerifyTabState(tabId)
    } else if (changeInfo.status === "complete") {
      const url = changeInfo.url || tab?.url || ""
      if (url && !codeVerifyReportedTabs.has(tabId)) {
        void scheduleCodeVerifyReportTimeout(tabId, url, CODE_VERIFY_COMPLETE_TIMEOUT_MS, {
          requestReverify: true
        })
      }
    }
  })
}

if (chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    void cleanupTabState(tabId)
  })
}

if (chrome.windows?.onRemoved) {
  chrome.windows.onRemoved.addListener((windowId) => {
    passkeys.windowClosed(windowId)
  })
}

if (chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    installContextMenus()
    scheduleContinuityRefresh()
    void refreshContinuityManifest().catch(() => {})
  })
}

if (chrome.runtime?.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    installContextMenus()
    scheduleContinuityRefresh()
    void refreshContinuityManifest().catch(() => {})
  })
}

if (chrome.contextMenus?.onClicked) {
  chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === AUTOFILL_CONTEXT_MENU) {
      void autofillTab(tab)
    } else if (info.menuItemId === ENGRAM_CONTEXT_MENUS.FILE) {
      void captureFileToEngram(info)
    } else if (Object.values(ENGRAM_CONTEXT_MENUS).includes(info.menuItemId)) {
      void captureContextToEngram(info, tab)
    }
  })
}

if (chrome.commands?.onCommand) {
  chrome.commands.onCommand.addListener((command, tab) => {
    if (command === "autofill") {
      void autofillCommand(tab)
    }
  })
}

if (chrome.alarms?.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === CLIPBOARD_CLEAR_ALARM) {
      void clearClipboardNow()
    }
    if (alarm.name === PAIRING_KEY_ALARM) {
      void takePendingPairingKey()
    }
    if (alarm.name === VAULT_LOCK_ALARM) {
      void enforceVaultExpiry()
    }
    if (alarm.name === CONTINUITY_REFRESH_ALARM) {
      void refreshContinuityManifest().catch(() => {})
    }
  })
}

async function handleMessage(message, sender) {
  switch (message.type) {
    case MESSAGE_TYPES.OPEN_OPTIONS: {
      const extensionOrigin = chrome.runtime.getURL("")
      if (!(typeof sender?.url === "string" && sender.url.startsWith(extensionOrigin))) {
        assertContentScriptSender(sender)
      }
      chrome.runtime.openOptionsPage()
      return { opened: true }
    }

    case MESSAGE_TYPES.OPEN_MANAGER:
      assertContentScriptSender(sender)
      openManagerPage(sender.tab?.id)
      return { opened: true }

    case MESSAGE_TYPES.GET_THEME:
      assertContentScriptSender(sender)
      return themeState()

    case MESSAGE_TYPES.GET_SUGGESTIONS:
      assertContentScriptSender(sender)
      return suggestions(senderPageUrl(sender, message.pageUrl), message.query)

    case MESSAGE_TYPES.FILL_ENTRY:
      assertContentScriptSender(sender)
      return fillEntry(message.entryId, senderPageUrl(sender, message.pageUrl))

    case MESSAGE_TYPES.GET_FILL_ITEMS:
      assertContentScriptSender(sender)
      return fillItems(message.kind)

    case MESSAGE_TYPES.FILL_ITEM:
      return fillItem(sender, message)

    case MESSAGE_TYPES.GENERATE_PASSWORD:
      assertContentScriptSender(sender)
      return generatePassword(sender.url)

    case MESSAGE_TYPES.STAGE_ENTRY_FILL: {
      const extensionOrigin = chrome.runtime.getURL("")
      if (!(typeof sender?.url === "string" && sender.url.startsWith(extensionOrigin))) {
        assertContentScriptSender(sender)
      }
      return stageEntryFill(sender, message.payload || {})
    }

    case MESSAGE_TYPES.RESOLVE_STAGED_FILL:
      assertContentScriptSender(sender)
      return resolveStagedFill(sender, message.page)

    case MESSAGE_TYPES.CLEAR_STAGED_FILL:
      assertContentScriptSender(sender)
      await clearStagedFill(sender.tab?.id)
      return { cleared: true }

    case MESSAGE_TYPES.RECORD_SUBMISSION:
      assertContentScriptSender(sender)
      return recordSubmission(sender, message.payload)

    case MESSAGE_TYPES.RESOLVE_PENDING_SAVE:
      assertContentScriptSender(sender)
      return resolvePendingSave(sender, message.page)

    case MESSAGE_TYPES.SAVE_PENDING:
      assertContentScriptSender(sender)
      return savePendingEntry(sender, message.payload || {})

    case MESSAGE_TYPES.DISMISS_PENDING_SAVE:
      assertContentScriptSender(sender)
      await clearPendingSave(sender.tab?.id)
      return { dismissed: true }

    case MESSAGE_TYPES.NEVER_SAVE_SITE:
      assertContentScriptSender(sender)
      return neverSaveSite(sender.tab?.id, sender.url)

    case MESSAGE_TYPES.CLIPBOARD_SCHEDULE_CLEAR:
      assertExtensionPageSender(sender)
      return scheduleClipboardClear()

    case MESSAGE_TYPES.OFFSCREEN_CLIPBOARD_CLEARED:
      assertExtensionPageSender(sender)
      await queueClipboardTask(closeIdleOffscreenDocument)
      return { closed: true }

    case MESSAGE_TYPES.GET_VAULT_KEY: {
      assertExtensionPageSender(sender)
      const sessionKey = await currentVaultKeyMaterial()
      try {
        if (sessionKey?.bytes) await touchVaultSession()
        return {
          mdk: sessionKey?.bytes ? bytesToBase64(sessionKey.bytes) : "",
          keyScope: sessionKey?.keyScope || "mdk",
          engramKey: sessionKey?.engramKeyBytes ? bytesToBase64(sessionKey.engramKeyBytes) : "",
          somaKey: sessionKey?.somaKeyBytes ? bytesToBase64(sessionKey.somaKeyBytes) : ""
        }
      } finally {
        zeroizeVaultKeyMaterial(sessionKey)
      }
    }

    case MESSAGE_TYPES.UNLOCK_VAULT:
      assertExtensionPageSender(sender)
      return unlockSession(message.passphrase)

    case MESSAGE_TYPES.LOCK_VAULT:
      assertExtensionPageSender(sender)
      await lockVault({ broadcast: true })
      return { cleared: true }

    case MESSAGE_TYPES.PIN_STATUS:
      assertExtensionPageSender(sender)
      return pinStatus()

    case MESSAGE_TYPES.PIN_SET: {
      assertExtensionPageSender(sender)
      const sessionKey = await currentVaultKeyMaterial()
      if (!sessionKey?.bytes) throw new Error("Unlock Nerve first.")
      try {
        await setPin(sessionKey.bytes, message.pin, {
          keyScope: sessionKey.keyScope,
          engramKey: sessionKey.engramKeyBytes,
          somaKey: sessionKey.somaKeyBytes
        })
        return { enabled: true }
      } finally {
        zeroizeVaultKeyMaterial(sessionKey)
      }
    }

    case MESSAGE_TYPES.PIN_UNLOCK: {
      assertExtensionPageSender(sender)
      const bundle = await unlockBundleWithPin(message.pin)
      try {
        await openVaultSession(bundle.bytes, {
          keyScope: bundle.keyScope,
          engramKey: bundle.engramKeyBytes,
          somaKey: bundle.somaKeyBytes
        })
        return { status: "unlocked" }
      } finally {
        zeroizeVaultKeyMaterial(bundle)
      }
    }

    case MESSAGE_TYPES.PIN_CLEAR:
      assertExtensionPageSender(sender)
      await clearPin()
      return { enabled: false }

    case MESSAGE_TYPES.PASSKEY_REQUEST:
      assertContentScriptSender(sender)
      return passkeys.request(sender, message)

    case MESSAGE_TYPES.PASSKEY_ABORT:
      assertContentScriptSender(sender)
      return passkeys.abort(sender, message.id)

    case MESSAGE_TYPES.PASSKEY_PROMPT:
      assertExtensionPageSender(sender)
      return passkeys.promptDetails(message.request)

    case MESSAGE_TYPES.PASSKEY_PROMPT_UNLOCK:
      assertExtensionPageSender(sender)
      return passkeys.promptUnlock(message.request, message.passphrase)

    case MESSAGE_TYPES.PASSKEY_PROMPT_RESOLVE:
      assertExtensionPageSender(sender)
      return passkeys.promptResolve(message.request, message.choice)

    case MESSAGE_TYPES.PASSKEY_PROMPT_PING:
      assertExtensionPageSender(sender)
      return passkeys.ping(message.request)

    case "code-verify:enabled": {
      assertContentScriptSender(sender)
      const enabled = await isElektrinePage(sender.url)
      if (enabled && sender.tab?.id && !codeVerifyReportedTabs.has(sender.tab.id)) {
        void scheduleCodeVerifyReportTimeout(
          sender.tab.id,
          sender.tab.url || sender.url,
          CODE_VERIFY_ENABLED_TIMEOUT_MS
        )
      }
      return { enabled }
    }

    case "code-verify:report":
      assertContentScriptSender(sender)
      return reportCodeVerification(sender, message.report || {})

    case "nerve-pairing:secret":
      assertContentScriptSender(sender)
      if (sender.frameId && sender.frameId !== 0) return { pairingSecret: null }
      return { pairingSecret: await pairingSecretForPage(sender.url) }

    case "nerve-pairing:vault-key":
      assertContentScriptSender(sender)
      if (sender.frameId && sender.frameId !== 0) return { stored: false }
      return {
        stored: await stagePairingKey(sender.url, message.key, message.username, "nerve", {
          engramKey: message.engramKey,
          somaKey: message.somaKey
        })
      }

    case MESSAGE_TYPES.SIGN_IN:
      assertExtensionPageSender(sender)
      return signInAccount(message)

    case MESSAGE_TYPES.PAIRING_UNLOCK:
      assertExtensionPageSender(sender)
      return unlockFromPairing(message)

    case MESSAGE_TYPES.CONTINUITY_STATUS:
      assertExtensionPageSender(sender)
      return handleContinuityStatus(message)

    case MESSAGE_TYPES.CONTINUITY_CHECK_FAILOVER:
      assertExtensionPageSender(sender)
      return handleContinuityCheckFailover(message)

    case MESSAGE_TYPES.CONTINUITY_VERIFY_INVARIANTS:
      assertExtensionPageSender(sender)
      return handleContinuityVerifyInvariants(message)

    default:
      throw new Error("Unsupported message type.")
  }
}

const PAIRING_CONNECT_PATH = "/account/nerve/extension/connect"

async function pairingSecretForPage(pageUrl) {
  const pairing = await getPendingPairing()
  if (!pairing) return null

  try {
    const url = new URL(pageUrl)

    if (
      sameNormalizedOrigin(url.href, pairing.origin) &&
      url.pathname === PAIRING_CONNECT_PATH &&
      url.searchParams.get("pairing_id") === pairing.pairingId
    ) {
      return pairing.pairingSecret
    }
  } catch (_error) {
    return null
  }

  return null
}

function validateOptional32ByteBase64(value) {
  if (value === undefined || value === null || value === "") return { valid: true, value: null }
  if (typeof value !== "string") return { valid: false, value: null }
  const trimmed = value.trim()
  if (!trimmed) return { valid: true, value: null }
  let decoded = null
  try {
    decoded = base64ToBytes(trimmed)
    if (decoded.length !== 32) return { valid: false, value: null }
    return { valid: true, value: trimmed }
  } catch (_error) {
    return { valid: false, value: null }
  } finally {
    if (decoded instanceof Uint8Array) decoded.fill(0)
  }
}

// Only the connect page of this extension's own pending request can hand over
// the derived scoped subkeys (nerve, engram, soma), and they wait here until
// the website has issued the token.
async function stagePairingKey(
  pageUrl,
  key,
  username = null,
  keyScope = "nerve",
  { engramKey = null, somaKey = null } = {}
) {
  if (typeof key !== "string" || !(await pairingSecretForPage(pageUrl))) return false
  let keyBytes = null
  try {
    keyBytes = base64ToBytes(key)
    if (keyBytes.length !== 32) return false
  } catch (_error) {
    return false
  } finally {
    if (keyBytes instanceof Uint8Array) keyBytes.fill(0)
  }
  const checkedEngram = validateOptional32ByteBase64(engramKey)
  const checkedSoma = validateOptional32ByteBase64(somaKey)
  if (!checkedEngram.valid || !checkedSoma.valid) return false

  const cleanUsername =
    typeof username === "string" && username.trim() !== "" && !isMonarchPseudonym(username)
      ? username.trim()
      : null
  const normalizedScope = keyScope === "nerve" ? "nerve" : "nerve"
  if (
    !(await setPendingPairingKey(key, {
      username: cleanUsername,
      keyScope: normalizedScope,
      engramKey: checkedEngram.value,
      somaKey: checkedSoma.value
    }))
  ) {
    return false
  }

  chrome.alarms?.create(PAIRING_KEY_ALARM, { when: Date.now() + PAIRING_KEY_TTL_MS })
  return true
}

async function resolveMonarchUsernameWithMdk(mdk, settings, { handoffUsername = null, encryptedIdentity = null, monarchMode = false } = {}) {
  if (handoffUsername && !isMonarchPseudonym(handoffUsername)) {
    return handoffUsername
  }

  let envelope = encryptedIdentity
  if (!envelope && settings.apiToken && (monarchMode || !settings.username || settings.username === "Monarch" || isMonarchPseudonym(settings.username))) {
    try {
      const status = await getVaultStatus(settings)
      envelope = status?.encrypted_identity || status?.user?.encrypted_identity || null
      if (!settings.userId && status?.user_id) {
        settings.userId = normalizeUserId(status.user_id)
      }
    } catch (_err) {
      envelope = null
    }
  }

  if (envelope) {
    const decrypted = await decryptMonarchIdentity(mdk, envelope)
    if (decrypted) {
      return decrypted.username || "Monarch"
    }
  }

  return sanitizeDisplayUsername(settings.username, { monarchMode }) || null
}

async function unlockFromPairing({ encryptedIdentity = null, monarchMode = false } = {}) {
  const handoff = await takePendingPairingHandoff()
  if (!handoff?.key) {
    return { unlocked: false, username: null }
  }

  void chrome.alarms?.clear(PAIRING_KEY_ALARM)
  const keyScope = handoff.keyScope === "mdk" ? "mdk" : "nerve"
  const keyBytes = base64ToBytes(handoff.key)
  const engramKey = handoff.engramKey || null
  const somaKey = handoff.somaKey || null
  let resolvedUsername = null
  try {
    await openVaultSession(keyBytes, { keyScope, engramKey, somaKey })
    scheduleBackgroundRestorePin(keyBytes, { keyScope, engramKey, somaKey })
    const settings = await getSettings()
    resolvedUsername =
      keyScope === "mdk"
        ? await resolveMonarchUsernameWithMdk(keyBytes, settings, {
            handoffUsername: handoff.username,
            encryptedIdentity,
            monarchMode
          })
        : handoff.username && !isMonarchPseudonym(handoff.username)
          ? handoff.username
          : sanitizeDisplayUsername(settings.username, { monarchMode }) || null
    const isMonarch = Boolean(
      monarchMode ||
        encryptedIdentity ||
        settings.monarchMode ||
        isMonarchPseudonym(settings.username)
    )
    if (isMonarch) {
      settings.monarchMode = true
      settings.username = "Monarch"
      if (resolvedUsername && resolvedUsername !== "Monarch") {
        await setMonarchSessionUsername(resolvedUsername).catch(() => {})
      }
    } else if (resolvedUsername && settings.username !== resolvedUsername) {
      settings.username = resolvedUsername
    }
    if (settings.apiToken) {
      await saveSettings(settings).catch(() => {})
      if (!settings.userId) {
        await resolveUserId(settings).catch(() => {})
      }
    }
  } finally {
    keyBytes.fill(0)
  }
  return {
    unlocked: true,
    username: resolvedUsername,
    keyScope,
    engramReady: keyScope === "mdk" || Boolean(engramKey)
  }
}

async function isElektrinePage(pageUrl) {
  const settings = await getSettings()
  if (!settings.serverUrl || !pageUrl) return false
  if (sameNormalizedOrigin(pageUrl, settings.serverUrl)) return true
  if (isOfficialElektrineOrigin(settings.serverUrl) && isOfficialElektrineOrigin(pageUrl)) {
    return true
  }
  return false
}

const CODE_VERIFY_BADGES = {
  verified: { text: "OK", color: "#2e7d32", title: "Elektrine: this page runs the signed release" },
  unverifiable_service_worker: {
    text: "SW",
    color: "#b45309",
    title: "Elektrine: active Service Worker prevented direct byte verification"
  },
  failed: { text: "!", color: "#c62828", title: "Elektrine: this page runs code that is not in the signed release" },
  invalid: { text: "!", color: "#c62828", title: "Elektrine: Key Transparency / release verification failed" },
  unconfigured: { text: "?", color: "#757575", title: "Elektrine: no release key is set, so this page is not checked" }
}

function clearCodeVerifyReportTimeout(tabId) {
  const existing = codeVerifyTimers.get(tabId)
  if (existing) {
    clearTimeout(existing.timer)
    codeVerifyTimers.delete(tabId)
  }
}

function resetCodeVerifyTabState(tabId) {
  failedCodeVerifyTabs.delete(tabId)
  codeVerifyReportedTabs.delete(tabId)
  clearCodeVerifyReportTimeout(tabId)
  codeVerifyTabGeneration.set(tabId, (codeVerifyTabGeneration.get(tabId) || 0) + 1)
}

async function scheduleCodeVerifyReportTimeout(
  tabId,
  pageUrl,
  delayMs,
  { replace = false, requestReverify = false } = {}
) {
  if (!tabId || !pageUrl) return
  if (codeVerifyReportedTabs.has(tabId) || failedCodeVerifyTabs.has(tabId)) return
  const expectedGeneration = codeVerifyTabGeneration.get(tabId) || 0
  if (!(await isElektrinePage(pageUrl))) return
  if ((codeVerifyTabGeneration.get(tabId) || 0) !== expectedGeneration) return
  if (codeVerifyReportedTabs.has(tabId) || failedCodeVerifyTabs.has(tabId)) return

  const deadline = Date.now() + delayMs
  const existing = codeVerifyTimers.get(tabId)
  if (!replace && existing && existing.deadline <= deadline) {
    return
  }
  if (existing) {
    clearTimeout(existing.timer)
  }

  const timer = setTimeout(() => {
    void handleCodeVerifyReportTimeout(tabId, pageUrl, expectedGeneration)
  }, delayMs)
  timer?.unref?.()
  codeVerifyTimers.set(tabId, { timer, deadline })

  if (requestReverify) {
    try {
      chrome.tabs?.sendMessage?.(tabId, { type: "code-verify:reverify" }, () => {
        void chrome.runtime.lastError
      })
    } catch (_err) {
      // Best-effort prompt for already-loaded main frames after subframe navigations.
    }
  }
}

async function handleCodeVerifyReportTimeout(tabId, pageUrl, expectedGeneration) {
  codeVerifyTimers.delete(tabId)
  if ((codeVerifyTabGeneration.get(tabId) || 0) !== expectedGeneration) return
  if (codeVerifyReportedTabs.has(tabId)) return
  if (!(await isElektrinePage(pageUrl))) return

  if (typeof chrome.tabs?.get === "function") {
    const tab = await chrome.tabs.get(tabId).catch(() => null)
    if (!tab) return
    if (tab.url && !(await isElektrinePage(tab.url))) return
  }

  if ((codeVerifyTabGeneration.get(tabId) || 0) !== expectedGeneration) return
  if (codeVerifyReportedTabs.has(tabId)) return

  const problem = "Code verification report timed out after page load."
  const prior = failedCodeVerifyTabs.get(tabId)?.problems || []
  const merged = [...new Set([...prior, problem])]
  failedCodeVerifyTabs.set(tabId, { status: "failed", problems: merged })

  const badge = CODE_VERIFY_BADGES.failed
  const details = merged.slice(0, 5).join("\n")
  await chrome.action?.setBadgeText?.({ tabId, text: badge.text })
  await chrome.action?.setBadgeBackgroundColor?.({ tabId, color: badge.color })
  await chrome.action?.setTitle?.({ tabId, title: details ? `${badge.title}\n${details}` : badge.title })

  try {
    chrome.tabs?.sendMessage?.(tabId, { type: "code-verify:lockdown", problems: merged }, () => {
      void chrome.runtime.lastError
    })
  } catch (_err) {
    // Best-effort lockdown signal when content script is unreachable.
  }
}

async function reportCodeVerification(sender, report) {
  if (!(await isElektrinePage(sender.url))) return { status: "skipped" }

  const tabId = sender.tab.id
  const isMainFrame =
    typeof sender.frameId === "number" ? sender.frameId === 0 : sender.frameId === undefined
  const reportGeneration = codeVerifyTabGeneration.get(tabId) || 0

  if (isMainFrame && !report?.headParsing && !codeVerifyReportedTabs.has(tabId) && !failedCodeVerifyTabs.has(tabId)) {
    // Extend the short post-load arrival deadline while manifest/KT/PQ verification is actively in flight.
    void scheduleCodeVerifyReportTimeout(
      tabId,
      sender.tab?.url || sender.url,
      CODE_VERIFY_VERIFYING_TIMEOUT_MS,
      { replace: true }
    )
  }

  let result
  try {
    result = await verifyPage(new URL(sender.url).origin, report)
  } catch (err) {
    result = {
      status: "invalid",
      problems: [`Code verification failed: ${err?.message || "unexpected error"}`]
    }
  }

  if ((codeVerifyTabGeneration.get(tabId) || 0) !== reportGeneration) {
    return {
      status: result.status,
      problems: result.problems || [],
      version: result.version || null
    }
  }

  const isFailure = result.status === "failed" || result.status === "invalid"

  if (isFailure) {
    const prior = failedCodeVerifyTabs.get(tabId)?.problems || []
    const merged = [...new Set([...prior, ...(result.problems || [])])]
    failedCodeVerifyTabs.set(tabId, { status: result.status, problems: merged })
    clearCodeVerifyReportTimeout(tabId)
    if (!isMainFrame) {
      try {
        chrome.tabs?.sendMessage?.(tabId, { type: "code-verify:lockdown", problems: merged }, () => {
          void chrome.runtime.lastError
        })
      } catch (_err) {
        // Best-effort lockdown signal to top frame.
      }
    }
  } else if (
    isMainFrame &&
    (result.status === "verified" ||
      result.status === "unconfigured" ||
      result.status === "unverifiable_service_worker")
  ) {
    clearCodeVerifyReportTimeout(tabId)
    codeVerifyReportedTabs.add(tabId)
  }

  const stickyFailure = failedCodeVerifyTabs.get(tabId)
  if (!stickyFailure && result.status === "pending") {
    return {
      status: "pending",
      problems: [],
      version: result.version || null
    }
  }
  if (!stickyFailure && !isMainFrame) {
    // Subframe reports must never clear the main-frame timeout or set the tab's "OK" badge.
    return {
      status: result.status,
      problems: result.problems || [],
      version: result.version || null
    }
  }

  const effectiveStatus = stickyFailure ? stickyFailure.status : result.status
  const effectiveProblems = stickyFailure ? stickyFailure.problems : (result.problems || [])
  const badge = CODE_VERIFY_BADGES[effectiveStatus] || CODE_VERIFY_BADGES.failed
  const details = effectiveProblems.slice(0, 5).join("\n")

  await chrome.action.setBadgeText({ tabId, text: badge.text })
  await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color })
  await chrome.action.setTitle({ tabId, title: details ? `${badge.title}\n${details}` : badge.title })
  return {
    status: effectiveStatus,
    problems: effectiveProblems,
    version: result.version || null
  }
}

function installContextMenus() {
  if (!chrome.contextMenus?.removeAll || !chrome.contextMenus?.create) {
    return
  }

  chrome.contextMenus.removeAll(() => {
    contextMenuCreate({
      id: ENGRAM_CONTEXT_MENUS.PAGE,
      title: "Capture page to Engram",
      contexts: ["page"],
      documentUrlPatterns: ALLOWED_PAGE_PATTERNS
    })

    contextMenuCreate({
      id: ENGRAM_CONTEXT_MENUS.SELECTION,
      title: "Capture selection to Engram",
      contexts: ["selection"],
      documentUrlPatterns: ALLOWED_PAGE_PATTERNS
    })

    contextMenuCreate({
      id: ENGRAM_CONTEXT_MENUS.FILE,
      title: "Save file to Engram",
      contexts: ["image", "video", "audio", "link"],
      targetUrlPatterns: ALLOWED_PAGE_PATTERNS
    })

    contextMenuCreate({
      id: AUTOFILL_CONTEXT_MENU,
      title: "Autofill with Nerve",
      contexts: ["editable"],
      documentUrlPatterns: ALLOWED_PAGE_PATTERNS
    })
  })
}

function contextMenuCreate(options) {
  chrome.contextMenus.create(options, () => {
    void chrome.runtime.lastError
  })
}

function tabPageCapture(tabId, timeoutMs = SEND_TAB_MESSAGE_TIMEOUT_MS) {
  if (!tabId || !chrome.tabs?.sendMessage) return Promise.resolve(null)
  return new Promise((resolve) => {
    let settled = false
    const finish = (value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(value)
    }
    const timer = setTimeout(() => finish(null), timeoutMs)
    timer?.unref?.()

    try {
      chrome.tabs.sendMessage(tabId, { type: "engram:get-page-capture" }, (response) => {
        if (chrome.runtime.lastError || !response?.ok || !response.capture) {
          finish(null)
          return
        }
        finish(response.capture)
      })
    } catch (_error) {
      finish(null)
    }
  })
}

async function captureContextToEngram(info, tab) {
  try {
    const settings = await getSettings()

    if (!settings.serverUrl || !settings.apiToken) {
      throw new Error("Connect your Elektrine account before capturing.")
    }

    const sessionKey = await currentVaultKeyMaterial()
    if (!sessionKey?.bytes) {
      throw new Error("Unlock Nerve from the toolbar button before capturing to Engram.")
    }

    let engramKeyOrMdk = null
    try {
      if (sessionKey.keyScope === "mdk") {
        engramKeyOrMdk = sessionKey.bytes
      } else if (sessionKey.engramKeyBytes) {
        engramKeyOrMdk = await importFeatureKey(sessionKey.engramKeyBytes)
      } else {
        throw new Error("Unlock Nerve with your account password before capturing to Engram.")
      }

      const tabCapture =
        info.menuItemId === ENGRAM_CONTEXT_MENUS.PAGE && tab?.id
          ? await tabPageCapture(tab.id)
          : null

      const capture = {
        url: info.pageUrl || tabCapture?.url || tab?.url || "",
        title:
          tabCapture?.title || tab?.title || safeHost(info.pageUrl || tab?.url) || "Captured page",
        selectionText:
          info.menuItemId === ENGRAM_CONTEXT_MENUS.SELECTION ? info.selectionText || "" : "",
        pageText: tabCapture?.pageText || ""
      }

      const uid = await resolveUserId(settings).catch(() => 0)
      const attrs = await prepareEncryptedEngramSource(capture, engramKeyOrMdk, {
        userId: uid || null
      })

      await createEngramSource(settings, attrs)
      await setActionBadge("OK", "#6f8b74")
    } finally {
      zeroizeVaultKeyMaterial(sessionKey)
    }
  } catch (error) {
    console.warn("Engram capture failed:", engramErrorMessage(error))
    await setActionBadge("!", "#a56b68")
  }
}

async function captureFileToEngram(info) {
  try {
    const settings = await getSettings()

    if (!settings.serverUrl || !settings.apiToken) {
      throw new Error("Connect your Elektrine account before capturing.")
    }

    const sessionKey = await currentVaultKeyMaterial()
    if (!sessionKey?.bytes) {
      throw new Error("Unlock Nerve from the toolbar button before saving files to Engram.")
    }

    try {
      let uploadKeyMaterial = null
      if (sessionKey.keyScope === "mdk") {
        uploadKeyMaterial = sessionKey.bytes
      } else if (sessionKey.engramKeyBytes && sessionKey.somaKeyBytes) {
        const [engramKey, somaKey] = await Promise.all([
          importFeatureKey(sessionKey.engramKeyBytes),
          importFeatureKey(sessionKey.somaKeyBytes)
        ])
        uploadKeyMaterial = { engramKey, somaKey }
      } else {
        throw new Error("Unlock Nerve with your account password before saving files to Engram.")
      }

      const targetUrl = info.srcUrl || info.linkUrl || ""

      if (!allowedRemoteFileUrl(targetUrl)) {
        throw new Error("Only public https:// files can be saved to Engram.")
      }

      await verifyRemoteFileSize(targetUrl)

      const response = await fetchRemoteFile(targetUrl)

      if (!response.ok) {
        throw new Error(`Could not download file (${response.status}).`)
      }

      assertContentLengthWithinLimit(response.headers.get("content-length"))

      const contentType = normalizedContentType(response.headers.get("content-type"))
      const filename = downloadFilename(targetUrl, response, contentType)
      const rawBytes = await readResponseBytesWithinLimit(response, ENGRAM_CAPTURE_MAX_FILE_BYTES)
      let encryptedUpload
      try {
        const uid = await resolveUserId(settings).catch(() => 0)
        encryptedUpload = await encryptEngramFileUpload(uploadKeyMaterial, rawBytes, {
          filename,
          contentType: contentType || "application/octet-stream",
          url: targetUrl,
          tags: ["capture", "browser-extension"],
          userId: uid || null
        })
      } finally {
        rawBytes.fill(0)
      }
      const file = new File([encryptedUpload.bytes], encryptedUpload.transportName, {
        type: "application/octet-stream"
      })

      await createEngramFileSource(settings, file, {})
      await setActionBadge("OK", "#6f8b74")
    } finally {
      zeroizeVaultKeyMaterial(sessionKey)
    }
  } catch (error) {
    console.warn("Engram file capture failed:", engramErrorMessage(error))
    await setActionBadge("!", "#a56b68")
  }
}

async function setActionBadge(text, color) {
  if (!chrome.action?.setBadgeText) {
    return
  }

  await chrome.action.setBadgeText({ text })

  if (chrome.action.setBadgeBackgroundColor) {
    await chrome.action.setBadgeBackgroundColor({ color })
  }

  const clearBadgeTimer = setTimeout(() => {
    chrome.action.setBadgeText({ text: "" })
  }, 1800)
  clearBadgeTimer?.unref?.()
}

function senderPageUrl(sender, fallbackPageUrl = "") {
  if (sender?.frameId && sender.frameId !== 0) {
    return sender.url || ""
  }
  if (sender?.url || sender?.tab?.url) {
    return sender.url || sender.tab?.url
  }
  return sender?.url === undefined ? fallbackPageUrl : ""
}

function assertContentScriptSender(sender) {
  const url = sender?.url ?? sender?.tab?.url
  if (!sender?.tab?.id || !allowedPageUrl(url)) {
    throw new Error("Message is not allowed from this sender.")
  }
}

function assertExtensionPageSender(sender) {
  const extensionOrigin = chrome.runtime.getURL("")

  if (typeof sender?.url !== "string" || !sender.url.startsWith(extensionOrigin)) {
    throw new Error("Message is not allowed from this sender.")
  }
}

function allowedPageUrl(url) {
  try {
    const parsed = new URL(url || "")
    return ["https:", "http:"].includes(parsed.protocol) && (
      parsed.protocol === "https:" ||
      isOnionHostname(parsed.hostname) ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "::1" ||
      parsed.hostname === "[::1]"
    )
  } catch (_error) {
    return false
  }
}

async function themeState() {
  const settings = await getSettings()

  return {
    theme: settings.apiToken ? settings.theme || null : null,
    monarchMode: Boolean(settings.apiToken && settings.monarchMode)
  }
}

async function suggestions(pageUrl, query = "") {
  const session = await getNerveSession()

  if (session.status !== "ready") {
    return { status: session.status }
  }

  const allowed = session.entries.filter(
    (entry) => entry.metadataVerified === true && entryFillable(entry) && entryAllowedForPage(entry, pageUrl)
  )
  const matches = rankEntries(allowed, pageUrl, query).slice(0, 6)

  return {
    status: "ready",
    entries: matches.map(({ entry, score }) => ({
      id: entry.id,
      title: entry.title,
      login_username: entry.login_username,
      website: entry.website,
      score
    }))
  }
}

async function fillEntry(entryId, pageUrl = "") {
  const session = await getNerveSession()

  if (session.status !== "ready") {
    throw new Error(fillBlockedMessage(session.status))
  }

  const entry = session.entries.find((candidate) => candidate.id === entryId)

  if (!entry) {
    throw new Error("The selected entry is not available.")
  }

  if (entry.metadataVerified !== true || !entryAllowedForPage(entry, pageUrl)) {
    throw new Error("This nerve entry is not saved for the current site.")
  }

  const credentials = await loadEntryCredentials(session, entryId, pageUrl, entry.public_id)
  await recordEntryUsed(entryId)

  return {
    status: "ready",
    credentials
  }
}

const FILL_ITEM_TYPES = ["card", "identity"]

// Cards and identities for the in-page dropdown: titles only. Their numbers
// and addresses are decrypted in fillItem, after the user picks one.
async function fillItems(kind) {
  if (!FILL_ITEM_TYPES.includes(kind)) {
    throw new Error("Unknown item type.")
  }

  const session = await getNerveSession()

  if (session.status !== "ready") {
    return { status: session.status }
  }

  const lastUsed = await getEntryLastUsed()
  const items = session.entries
    .filter((entry) => entry.type === kind)
    .sort(
      (left, right) =>
        (lastUsed[String(right.id)] || 0) - (lastUsed[String(left.id)] || 0) ||
        String(left.title || "").localeCompare(String(right.title || ""))
    )
    .slice(0, 8)

  return {
    status: "ready",
    items: items.map((entry) => ({ id: entry.id, title: entry.title, folder: entry.folder || "" }))
  }
}

// From the in-page dropdown (the sender's own frame) or from the popup with
// { tabId, entryId } (the tab's top frame). The decrypted values go only to
// that frame, which fills its card or address form.
async function fillItem(sender, message) {
  let tabId
  let frameId = 0

  if (typeof sender?.url === "string" && sender.url.startsWith(chrome.runtime.getURL(""))) {
    tabId = Number.parseInt(message.tabId, 10)
    const tab = Number.isInteger(tabId) ? await chrome.tabs.get(tabId).catch(() => null) : null

    if (!tab) {
      throw new Error("That tab is no longer open.")
    }

    if (!allowedPageUrl(tab.url)) {
      throw new Error("Nerve fills cards and addresses only on https pages.")
    }
  } else {
    assertContentScriptSender(sender)
    tabId = sender.tab.id
    frameId = sender.frameId || 0
  }

  const entryId = Number.parseInt(message.entryId, 10)
  const session = await getNerveSession()

  if (session.status !== "ready") {
    throw new Error(fillBlockedMessage(session.status))
  }

  const listed = session.entries.find((entry) => entry.id === entryId)

  if (!listed || !FILL_ITEM_TYPES.includes(listed.type)) {
    throw new Error("The selected item is not a card or identity.")
  }

  const item = await loadItem(session.settings, session.key, entryId)
  if (
    !item?.entry ||
    item.entry.metadataVerified !== true ||
    item.entry.type !== listed.type ||
    (listed.public_id && item.entry.public_id !== listed.public_id)
  ) {
    throw new Error("The selected item could not be verified.")
  }
  const values = (listed.type === "card" ? item.extras?.card : item.extras?.identity) || {}
  const response = await requestTab(tabId, frameId, {
    type: MESSAGE_TYPES.FILL_FORM,
    item: { type: listed.type, values }
  })

  if (!response?.ok) {
    throw new Error(response?.error || "Could not fill this page.")
  }

  await recordEntryUsed(entryId)
  return { filled: response.filled }
}

function requestTab(tabId, frameId, message, timeoutMs = TAB_REQUEST_TIMEOUT_MS) {
  return new Promise((resolve) => {
    let settled = false
    const finish = (value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(value)
    }
    const timer = setTimeout(() => {
      finish({ ok: false, error: "Nerve timed out reaching this page. Reload it and try again." })
    }, timeoutMs)
    timer?.unref?.()

    try {
      chrome.tabs.sendMessage(tabId, message, { frameId }, (response) => {
        if (chrome.runtime.lastError) {
          finish({ ok: false, error: "Nerve cannot reach this page. Reload it and try again." })
          return
        }

        finish(response)
      })
    } catch (_error) {
      finish({ ok: false, error: "Nerve cannot reach this page. Reload it and try again." })
    }
  })
}

// Uses the generator settings saved in the popup. Never on the Elektrine
// server's own pages: that account password unlocks the vault.
async function generatePassword(pageUrl) {
  if (await isElektrinePage(pageUrl)) {
    return { allowed: false }
  }

  const options = await getGeneratorOptions()
  const password =
    options.mode === "passphrase"
      ? createPassphrase(WORDS, options)
      : createPassword({ length: 20, ...options })

  return { allowed: true, password }
}

async function recordSubmission(sender, payload) {
  const tabId = sender?.tab?.id
  const bound = parseStrictWebOrigin(sender?.url)
  if (!tabId || !bound || !payload?.password || payload.skipSave) {
    return { recorded: false }
  }

  if (payload.newPassword && (await isElektrinePage(bound.url))) {
    return { recorded: false }
  }

  if (await neverSaveHost(bound.url)) {
    return { recorded: false }
  }

  await setPendingSave(tabId, {
    submitUrl: bound.url,
    origin: bound.origin,
    website: bound.origin,
    username: typeof payload.username === "string" ? payload.username : "",
    password: payload.password,
    pageTitle: typeof payload.pageTitle === "string" ? payload.pageTitle : "",
    matchedEntryId: null,
    recordedAt: Date.now()
  })

  return { recorded: true }
}

function parseStrictWebOrigin(url) {
  if (typeof url !== "string" || !url) {
    return null
  }

  try {
    const parsed = new URL(url)
    if (!allowedPageUrl(parsed.href) || !parsed.origin || parsed.origin === "null") {
      return null
    }
    const host = safeHost(parsed.href)
    if (!host) {
      return null
    }
    return {
      url: parsed.href,
      origin: parsed.origin,
      host
    }
  } catch (_error) {
    return null
  }
}

async function stageEntryFill(sender, payload) {
  const extensionOrigin = chrome.runtime.getURL("")
  const isExtensionSender = typeof sender?.url === "string" && sender.url.startsWith(extensionOrigin)
  const tabId = isExtensionSender ? Number.parseInt(payload?.tabId, 10) : sender?.tab?.id
  const entryId = payload?.entryId

  if (!tabId || !entryId) {
    return { staged: false }
  }

  let bound
  if (isExtensionSender) {
    const tab = Number.isInteger(tabId) ? await chrome.tabs.get(tabId).catch(() => null) : null
    bound = parseStrictWebOrigin(tab?.url || payload?.pageUrl || "")
  } else {
    bound = parseStrictWebOrigin(sender?.url)
  }

  if (!bound) {
    return { staged: false }
  }

  if (!isExtensionSender) {
    const session = await getNerveSession()
    if (session.status !== "ready") {
      return { staged: false }
    }
    const entry = session.entries.find((candidate) => candidate.id === entryId)
    if (!entry || entry.metadataVerified !== true || !entryAllowedForPage(entry, bound.url)) {
      throw new Error("This nerve entry is not saved for the current site.")
    }
  }

  await setStagedFill(tabId, {
    entryId,
    origin: bound.origin,
    pageUrl: bound.url,
    website: bound.origin,
    stagedAt: Date.now()
  })

  return { staged: true }
}

async function resolveStagedFill(sender, page) {
  const tabId = sender?.tab?.id
  if (!tabId) {
    return { status: "none" }
  }

  const staged = await getStagedFill(tabId)

  if (!staged) {
    return { status: "none" }
  }

  if (Date.now() - staged.stagedAt > STAGED_FILL_EXPIRY_MS) {
    await clearStagedFill(tabId)
    return { status: "none" }
  }

  const current = parseStrictWebOrigin(sender?.url)
  if (!current) {
    await clearStagedFill(tabId)
    return { status: "none" }
  }

  const stagedBound =
    parseStrictWebOrigin(staged.origin) || parseStrictWebOrigin(staged.website || staged.pageUrl)
  const stagedOrigin = stagedBound?.origin || ""
  const stagedHost = stagedBound?.host || ""

  if (!stagedOrigin || !stagedHost) {
    await clearStagedFill(tabId)
    return { status: "none" }
  }

  if (current.origin !== stagedOrigin || !hostsRelated(current.host, stagedHost)) {
    await clearStagedFill(tabId)
    return { status: "none" }
  }

  if (!page?.hasVisiblePasswordField) {
    return { status: "waiting" }
  }

  const session = await getNerveSession()

  if (session.status !== "ready") {
    return { status: session.status }
  }

  const entry = session.entries.find((candidate) => candidate.id === staged.entryId)
  if (!entry || entry.metadataVerified !== true || !entryAllowedForPage(entry, current.url)) {
    await clearStagedFill(tabId)
    return { status: "none" }
  }

  try {
    const credentials = await loadEntryCredentials(
      session,
      staged.entryId,
      current.url,
      entry.public_id
    )
    await clearStagedFill(tabId)
    await recordEntryUsed(staged.entryId)

    return {
      status: "ready",
      entryId: staged.entryId,
      credentials
    }
  } catch (error) {
    await clearStagedFill(tabId)
    throw error
  }
}

async function resolvePendingSave(sender, page) {
  const tabId = sender?.tab?.id
  const current = parseStrictWebOrigin(sender?.url)
  if (!tabId || !current) {
    return { status: "none" }
  }

  const pending = await getPendingSave(tabId)

  if (!pending) {
    return { status: "none" }
  }

  if (Date.now() - pending.recordedAt > PENDING_SAVE_EXPIRY_MS) {
    await clearPendingSave(tabId)
    return { status: "none" }
  }

  const pendingBound =
    parseStrictWebOrigin(pending.origin) || parseStrictWebOrigin(pending.submitUrl || pending.website)
  if (!pendingBound) {
    await clearPendingSave(tabId)
    return { status: "none" }
  }

  if (current.origin !== pendingBound.origin) {
    return { status: "none" }
  }

  if (await neverSaveHost(pendingBound.url)) {
    await clearPendingSave(tabId)
    return { status: "none" }
  }

  const authoritativePage = {
    ...(page && typeof page === "object" ? page : {}),
    url: current.url
  }

  if (!shouldPromptForPendingSave(pending, authoritativePage)) {
    return { status: "none" }
  }

  const session = await getNerveSession()
  const verifiedEntries =
    session.status === "ready"
      ? session.entries.filter(
          (entry) => entry.metadataVerified === true && entryAllowedForPage(entry, current.url)
        )
      : []
  const existingEntry = findExistingEntry(verifiedEntries, {
    ...pending,
    submitUrl: pendingBound.url,
    website: pendingBound.origin
  })
  const matchedEntryId = existingEntry?.id ?? null

  await setPendingSave(tabId, {
    ...pending,
    origin: pendingBound.origin,
    website: pendingBound.origin,
    matchedEntryId
  })

  return {
    status: "prompt",
    nerveStatus: session.status,
    pending: {
      mode: existingEntry ? "update" : "save",
      entryId: matchedEntryId,
      title: existingEntry?.title || defaultTitle(pending),
      username: pending.username || existingEntry?.login_username || "",
      website: existingEntry?.website || pendingBound.origin
    }
  }
}

async function savePendingEntry(sender, payload) {
  const tabId = sender?.tab?.id
  const bound = parseStrictWebOrigin(sender?.url)
  if (!tabId || !bound) {
    throw new Error("Message is not allowed from this sender.")
  }

  const pending = await getPendingSave(tabId)

  if (!pending) {
    throw new Error("There is no pending login to save.")
  }

  if (pending.recordedAt && Date.now() - pending.recordedAt > PENDING_SAVE_EXPIRY_MS) {
    await clearPendingSave(tabId)
    throw new Error("There is no pending login to save.")
  }

  const pendingOrigin = parseStrictWebOrigin(pending.origin)?.origin || ""
  if (!pendingOrigin || bound.origin !== pendingOrigin) {
    throw new Error("This pending login does not match the current site.")
  }

  const session = await getNerveSession()

  if (session.status !== "ready") {
    throw new Error(fillBlockedMessage(session.status))
  }

  const userId = await resolveUserId(session.settings, session.userId)
  const hasEntryId =
    payload.entryId !== undefined && payload.entryId !== null && payload.entryId !== ""
  let result

  if (hasEntryId) {
    if (pending.matchedEntryId == null || payload.entryId !== pending.matchedEntryId) {
      throw new Error("This nerve entry is not saved for the current site.")
    }

    const previous = await loadItem(session.settings, session.key, payload.entryId)
    if (
      !previous?.entry ||
      previous.entry.metadataVerified !== true ||
      !entryAllowedForPage(previous.entry, bound.url)
    ) {
      throw new Error("This nerve entry is not saved for the current site.")
    }

    const nextMetadata = {
      ...previous.meta,
      type: previous.meta?.type || "login",
      title: (payload.title || previous.entry.title || defaultTitle(pending)).trim(),
      login_username: (
        payload.username ||
        pending.username ||
        previous.entry.login_username ||
        ""
      ).trim(),
      website: (previous.entry.website || pendingOrigin).trim()
    }

    result = await saveItem(
      session.settings,
      session.key,
      {
        metadata: nextMetadata,
        password: pending.password,
        notes: previous.notes,
        extras: previous.extras,
        passkeys: previous.passkeys,
        user_id: userId
      },
      previous
    )
  } else {
    const metadata = {
      type: "login",
      title: (payload.title || defaultTitle(pending)).trim(),
      login_username: (payload.username || pending.username || "").trim(),
      website: pendingOrigin
    }

    result = await saveItem(session.settings, session.key, {
      metadata,
      password: pending.password,
      notes: "",
      extras: {},
      passkeys: [],
      user_id: userId
    })
  }

  await clearPendingSave(tabId)

  return {
    status: "saved",
    mode: hasEntryId ? "update" : "save",
    entry: result.entry
  }
}

async function loadEntryCredentials(session, entryId, pageUrl = "", expectedPublicId = null) {
  const item = await loadItem(session.settings, session.key, entryId)
  if (
    !item?.entry ||
    item.entry.metadataVerified !== true ||
    !pageUrl ||
    !entryAllowedForPage(item.entry, pageUrl) ||
    (expectedPublicId && item.entry.public_id !== expectedPublicId)
  ) {
    throw new Error("This nerve entry is not saved for the current site.")
  }

  return {
    username: item.entry.login_username || "",
    password: item.password || ""
  }
}

async function cleanupTabState(tabId) {
  resetCodeVerifyTabState(tabId)
  passkeys.clearTab(tabId)
  await Promise.allSettled([
    clearPendingSave(tabId),
    clearStagedFill(tabId)
  ])
}

async function getNerveSession() {
  const settings = await getSettings()

  if (!settings.serverUrl || !settings.apiToken) {
    return { status: "disconnected", settings, theme: null, entries: [] }
  }

  // In-page suggestions ask often: a copy synced in the last minute will do.
  const { data } = await vaultListing(settings, { maxAgeMs: 60_000 })
  const entries = Array.isArray(data.entries) ? data.entries : []
  const theme = data.theme || settings.theme || null
  const userIdChanged = normalizeUserId(data.user_id ?? settings.userId)
  let userId = userIdChanged
  const themeChanged = Boolean(data.theme) && JSON.stringify(data.theme) !== JSON.stringify(settings.theme || null)
  const monarchChanged = typeof data.monarch_mode === "boolean" && Boolean(settings.monarchMode) !== data.monarch_mode

  if ((userId > 0 && settings.userId !== userId) || themeChanged || monarchChanged) {
    if (userId > 0) settings.userId = userId
    if (themeChanged) settings.theme = data.theme
    if (monarchChanged) settings.monarchMode = data.monarch_mode
    await saveSettings(settings).catch(() => {})
  }

  if (!data.master_configured) {
    return { status: "unconfigured", settings, userId, theme, entries }
  }

  if (data.encryption_enabled === false) {
    return { status: "encryption_disabled", settings, userId, theme, entries }
  }

  const sessionKey = await currentVaultKeyMaterial()

  if (!sessionKey?.bytes) {
    return { status: "locked", settings, userId, theme, entries }
  }

  let key

  try {
    key = await resolveFeatureKey(sessionKey.bytes, FEATURE, sessionKey.keyScope)
  } catch (_error) {
    await lockVault({ broadcast: true })
    return { status: "locked", settings, userId, theme, entries }
  } finally {
    zeroizeVaultKeyMaterial(sessionKey)
  }

  if (!userId) {
    userId = await resolveUserId(settings)
  }

  await touchVaultSession()
  const hydratedEntries = await hydrateEntries(entries, key, userId)
  const passkeyCount = await countDecryptedPasskeys(hydratedEntries, key, userId)
  await setCachedPasskeyCount(settings, passkeyCount).catch(() => {})

  return {
    status: "ready",
    settings,
    userId,
    theme,
    key,
    entries: hydratedEntries
  }
}

// One password signs in and unlocks. Encryption not being set up is not a
// failure here: the popup says what to do next.
async function signInAccount({ serverUrl, username, password, twoFactorCode, allowLegacyUpgrade = false }) {
  const normalizedUrl = normalizeServerUrl(serverUrl)
  let session

  try {
    session = await signIn({
      serverUrl: normalizedUrl,
      username,
      password,
      twoFactorCode,
      allowLegacyUpgrade
    })
  } catch (error) {
    if (error.reason === "two_factor_required") return { status: "two_factor_required" }
    if (
      error.code === LEGACY_UPGRADE_CONFIRMATION_CODE ||
      error.reason === LEGACY_UPGRADE_CONFIRMATION_CODE
    ) {
      return {
        status: "legacy_upgrade_confirmation_required",
        warning: error.message
      }
    }
    throw error
  }

  const rawServerUsername = session.user?.username || session.username || ""
  const typedClean = String(username || "").trim()
  const typedIsAccountNumber = /^[0-9\s-]+$/.test(typedClean)
  const monarchMode = Boolean(
    session.user?.monarch_mode ||
      session.monarch_mode ||
      session.user?.encrypted_identity ||
      session.encrypted_identity ||
      isMonarchPseudonym(rawServerUsername)
  )
  const initialUsername = monarchMode
    ? "Monarch"
    : !typedIsAccountNumber && typedClean && !isMonarchPseudonym(typedClean)
      ? typedClean
      : sanitizeDisplayUsername(rawServerUsername, { monarchMode }) || null

  const nextSettings = {
    serverUrl: normalizedUrl,
    apiToken: session.token,
    theme: session.user?.theme || null,
    userId: normalizeUserId(session.user?.id ?? session.user?.user_id ?? session.user_id) || null,
    username: initialUsername,
    monarchMode,
    dpopBound: Boolean(session.dpop_bound)
  }
  try {
    await saveSettings(nextSettings)
    if (!nextSettings.userId) {
      await resolveUserId(nextSettings).catch(() => {})
    }
    await unlockSession(password, {
      encryptedIdentity: session.user?.encrypted_identity || session.encrypted_identity || null,
      monarchMode,
      opaqueKek: session._opaqueKek || null
    }).catch(() => {})
  } finally {
    if (session._opaqueKek instanceof Uint8Array) {
      session._opaqueKek.fill(0)
    }
  }

  return { status: "signed_in" }
}

async function unlockSession(
  passphrase,
  { encryptedIdentity = null, monarchMode = false, opaqueKek = null } = {}
) {
  const settings = await getSettings()

  if (!settings.serverUrl || !settings.apiToken) {
    throw new Error("Connect your Elektrine account first.")
  }

  if (!passphrase) {
    throw new Error("Enter your account password.")
  }

  // Offline, the wrapped key in the local copy unlocks just the same.
  const data = await listEntries(settings).catch(async (error) => {
    const cache = offlineError(error) ? await cachedVault(settings) : null
    if (!cache) throw error
    return cache.data
  })

  const uid = normalizeUserId(data.user_id ?? settings.userId)
  if (uid > 0 && settings.userId !== uid) {
    settings.userId = uid
    await saveSettings(settings).catch(() => {})
  }

  if (!data.master_configured) {
    throw new Error("Set up account-password encryption in Elektrine first.")
  }

  if (data.encryption_enabled === false) {
    throw new Error("Turn on account encryption in Elektrine settings first.")
  }

  if (!data.master_wrapped_dek) {
    throw new Error("Encrypted data metadata is not available yet.")
  }

  let mdk

  try {
    if (isOpaqueExportPayload(data.master_wrapped_dek)) {
      let kek = opaqueKek instanceof Uint8Array && opaqueKek.byteLength === 32 ? opaqueKek.slice() : null
      try {
        if (!kek) {
          const params = await opaqueParams(settings.serverUrl).catch((err) =>
            err?.status === 404 || err?.status === 405 ? null : Promise.reject(err)
          )
          const { serverXwingPk, requireXwing, usedXwing } = await resolvePinnedOpaquePqParams(
            settings.serverUrl,
            params
          )
          const started = await opaqueLoginStart(passphrase, {
            serverXwingPk,
            requireXwing
          })
          let challenge
          try {
            challenge = await opaqueConfirm(settings, started.ke1, started.pqCt)
            if (challenge?.mode !== "opaque" || !challenge?.ke2) {
              throw new Error("opaque-confirm-unavailable")
            }
          } catch (confirmError) {
            if (started.state?.passwordBytes instanceof Uint8Array) started.state.passwordBytes.fill(0)
            if (started.state?.pqCtx?.ss instanceof Uint8Array) started.state.pqCtx.ss.fill(0)
            throw confirmError
          }
          const finished = await opaqueLoginFinish(started.state, challenge.ke2)
          if (finished.sessionKey instanceof Uint8Array) finished.sessionKey.fill(0)
          if (finished.exportKey instanceof Uint8Array) finished.exportKey.fill(0)
          await opaqueConfirmVerify(settings, challenge.challenge_id, finished.ke3).catch(() => {})
          if (usedXwing) {
            await rememberOpaquePq(settings.serverUrl, "xwing")
          }
          kek = finished.kek
        }
        mdk = await unwrapOpaquePayload(data.master_wrapped_dek, kek)
      } finally {
        if (kek) kek.fill(0)
      }
    } else {
      mdk = await unwrapWithSecret(data.master_wrapped_dek, passphrase)
    }
  } catch (error) {
    if (error?.status === 429) {
      throw new Error("Too many unlock attempts. Wait a few minutes and try again.")
    }
    if (error?.status === 401) {
      throw error
    }
    if (offlineError(error)) {
      throw new Error(
        isOpaqueExportPayload(data.master_wrapped_dek)
          ? "You're offline. Monarch OPAQUE accounts need a server connection to unlock with your account password (or use PIN unlock if enabled)."
          : "Could not reach the Elektrine server."
      )
    }
    if (
      error?.status === 503 ||
      (typeof error?.status === "number" && error.status >= 500) ||
      error?.message === "opaque-confirm-unavailable"
    ) {
      throw new Error("Elektrine could not verify your password right now. Try again shortly.")
    }
    if (
      error?.code === PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE ||
      error?.message === "invalid-server-xwing-pk" ||
      error?.message === "invalid-mlkem-public-key" ||
      error?.message === "low-order-x25519-shared-secret"
    ) {
      throw error
    }
    throw new Error(
      "Incorrect account password. If you just reset it, recover encrypted data on the website."
    )
  }

  try {
    await openVaultSession(mdk)
    scheduleBackgroundRestorePin(mdk, { keyScope: "mdk" })
    const envelope = encryptedIdentity || data.encrypted_identity || data.user?.encrypted_identity || null
    const isMonarch = Boolean(monarchMode || envelope || data.monarch_mode || settings.monarchMode)
    if (isMonarch) {
      await saveSettings({ ...settings, monarchMode: true, username: "Monarch" }).catch(() => {})
    }
    if (envelope) {
      const decrypted = await decryptMonarchIdentity(mdk, envelope)
      if (decrypted) {
        const resolved = decrypted.username || "Monarch"
        if (resolved !== "Monarch") {
          await setMonarchSessionUsername(resolved).catch(() => {})
        }
      }
    }
  } finally {
    mdk.fill(0)
  }

  return { status: "unlocked" }
}

function scheduleBackgroundRestorePin(
  keyBytes,
  { keyScope = "mdk", engramKey = null, somaKey = null } = {}
) {
  const keyCopy = keyBytes.slice()
  const engramCopy = engramKey instanceof Uint8Array ? engramKey.slice() : engramKey
  const somaCopy = somaKey instanceof Uint8Array ? somaKey.slice() : somaKey
  void restorePin(keyCopy, { keyScope, engramKey: engramCopy, somaKey: somaCopy })
    .catch(() => {})
    .finally(() => {
      keyCopy.fill(0)
      if (engramCopy instanceof Uint8Array) engramCopy.fill(0)
      if (somaCopy instanceof Uint8Array) somaCopy.fill(0)
    })
}

function encodeOptionalKeyToBase64(value) {
  if (value instanceof Uint8Array && value.byteLength === 32) {
    return bytesToBase64(value)
  }
  if (typeof value === "string" && value.trim() !== "") {
    return value.trim()
  }
  return null
}

async function openVaultSession(
  keyBytes,
  { keyScope = "mdk", engramKey = null, somaKey = null } = {}
) {
  const expiresAt = await nextVaultExpiry()
  const normalizedScope = keyScope === "nerve" ? "nerve" : "mdk"
  const encodedEngram = encodeOptionalKeyToBase64(engramKey)
  const encodedSoma = encodeOptionalKeyToBase64(somaKey)
  await setVaultSession({
    mdk: bytesToBase64(keyBytes),
    keyScope: normalizedScope,
    ...(encodedEngram ? { engramKey: encodedEngram } : {}),
    ...(encodedSoma ? { somaKey: encodedSoma } : {}),
    expiresAt
  })
  scheduleVaultLock(expiresAt)
  // Notify open tabs asynchronously so frozen/discarded tabs can never block unlock.
  void broadcastNerveSessionChanged("unlocked").catch(() => {})
}

async function hydrateEntries(entries, key, userId = null) {
  return Promise.all(entries.map((entry) => hydrateEntryMetadata(entry, key, userId)))
}

function hasLegacyPasskeyEnvelope(entry) {
  if (!entry?.encrypted_passkeys) return false
  let payload = entry.encrypted_passkeys
  if (typeof payload === "string") {
    try {
      payload = JSON.parse(payload)
    } catch (_err) {
      return false
    }
  }
  return isClientPayload(payload) && (Number(payload.version) || 2) < 3
}

async function countDecryptedPasskeys(entries, key, userId = null) {
  if (!Array.isArray(entries) || !entries.length || !key) return 0
  const counts = await Promise.all(
    entries.map(async (entry) => {
      if (entry?.meta && entry.meta.has_passkey === false) return 0
      if (entry?.meta && entry.meta.has_passkey === true) return 1
      if (!entry?.encrypted_passkeys) return 0
      const records = await openPasskeys(entry, key, {
        userId: userId ?? entry.user_id ?? entry.uid
      })
      return records.length
    })
  )
  return counts.reduce((sum, count) => sum + count, 0)
}

async function hydrateEntryMetadata(entry, key, userId = null) {
  if (!entry || !key || !isClientPayload(entry.encrypted_metadata)) {
    return entry ? { ...entry, metadataVerified: false, website: "", uris: [] } : entry
  }

  try {
    return await openMetadata(entry, key, userId ?? entry.user_id ?? entry.uid)
  } catch (_error) {
    return { ...entry, metadataVerified: false, website: "", uris: [] }
  }
}

// The vault locks after the chosen idle time, measured from the last use.
async function nextVaultExpiry() {
  const timeout = await getVaultTimeout()
  return timeout === "restart" ? null : Date.now() + Number(timeout) * 60 * 1000
}

function decodeOptionalSessionKey(value) {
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

function zeroizeVaultKeyMaterial(material) {
  if (!material) return
  if (material.bytes instanceof Uint8Array) material.bytes.fill(0)
  if (material.engramKeyBytes instanceof Uint8Array) material.engramKeyBytes.fill(0)
  if (material.somaKeyBytes instanceof Uint8Array) material.somaKeyBytes.fill(0)
}

async function currentVaultKeyMaterial() {
  const session = await getVaultSession()
  if (!session) return null

  if (session.expiresAt && Date.now() >= session.expiresAt) {
    await lockVault({ broadcast: true })
    return null
  }

  return {
    bytes: base64ToBytes(session.mdk),
    keyScope: session.keyScope === "nerve" ? "nerve" : "mdk",
    engramKeyBytes: decodeOptionalSessionKey(session.engramKey),
    somaKeyBytes: decodeOptionalSessionKey(session.somaKey)
  }
}

async function currentVaultKey() {
  const material = await currentVaultKeyMaterial()
  if (!material) return null
  if (material.engramKeyBytes) material.engramKeyBytes.fill(0)
  if (material.somaKeyBytes) material.somaKeyBytes.fill(0)
  return material.bytes
}

async function touchVaultSession() {
  const session = await getVaultSession()
  if (!session) return

  if (session.expiresAt && Date.now() >= session.expiresAt) {
    await lockVault({ broadcast: true })
    return
  }

  const expiresAt = await nextVaultExpiry()
  await setVaultSession({ ...session, expiresAt })
  scheduleVaultLock(expiresAt)
}

async function enforceVaultExpiry() {
  const session = await getVaultSession()
  if (!session || !session.expiresAt) return

  if (Date.now() + VAULT_LOCK_EARLY_TOLERANCE_MS >= session.expiresAt) {
    await lockVault({ broadcast: true })
    return
  }

  scheduleVaultLock(session.expiresAt)
}

// Schedules both an in-memory timer and a persistent MV3 alarm so expiry wipes
// `mdk` from chrome.storage.session even after service-worker suspension.
function scheduleVaultLock(expiresAt) {
  if (vaultLockTimer) {
    clearTimeout(vaultLockTimer)
    vaultLockTimer = null
  }

  if (!expiresAt) {
    void chrome.alarms?.clear?.(VAULT_LOCK_ALARM)
    return
  }

  const delayMs = Math.max(0, expiresAt - Date.now())
  if (delayMs === 0) {
    void chrome.alarms?.clear?.(VAULT_LOCK_ALARM)
    void enforceVaultExpiry()
    return
  }

  void chrome.alarms?.create?.(VAULT_LOCK_ALARM, { when: expiresAt })
  vaultLockTimer = setTimeout(() => {
    void enforceVaultExpiry()
  }, delayMs)
  vaultLockTimer?.unref?.()
}

async function lockVault({ broadcast = false } = {}) {
  scheduleVaultLock(null)
  clearAccountKeyCache()
  await clearVaultSession()
  await purgeLegacyPlaintextSrpKeys()
  const settings = await getSettings().catch(() => null)
  if (settings?.monarchMode && settings.apiToken) {
    await saveSettings({ ...settings, monarchMode: true, username: "Monarch" }).catch(() => {})
  }

  if (broadcast) {
    void broadcastNerveSessionChanged("locked").catch(() => {})
  }
}

async function broadcastNerveSessionChanged(status) {
  if (!chrome.tabs?.query || !chrome.tabs?.sendMessage) {
    return
  }

  const tabs = await queryPageTabs()

  await Promise.allSettled(
    tabs
      .filter((tab) => tab.id && !tab.discarded && allowedPageUrl(tab.url))
      .map((tab) =>
        sendTabMessage(tab.id, {
          type: MESSAGE_TYPES.SESSION_CHANGED,
          status
        })
      )
  )
}

function queryPageTabs() {
  return new Promise((resolve) => {
    chrome.tabs.query({ url: ALLOWED_PAGE_PATTERNS }, (tabs) => {
      if (chrome.runtime.lastError) {
        resolve([])
        return
      }

      resolve(Array.isArray(tabs) ? tabs : [])
    })
  })
}

function sendTabMessage(tabId, message, timeoutMs = SEND_TAB_MESSAGE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    let settled = false
    const finish = () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve()
    }
    const timer = setTimeout(finish, timeoutMs)
    timer?.unref?.()

    try {
      chrome.tabs.sendMessage(tabId, message, () => {
        void chrome.runtime.lastError
        finish()
      })
    } catch (_error) {
      finish()
    }
  })
}

function fillBlockedMessage(status) {
  switch (status) {
    case "disconnected":
      return "Sign in to Elektrine in extension settings first."
    case "unconfigured":
      return "Set up account-password encryption in Elektrine first."
    case "locked":
      return "Unlock Nerve from the toolbar button first."
    default:
      return "Elektrine access is not available."
  }
}

function openManagerPage(tabId) {
  const params = new URLSearchParams()

  if (tabId) {
    params.set("tabId", String(tabId))
  }

  const url = chrome.runtime.getURL(`popup.html?${params.toString()}`)

  if (chrome.windows?.create) {
    chrome.windows.create({ url, type: "popup", width: 400, height: 640 })
  } else {
    chrome.tabs.create({ url })
  }
}

async function neverSaveHost(url) {
  const host = webHost(url)
  return Boolean(host) && (await getNeverSaveHosts()).includes(host)
}

async function neverSaveSite(tabId, pageUrl) {
  const pending = await getPendingSave(tabId)
  const host = webHost(pending?.submitUrl || pageUrl)

  if (!host) {
    throw new Error("This site cannot be excluded.")
  }

  await addNeverSaveHost(host)
  await clearPendingSave(tabId)

  return { host }
}

async function autofillCommand(tab) {
  if (tab?.id) {
    await autofillTab(tab)
    return
  }

  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true })
  await autofillTab(activeTab)
}

// Shortcut and context menu: fill the one login that fits, or the most recently
// used of several; otherwise let the in-page dropdown offer the choice.
async function autofillTab(tab) {
  if (!tab?.id || !allowedPageUrl(tab.url)) {
    return
  }

  try {
    const session = await getNerveSession()

    if (session.status !== "ready") {
      openManagerPage(tab.id)
      return
    }

    const matches = session.entries.filter(
      (entry) => entry.metadataVerified === true && entryAllowedForPage(entry, tab.url)
    )
    let entryId = matches.length === 1 ? matches[0].id : null

    if (matches.length > 1) {
      const lastUsed = await getEntryLastUsed()
      const recent = matches
        .filter((entry) => lastUsed[String(entry.id)])
        .sort((left, right) => lastUsed[String(right.id)] - lastUsed[String(left.id)])

      entryId = recent[0]?.id || null
    }

    await sendTabMessage(tab.id, { type: MESSAGE_TYPES.AUTOFILL, entryId })
  } catch (error) {
    console.warn("Nerve autofill failed:", error.message)
    await setActionBadge("!", "#a56b68")
  }
}

function queueClipboardTask(task) {
  const run = clipboardTask.then(task)
  clipboardTask = run.catch(() => {})
  return run
}

// The popup sends this right after copying a secret. A newer schedule replaces
// the older one. Chrome keeps the timer in an offscreen document because the
// worker can be suspended; Firefox's background page has a DOM of its own.
async function scheduleClipboardClear() {
  const seconds = await getClipboardClearSeconds()
  const delayMs = seconds * 1000

  if (chrome.offscreen?.createDocument) {
    await queueClipboardTask(() => scheduleOffscreenClear(delayMs))
  } else {
    scheduleBackgroundClear(delayMs)
  }

  return { scheduled: seconds > 0, seconds }
}

async function scheduleOffscreenClear(delayMs) {
  const open = await hasOffscreenDocument()

  if (!delayMs) {
    if (open) await offscreenMessage({ type: "offscreen:clipboard-cancel" })
    return
  }

  if (!open) {
    await chrome.offscreen.createDocument({
      url: OFFSCREEN_URL,
      reasons: ["CLIPBOARD"],
      justification: "Clear copied passwords from the clipboard after a delay."
    })
  }

  await offscreenMessage({ type: "offscreen:clipboard-clear", delayMs })
}

async function closeIdleOffscreenDocument() {
  if (!chrome.offscreen?.closeDocument || !(await hasOffscreenDocument())) return

  const status = await offscreenMessage({ type: "offscreen:clipboard-pending" })

  if (!status?.pending) {
    await chrome.offscreen.closeDocument()
  }
}

async function hasOffscreenDocument() {
  if (chrome.runtime.getContexts) {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ["OFFSCREEN_DOCUMENT"],
      documentUrls: [chrome.runtime.getURL(OFFSCREEN_URL)]
    })
    return contexts.length > 0
  }

  return Boolean(await chrome.offscreen.hasDocument?.())
}

function offscreenMessage(message) {
  return chrome.runtime.sendMessage({ ...message, target: "offscreen" })
}

// The alarm survives the event page being suspended; the timer is more precise.
function scheduleBackgroundClear(delayMs) {
  clearTimeout(clipboardClearTimer)
  clipboardClearTimer = null
  void chrome.alarms?.clear(CLIPBOARD_CLEAR_ALARM)

  if (!delayMs) return

  clipboardClearTimer = setTimeout(() => {
    void clearClipboardNow()
  }, delayMs)
  chrome.alarms?.create(CLIPBOARD_CLEAR_ALARM, { when: Date.now() + delayMs })
}

async function clearClipboardNow() {
  clearTimeout(clipboardClearTimer)
  clipboardClearTimer = null
  void chrome.alarms?.clear(CLIPBOARD_CLEAR_ALARM)

  if (typeof document === "undefined") return

  try {
    await clearClipboard(document)
  } catch (error) {
    console.warn("Nerve could not clear the clipboard:", error.message)
  }
}

// ---- Continuity Manifest Refresh & Sovereign Failover ----------------------

function scheduleContinuityRefresh() {
  chrome.alarms?.create(CONTINUITY_REFRESH_ALARM, {
    periodInMinutes: CONTINUITY_REFRESH_PERIOD_MINUTES
  })
}

async function resolveContinuityOrigin(overrideOrigin = null) {
  if (typeof overrideOrigin === "string" && overrideOrigin.trim()) {
    return normalizeOrigin(overrideOrigin)
  }
  const settings = await getSettings()
  return normalizeOrigin(settings.serverUrl) || DEFAULT_CONTINUITY_ORIGIN
}

function readStoredContinuityStatus() {
  const area = chrome.storage?.local
  if (!area || typeof area.get !== "function") return Promise.resolve(null)
  return new Promise((resolve) => {
    area.get(CONTINUITY_STATUS_STORAGE_KEY, (result) => {
      void chrome.runtime?.lastError
      resolve(result?.[CONTINUITY_STATUS_STORAGE_KEY] || null)
    })
  })
}

function writeStoredContinuityStatus(statusObj) {
  const area = chrome.storage?.local
  if (!area || typeof area.set !== "function") return Promise.resolve()
  return new Promise((resolve) => {
    area.set({ [CONTINUITY_STATUS_STORAGE_KEY]: statusObj }, () => {
      void chrome.runtime?.lastError
      resolve()
    })
  })
}

function summarizeContinuityStatus(result, pinned, runtimeInvariants = null) {
  const effectiveManifest = result?.manifest || pinned?.manifest || null
  const failoverOrigins = Array.isArray(result?.failoverOrigins)
    ? result.failoverOrigins
    : resolveFailoverOrigins(effectiveManifest, { allowOnion: false })
  const failoverActive = Boolean(result && !result.ok && result.failoverActive)
  const failoverBanner = failoverActive
    ? {
        active: true,
        reason: result.reason || "verification_failed",
        message: result.error || "Primary Elektrine origin failed Continuity Manifest verification.",
        recommendedOrigin: failoverOrigins[0]?.origin || null,
        failoverOrigins
      }
    : { active: false, reason: null, message: null, recommendedOrigin: null, failoverOrigins }

  return {
    status: result?.status || (pinned ? "pinned" : "unverified"),
    origin: result?.origin || pinned?.origin || null,
    sequence: result?.sequence ?? pinned?.sequence ?? null,
    pqVerified: Boolean(result?.pqVerified ?? pinned?.pqVerified),
    signedBy: result?.signedBy ?? pinned?.signedBy ?? null,
    pqSignedBy: result?.pqSignedBy ?? pinned?.pqSignedBy ?? null,
    checkedAt: result?.checkedAt ?? pinned?.verifiedAt ?? null,
    reason: result?.reason || null,
    error: result?.error || null,
    failoverActive,
    failoverBanner,
    failoverOrigins,
    runtimeInvariants: runtimeInvariants || null,
    runtimeInvariantsStatus: runtimeInvariants?.status || "unavailable",
    runtimeInvariantsVerified: Boolean(
      runtimeInvariants?.status === "verified" && runtimeInvariants?.allPassed === true
    )
  }
}

async function fetchAndVerifyEdgeRuntimeInvariants(origin, options = {}) {
  const checkedAt = Date.now()
  const fetchImpl = options.fetch || globalThis.fetch
  const trustedKeys = Array.isArray(options.trustedAttestationKeys)
    ? options.trustedAttestationKeys.filter((k) => typeof k === "string" && k.trim() !== "")
    : []
  if (!origin || typeof fetchImpl !== "function") {
    return {
      status: "unavailable",
      checkedAt,
      totalNodes: 0,
      verifiedNodes: 0,
      unauthenticatedNodes: 0,
      failedNodes: 0,
      trustedKeysConfigured: trustedKeys.length > 0,
      allPassed: false,
      nodes: []
    }
  }

  let resp = null
  try {
    resp = await fetchImpl(`${origin}/api/edge/attestations`, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      headers: { accept: "application/json" }
    })
  } catch (_err) {
    return {
      status: "unavailable",
      checkedAt,
      totalNodes: 0,
      verifiedNodes: 0,
      unauthenticatedNodes: 0,
      failedNodes: 0,
      trustedKeysConfigured: trustedKeys.length > 0,
      allPassed: false,
      nodes: []
    }
  }

  if (!resp || !resp.ok) {
    return {
      status: "unavailable",
      checkedAt,
      totalNodes: 0,
      verifiedNodes: 0,
      unauthenticatedNodes: 0,
      failedNodes: 0,
      trustedKeysConfigured: trustedKeys.length > 0,
      allPassed: false,
      nodes: []
    }
  }

  let data = null
  try {
    data = typeof resp.json === "function" ? await resp.json() : JSON.parse(await resp.text())
  } catch (_err) {
    return {
      status: "unavailable",
      checkedAt,
      totalNodes: 0,
      verifiedNodes: 0,
      unauthenticatedNodes: 0,
      failedNodes: 0,
      trustedKeysConfigured: trustedKeys.length > 0,
      allPassed: false,
      nodes: []
    }
  }

  const sites = Array.isArray(data?.sites) ? data.sites : []
  const nodes = []
  let verifiedNodes = 0
  let unauthenticatedNodes = 0
  let failedNodes = 0

  for (const site of sites) {
    const name = String(site?.name || "edge")
    if (!site || !site.runtime_invariants) {
      nodes.push({
        name,
        ok: false,
        status: "missing",
        authenticated: false,
        digestValid: false,
        allPassed: false,
        reason: "missing_runtime_invariants",
        checks: null
      })
      continue
    }

    const verifyOpts = {
      trustedAttestationKeys: trustedKeys,
      ...(options.verifiedHardwareAttestation === true
        ? { verifiedHardwareAttestation: true }
        : {}),
      ...(options.sevSnpVerified === true ? { sevSnpVerified: true } : {}),
      ...(options.measuredBootUkiVerified === true ? { measuredBootUkiVerified: true } : {})
    }
    const res = verifyRuntimeInvariants(site.runtime_invariants, site, verifyOpts)
    if (res.status === "verified" && res.ok && trustedKeys.length > 0) {
      verifiedNodes += 1
    } else if (res.status === "unauthenticated_digest") {
      unauthenticatedNodes += 1
    } else {
      failedNodes += 1
    }
    nodes.push({
      name,
      ok: Boolean(res.ok && res.status === "verified" && trustedKeys.length > 0),
      status: res.status || (res.ok ? "verified" : "failed"),
      authenticated: Boolean(res.authenticated && trustedKeys.length > 0),
      sevSnpAttested: Boolean(res.sevSnpAttested),
      measuredBootUki: Boolean(res.measuredBootUki),
      digestValid: Boolean(res.digestValid),
      allPassed: Boolean(res.allPassed),
      reason: res.reason || null,
      checks: res.checks || null
    })
  }

  const status =
    failedNodes > 0
      ? "failed"
      : trustedKeys.length > 0 &&
          verifiedNodes > 0 &&
          unauthenticatedNodes === 0 &&
          verifiedNodes === sites.length
        ? "verified"
        : unauthenticatedNodes > 0 || verifiedNodes > 0
          ? "unauthenticated_digest"
          : sites.length > 0
            ? "missing"
            : "empty"

  return {
    status,
    checkedAt,
    totalNodes: sites.length,
    verifiedNodes,
    unauthenticatedNodes,
    failedNodes,
    trustedKeysConfigured: trustedKeys.length > 0,
    allPassed:
      status === "verified" &&
      trustedKeys.length > 0 &&
      verifiedNodes > 0 &&
      failedNodes === 0 &&
      unauthenticatedNodes === 0,
    nodes
  }
}

async function refreshContinuityManifest(options = {}) {
  const origin = await resolveContinuityOrigin(options.origin)
  const allowOnion = Boolean(options.allowOnion)
  const requirePq =
    options.requirePq !== undefined ? Boolean(options.requirePq) : isOfficialElektrineOrigin(origin)
  const [result, runtimeInvariants] = await Promise.all([
    fetchAndVerifyContinuityManifest(origin, {
      allowOnion,
      requirePq,
      ...(options.trustedEd25519Keys ? { trustedEd25519Keys: options.trustedEd25519Keys } : {}),
      ...(options.trustedPqKeys ? { trustedPqKeys: options.trustedPqKeys } : {}),
      ...(options.allowLocal !== undefined ? { allowLocal: options.allowLocal } : {})
    }),
    fetchAndVerifyEdgeRuntimeInvariants(origin, {
      fetch: options.fetch,
      ...(Array.isArray(options.trustedAttestationKeys)
        ? { trustedAttestationKeys: options.trustedAttestationKeys }
        : {}),
      ...(options.verifiedHardwareAttestation === true
        ? { verifiedHardwareAttestation: true }
        : {}),
      ...(options.sevSnpVerified === true ? { sevSnpVerified: true } : {}),
      ...(options.measuredBootUkiVerified === true ? { measuredBootUkiVerified: true } : {})
    })
  ])
  const pinned = result.pinned || (await getPinnedContinuityManifest(origin))
  const summary = summarizeContinuityStatus(result, pinned, runtimeInvariants)
  await writeStoredContinuityStatus(summary)
  return summary
}

async function handleContinuityStatus(message = {}) {
  if (message.refresh === true) {
    return refreshContinuityManifest({
      origin: message.origin,
      allowOnion: Boolean(message.allowOnion)
    })
  }

  const origin = await resolveContinuityOrigin(message.origin)
  const [stored, pinned] = await Promise.all([
    readStoredContinuityStatus(),
    getPinnedContinuityManifest(origin)
  ])

  if (stored && stored.origin === origin) {
    const failoverOrigins = resolveFailoverOrigins(pinned?.manifest, {
      allowOnion: Boolean(message.allowOnion)
    })
    return {
      ...stored,
      failoverOrigins: stored.failoverOrigins?.length ? stored.failoverOrigins : failoverOrigins
    }
  }

  return summarizeContinuityStatus(null, pinned)
}

async function handleContinuityCheckFailover(message = {}) {
  return refreshContinuityManifest({
    origin: message.origin,
    allowOnion: Boolean(message.allowOnion),
    trustedEd25519Keys: message.trustedEd25519Keys,
    trustedPqKeys: message.trustedPqKeys,
    allowLocal: message.allowLocal
  })
}

async function handleContinuityVerifyInvariants(message = {}) {
  const verifyOpts = {
    ...(Array.isArray(message.trustedAttestationKeys)
      ? { trustedAttestationKeys: message.trustedAttestationKeys }
      : {}),
    ...(message.verifiedHardwareAttestation === true
      ? { verifiedHardwareAttestation: true }
      : {}),
    ...(message.sevSnpVerified === true ? { sevSnpVerified: true } : {}),
    ...(message.measuredBootUkiVerified === true ? { measuredBootUkiVerified: true } : {})
  }
  if (message.invariants && typeof message.invariants === "object") {
    return {
      verification: verifyRuntimeInvariants(
        message.invariants,
        message.site || message.attestation || null,
        verifyOpts
      )
    }
  }
  const origin = await resolveContinuityOrigin(message.origin)
  const runtimeInvariants = await fetchAndVerifyEdgeRuntimeInvariants(origin, verifyOpts)
  return { origin, runtimeInvariants }
}
