import {
  createEngramSource,
  deleteEntry,
  listAllEntries,
  listEngramProjects,
  logoutWithAccount
} from "./lib/api.js"
import { cachedVault, clearVaultCache, offlineError, setCachedPasskeyCount, syncVault } from "./lib/cache.js"
import { openPasskeys } from "./lib/passkey_flow.js"
import {
  base64ToBytes,
  clearAccountKeyCache,
  createPassphrase,
  createPassword,
  DEFAULT_PASSPHRASE_OPTIONS,
  DEFAULT_PASSWORD_OPTIONS,
  deriveFeatureKey,
  importFeatureKey,
  resolveFeatureKey
} from "./lib/crypto.js"
import { entryAllowedForPage } from "./lib/entry_match.js"
import { breachCount, passwordStrength, reusedGroups } from "./lib/health.js"
import { icon, NERVE_MARK } from "./lib/icons.js"
import { engramErrorMessage, prepareEncryptedEngramSource } from "./lib/engram_capture.js"
import { runtimeMessage } from "./lib/runtime.js"
import {
  getClipboardClearSeconds,
  getGeneratorOptions,
  getNeverSaveHosts,
  getPasskeysEnabled,
  getSettings,
  getVaultTimeout,
  recordEntryUsed,
  removeNeverSaveHost,
  saveSettings,
  setClipboardClearSeconds,
  setGeneratorOptions,
  setMonarchSessionUsername,
  setPasskeysEnabled,
  setVaultTimeout,
  VAULT_TIMEOUTS
} from "./lib/storage.js"
import { applyTheme } from "./lib/theme.js"
import { isValidTotp, parseTotp, totpCode } from "./lib/totp.js"
import { safeHost, webHost } from "./lib/url.js"
import {
  describeItem,
  extrasFromForm,
  folders as folderNames,
  formFromItem,
  IDENTITY_FIELDS,
  itemSubtitle,
  metadataFromForm,
  searchText,
  TYPE_INFO as ITEM_INFO
} from "./lib/item.js"
import {
  decryptMonarchIdentity,
  deriveEngramKey,
  ITEM_TYPES,
  loadItem,
  MATCH_MODES,
  normalizeUserId,
  openEngramProject,
  openMetadata,
  openSecrets,
  resolveUserId,
  sanitizeDisplayUsername,
  saveItem
} from "./lib/vault.js"
import { WORDS } from "./lib/wordlist.js"

const FEATURE = "nerve"
const ARM_TIMEOUT_MS = 4000
const TOAST_MS = 2200
const MESSAGE_TYPES = {
  GET_VAULT_KEY: "nerve:get-vault-key",
  UNLOCK_VAULT: "nerve:unlock-vault",
  LOCK_VAULT: "nerve:lock-vault",
  PIN_STATUS: "nerve:pin-status",
  PIN_SET: "nerve:pin-set",
  PIN_UNLOCK: "nerve:pin-unlock",
  SIGN_IN: "nerve:sign-in",
  PIN_CLEAR: "nerve:pin-clear",
  CLIPBOARD_CLEAR: "clipboard:schedule-clear",
  FILL_ITEM: "nerve:fill-item",
  CONTINUITY_STATUS: "continuity:status",
  CONTINUITY_CHECK_FAILOVER: "continuity:check-failover"
}
const TABS = [
  { id: "vault", label: "Vault", icon: "vault" },
  { id: "generator", label: "Generator", icon: "generator" },
  { id: "capture", label: "Capture", icon: "capture" },
  { id: "settings", label: "Settings", icon: "settings" }
]
const TYPE_ICONS = { login: "key", card: "card", identity: "identity", note: "note" }
const TYPE_INFO = Object.fromEntries(
  Object.entries(ITEM_INFO).map(([type, info]) => [type, { ...info, icon: TYPE_ICONS[type] }])
)
const CLIPBOARD_OPTIONS = [
  [0, "Never"],
  [10, "10 seconds"],
  [20, "20 seconds"],
  [30, "30 seconds"],
  [60, "1 minute"],
  [120, "2 minutes"],
  [300, "5 minutes"]
]

const state = {
  // loading | disconnected | unconfigured | encryption_disabled | locked | ready | error
  status: "loading",
  error: "",
  settings: { serverUrl: "", apiToken: "", theme: null },
  currentTab: null,
  windowed: false,
  entries: [],
  key: null,
  tab: "vault",
  // null or { type: "detail" | "edit" | "history" | "health" | "never-save" | "pin", ... }
  page: null,
  query: "",
  filter: "all",
  detail: null,
  draft: null,
  reveal: false,
  usePassword: false,
  armed: "",
  busy: false,
  generator: { mode: "password", ...DEFAULT_PASSWORD_OPTIONS, length: 20, ...DEFAULT_PASSPHRASE_OPTIONS },
  generated: "",
  health: null,
  prefs: { vaultTimeout: "15", passkeysEnabled: true, clipboardSeconds: 30, neverSave: [], pin: false },
  favicons: false,
  offline: false,
  syncedAt: 0,
  continuity: null,
  clip: {
    mode: "article",
    title: "",
    tags: "",
    projectId: "",
    projects: [],
    projectsLoaded: false
  }
}

const app = document.querySelector("#app")
const toast = document.querySelector("#toast")
const continuityBanner = document.querySelector("#continuityBanner")
let armTimer = null
let toastTimer = null
let totpTimer = null

document.addEventListener("DOMContentLoaded", init)

async function init() {
  state.windowed = Boolean(targetTabId())
  document.documentElement.classList.toggle("windowed", state.windowed)
  state.favicons = (chrome.runtime.getManifest?.().permissions || []).includes("favicon")
  bindEvents()

  const [settings, currentTab, generatorOptions] = await Promise.all([
    getSettings(),
    getActiveTab(),
    getGeneratorOptions()
  ])

  state.settings = settings
  state.currentTab = currentTab
  state.generator = { ...state.generator, ...generatorOptions }
  state.generated = generate()
  applyTheme(state.settings)
  render()

  await Promise.all([loadPrefs(), refresh()])
}

async function loadPrefs() {
  const prevPinReady = Boolean(state.prefs.pinReady)
  const [vaultTimeout, passkeysEnabled, clipboardSeconds, neverSave, pin, continuity] = await Promise.all([
    getVaultTimeout(),
    getPasskeysEnabled(),
    getClipboardClearSeconds(),
    getNeverSaveHosts(),
    runtimeMessage({ type: MESSAGE_TYPES.PIN_STATUS }).catch(() => ({})),
    runtimeMessage({ type: MESSAGE_TYPES.CONTINUITY_STATUS }).catch(() => null)
  ])

  state.prefs = {
    vaultTimeout,
    passkeysEnabled,
    clipboardSeconds,
    neverSave,
    pin: Boolean(pin.enabled),
    pinReady: Boolean(pin.enabled && pin.available)
  }
  if (continuity && typeof continuity === "object" && continuity.status) {
    state.continuity = continuity
  }
  renderContinuityBanner()
  if (state.status === "locked") {
    const unlockInput = app.querySelector("#unlockPassword, #unlockPin")
    const hasUnlockInput = Boolean(unlockInput && (unlockInput.value || document.activeElement === unlockInput))
    if (!hasUnlockInput || (prevPinReady !== state.prefs.pinReady && !unlockInput?.value)) {
      render()
    }
  } else if (state.status === "ready" && state.tab === "settings" && !state.page) {
    render()
  }
}

// ---- Data ----------------------------------------------------------------

// Draws from the local copy first, so the popup opens at once, then syncs
// and draws again. Without a connection the local copy stays, marked offline.
async function refresh({ sync = true } = {}) {
  if (!isConfigured()) {
    setStatus("disconnected")
    return
  }

  const cache = await cachedVault(state.settings).catch(() => null)
  if (cache && (state.status === "loading" || state.status === "locked")) {
    await applyListing(cache.data, cache.syncedAt, true)
  }
  if (!sync && cache) return

  try {
    const fresh = await syncVault(state.settings)
    state.offline = false
    await applyListing(fresh.data, fresh.syncedAt, false)
  } catch (error) {
    if (cache && offlineError(error)) {
      state.offline = true
      await applyListing(cache.data, cache.syncedAt, false)
      return
    }

    // The token was rejected: back to the sign-in form.
    if (error.status === 401) {
      clearAccountKeyCache()
      await runtimeMessage({ type: MESSAGE_TYPES.LOCK_VAULT }).catch(() => {})
      await runtimeMessage({ type: MESSAGE_TYPES.PIN_CLEAR }).catch(() => {})
      await clearVaultCache().catch(() => {})
      state.key = null
      state.entries = []
      state.detail = null
      state.page = null
      state.prefs.pin = false
      state.prefs.pinReady = false
      state.settings = {
        serverUrl: state.settings.serverUrl,
        apiToken: "",
        theme: null,
        userId: null,
        username: null,
        monarchMode: false
      }
      await saveSettings(state.settings)
      applyTheme(state.settings)
      setStatus("disconnected")
      return
    }

    state.error = error.message
    setStatus("error")
  }
}

async function applyListing(data, syncedAt, preview) {
  state.syncedAt = syncedAt
  const uid = normalizeUserId(data.user_id ?? state.settings.userId)

  if (!preview) {
    state.settings = {
      ...state.settings,
      theme: data.theme || state.settings.theme || null,
      ...(uid ? { userId: uid } : {})
    }
    await saveSettings(state.settings)
    applyTheme(state.settings)
  }

  if (!data.master_configured) return setStatus("unconfigured")
  if (data.encryption_enabled === false) return setStatus("encryption_disabled")

  const vaultKeyRes = await runtimeMessage({ type: MESSAGE_TYPES.GET_VAULT_KEY })
  const vaultKey = vaultKeyRes.mdk || ""
  const keyScope = vaultKeyRes.keyScope === "nerve" ? "nerve" : "mdk"

  if (!vaultKey) {
    state.key = null
    if (state.status !== "locked" || preview) {
      setStatus("locked")
    }
    return
  }

  const keyBytes = base64ToBytes(vaultKey)
  try {
    state.key = await resolveFeatureKey(keyBytes, FEATURE, keyScope)
    const encIdentity = data.encrypted_identity || data.user?.encrypted_identity || null
    if (!preview && encIdentity && keyScope === "mdk") {
      const decrypted = await decryptMonarchIdentity(keyBytes, encIdentity)
      if (decrypted) {
        const resolved = decrypted.username || "Monarch"
        await saveSettings({ ...state.settings, monarchMode: true, username: "Monarch" }).catch(
          () => {}
        )
        if (resolved !== "Monarch") {
          await setMonarchSessionUsername(resolved).catch(() => {})
        }
        state.settings = { ...state.settings, monarchMode: true, username: resolved }
        applyTheme(state.settings)
      }
    }
  } finally {
    keyBytes.fill(0)
  }

  const finalUid = uid || (await resolveUserId(state.settings))
  state.entries = await Promise.all(
    (data.entries || []).map((entry) =>
      openMetadata(entry, state.key, finalUid).catch(() => ({
        ...entry,
        metadataVerified: false,
        website: "",
        uris: [],
        meta: {},
        ...describeItem({ title: entry?.title || "Encrypted entry" })
      }))
    )
  )
  void Promise.all(
    state.entries.map(async (entry) => {
      if (entry?.meta && entry.meta.has_passkey === false) return 0
      if (entry?.meta && entry.meta.has_passkey === true) return 1
      if (!entry?.encrypted_passkeys) return 0
      const records = await openPasskeys(entry, state.key, { userId: finalUid })
      return records.length
    })
  )
    .then((counts) => setCachedPasskeyCount(state.settings, counts.reduce((sum, n) => sum + n, 0)))
    .catch(() => {})
  if (state.status === "ready" && !preview) {
    if (!state.page && state.tab === "vault") {
      const list = app.querySelector("#vaultList")
      if (list) {
        list.innerHTML = vaultList()
        return
      }
      render()
    }
    return
  }
  setStatus("ready")
}

function setStatus(status) {
  state.status = status
  render()
}

// ---- Rendering -------------------------------------------------------------

function render() {
  clearInterval(totpTimer)

  if (state.status !== "ready") {
    app.innerHTML = gateView()
  } else if (state.page) {
    app.innerHTML = pageView()
  } else {
    app.innerHTML = `${topbar()}<main class="view" id="view">${tabView()}</main>${navBar()}`
  }

  toast.classList.toggle("no-nav", !hasNav())
  renderContinuityBanner()
  app.querySelector("[data-autofocus]")?.focus()
  startTotpTicker()
}

function continuityStatusBadgeLabel() {
  const c = state.continuity
  if (!c || !c.status) return "Not checked"
  if (c.failoverActive) {
    const fallbackCount = Array.isArray(c.failoverOrigins) ? c.failoverOrigins.length : 0
    return fallbackCount > 0 ? `Failover (${fallbackCount})` : "Failover alert"
  }
  if (c.status === "verified" || c.status === "pinned") {
    const seq = Number.isInteger(c.sequence) ? `#${c.sequence}` : ""
    const alg = c.pqVerified ? "PQ" : "Ed25519"
    const invStatus = c.runtimeInvariantsStatus || c.runtimeInvariants?.status || null
    const invLabel =
      invStatus === "failed"
        ? "Invariants failed"
        : invStatus === "verified"
          ? "Invariants verified"
          : invStatus === "unauthenticated_digest"
            ? "Invariants unverified"
            : ""
    return [seq, alg, invLabel].filter(Boolean).join(" · ")
  }
  return "Unverified"
}

function renderContinuityBanner() {
  if (!continuityBanner) return
  const c = state.continuity
  if (!c?.failoverActive) {
    continuityBanner.classList.add("hidden")
    continuityBanner.innerHTML = ""
    return
  }

  const recommended = c.failoverBanner?.recommendedOrigin || c.failoverOrigins?.[0]?.origin || ""
  const summary = c.failoverBanner?.message || c.error || "Primary origin failed Continuity Manifest verification."
  continuityBanner.classList.remove("hidden")
  continuityBanner.innerHTML = `
    <div class="continuity-banner-body">
      <strong>Continuity failover</strong>
      <span>${escapeHtml(summary)}</span>
    </div>
    <div class="continuity-banner-actions">
      ${
        recommended
          ? `<button class="text-button" data-action="open-continuity-failover" data-url="${escapeAttribute(recommended)}">Open mirror</button>`
          : ""
      }
      <button class="text-button" data-action="check-continuity">Recheck</button>
    </div>`
}

function pageView() {
  switch (state.page.type) {
    case "detail":
      return detailView()
    case "edit":
      return editView()
    case "history":
      return historyView()
    case "health":
      return healthView()
    case "never-save":
      return neverSaveView()
    case "pin":
      return pinView()
    default:
      return ""
  }
}

function hasNav() {
  return state.status === "ready" && !state.page
}

function gateView() {
  const host = webHost(state.settings.serverUrl) || safeHost(state.settings.serverUrl)

  switch (state.status) {
    case "loading":
      return gate("Nerve", "Loading your vault…", "")

    case "disconnected":
      if (state.signIn?.needsLegacyConfirm) return signInLegacyConfirmGate()
      return state.signIn?.needsCode ? signInCodeGate() : signInGate(host)

    case "unconfigured":
      return gate(
        "Turn on encryption",
        "Nerve keeps passwords encrypted with your account password. Set that up on Elektrine, then come back.",
        `<button class="button block" data-action="open-encryption" data-autofocus>Set up on Elektrine ${icon("external")}</button>
         <button class="button secondary block" data-action="retry">I've set it up</button>`
      )

    case "encryption_disabled":
      return gate(
        "Encryption is off",
        "Turn on account encryption in your Elektrine settings to use Nerve.",
        `<button class="button block" data-action="open-encryption" data-autofocus>Open Elektrine ${icon("external")}</button>
         <button class="button secondary block" data-action="retry">Try again</button>`
      )

    case "error":
      return gate(
        "Can't reach Elektrine",
        escapeHtml(state.error || "Something went wrong."),
        `<button class="button block" data-action="retry" data-autofocus>Try again</button>
         <button class="button secondary block" data-action="open-options">Connection settings</button>`
      )

    case "locked":
      return state.prefs.pinReady && !state.usePassword ? pinGate(host) : passwordGate(host)

    default:
      return ""
  }
}

function signInGate(host) {
  const inlineError = state.signIn?.error
    ? `<p class="feedback error" role="alert">${escapeHtml(state.signIn.error)}</p>`
    : ""
  return gate(
    "Sign in to Elektrine",
    escapeHtml(host || ""),
    `<form data-form="sign-in">
       ${inlineError}
       <div class="field">
         <label for="signInUsername">Username or Monarch address</label>
         <input id="signInUsername" name="username" autocomplete="username" required
           placeholder="username or name@monarch-domain"
           aria-describedby="signInUsernameHelp"
           value="${escapeHtml(state.signIn?.username || "")}" data-autofocus />
         <p class="help" id="signInUsernameHelp">Monarch accounts: enter your username, or full name@domain if needed.</p>
       </div>
       <div class="field">
         <label for="signInPassword">Account password</label>
         <div class="input-group">
           <input id="signInPassword" name="password" type="${state.reveal ? "text" : "password"}"
             autocomplete="current-password" required />
           ${revealButton()}
         </div>
       </div>
       <button class="button block" type="submit" ${state.busy ? "disabled" : ""}>
         ${state.busy ? "Signing in…" : "Sign in"}
       </button>
     </form>
     <button class="button secondary block" type="button" data-action="sign-in-passkey" ${state.busy ? "disabled" : ""}>
       ${icon("key")} Sign in with passkey on website
     </button>
     <div class="gate-foot">
       <button class="text-button" data-action="open-options">Settings</button>
     </div>`
  )
}

function signInCodeGate() {
  const inlineError = state.signIn?.error
    ? `<p class="feedback error" role="alert">${escapeHtml(state.signIn.error)}</p>`
    : ""
  return gate(
    "Two-factor code",
    "",
    `<form data-form="sign-in-code">
       ${inlineError}
       <div class="field">
         <label for="signInCode">Code</label>
         <input id="signInCode" name="code" inputmode="numeric" autocomplete="one-time-code" required data-autofocus />
       </div>
       <button class="button block" type="submit" ${state.busy ? "disabled" : ""}>
         ${state.busy ? "Signing in…" : "Sign in"}
       </button>
     </form>
     <div class="gate-foot">
       <button class="text-button" data-action="sign-in-back">Back</button>
     </div>`
  )
}

function signInLegacyConfirmGate() {
  const warning =
    state.signIn?.warning ||
    "The server says this account is a legacy pre-SRP account and wants to migrate your sign-in. Never continue if you created this account with Zero-Knowledge encryption."
  return gate(
    "Legacy account warning",
    escapeHtml(warning),
    `<div class="actions">
       <button class="button secondary block" type="button" data-action="sign-in-back" data-autofocus>Cancel</button>
       <button class="button danger block" type="button" data-action="confirm-legacy-sign-in" ${state.busy ? "disabled" : ""}>
         ${state.busy ? "Signing in…" : "Continue legacy migration"}
       </button>
     </div>`
  )
}

function passwordGate(host) {
  return gate(
    "Unlock Nerve",
    host ? `Signed in on ${escapeHtml(host)}` : "Enter your account password.",
    `<form data-form="unlock">
       <div class="field">
         <label for="unlockPassword">Account password</label>
         <div class="input-group">
           <input id="unlockPassword" name="password" type="${state.reveal ? "text" : "password"}"
             autocomplete="current-password" required data-autofocus />
           ${revealButton()}
         </div>
       </div>
       <button class="button block" type="submit" ${state.busy ? "disabled" : ""}>
         ${state.busy ? "Unlocking…" : "Unlock"}
       </button>
     </form>
     <button class="button secondary block" type="button" data-action="unlock-passkey" ${state.busy ? "disabled" : ""}>
       ${icon("key")} Unlock with passkey on website
     </button>
     <div class="gate-foot">
       ${state.prefs.pinReady ? `<button class="text-button" data-action="use-pin">Use PIN</button>` : ""}
       <button class="text-button" data-action="open-encryption">Forgot password?</button>
       <button class="text-button" data-action="open-options">Settings</button>
     </div>`
  )
}

function pinGate(host) {
  return gate(
    "Unlock Nerve",
    host ? `Signed in on ${escapeHtml(host)}` : "",
    `<form data-form="pin-unlock">
       <div class="field">
         <label for="unlockPin">PIN</label>
         <input id="unlockPin" name="pin" type="password" inputmode="numeric" autocomplete="off"
           class="mono pin-input" required data-autofocus />
       </div>
       <button class="button block" type="submit" ${state.busy ? "disabled" : ""}>
         ${state.busy ? "Unlocking…" : "Unlock"}
       </button>
     </form>
     <button class="button secondary block" type="button" data-action="unlock-passkey" ${state.busy ? "disabled" : ""}>
       ${icon("key")} Unlock with passkey on website
     </button>
     <div class="gate-foot">
       <button class="text-button" data-action="use-password">Use account password</button>
     </div>`
  )
}

function gate(title, summary, body) {
  return `
    <main class="gate">
      <div class="gate-head">
        ${NERVE_MARK}
        <h1>${escapeHtml(title)}</h1>
        ${summary ? `<p>${summary}</p>` : ""}
      </div>
      ${body}
    </main>`
}

function topbar() {
  if (state.tab === "vault") {
    return `
      <header class="topbar">
        <label class="search">
          ${icon("search")}
          <input type="search" placeholder="Search vault" value="${escapeAttribute(state.query)}"
            data-input="search" aria-label="Search vault" data-autofocus />
        </label>
        <button class="icon-button" data-action="new-entry" title="New item" aria-label="New item">${icon("plus")}</button>
      </header>
      ${offlineBar()}
      ${filterBar()}`
  }

  const title = TABS.find((tab) => tab.id === state.tab)?.label || ""
  return `<header class="topbar"><div class="brand">${NERVE_MARK}<h1>${escapeHtml(title)}</h1></div></header>`
}

function offlineBar() {
  if (!state.offline) return ""
  const time = state.syncedAt
    ? new Date(state.syncedAt).toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" })
    : ""

  return `
    <div class="offline-bar" role="status">
      <span>Offline · showing your saved copy${time ? ` from ${escapeHtml(time)}` : ""}</span>
      <button class="text-button" data-action="retry-sync">Retry</button>
    </div>`
}

function filterBar() {
  const folders = folderNames(state.entries)
  const chips = [
    ["all", "All"],
    ["favorites", "Favorites"],
    ...ITEM_TYPES.filter((type) => state.entries.some((entry) => entry.type === type)).map((type) => [
      `type:${type}`,
      TYPE_INFO[type].plural
    ]),
    ...folders.map((folder) => [`folder:${folder}`, folder])
  ]

  if (chips.length <= 3 && !folders.length && !state.entries.some((entry) => entry.favorite)) return ""

  return `
    <nav class="chips" aria-label="Filter">
      ${chips
        .map(
          ([value, label]) =>
            `<button class="chip" data-action="filter" data-filter="${escapeAttribute(value)}"
              ${state.filter === value ? 'aria-pressed="true"' : 'aria-pressed="false"'}>
              ${value.startsWith("folder:") ? icon("folder") : ""}${escapeHtml(label)}
            </button>`
        )
        .join("")}
    </nav>`
}

function navBar() {
  return `
    <nav class="nav" aria-label="Sections">
      ${TABS.map(
        (tab) => `
          <button class="nav-item" data-action="tab" data-tab="${tab.id}"
            ${state.tab === tab.id ? 'aria-current="page"' : ""}>
            ${icon(tab.icon)}<span>${tab.label}</span>
          </button>`
      ).join("")}
    </nav>`
}

function tabView() {
  switch (state.tab) {
    case "generator":
      return generatorView()
    case "capture":
      return captureView()
    case "settings":
      return settingsView()
    default:
      return `<div id="vaultList">${vaultList()}</div>`
  }
}

function filteredEntries() {
  const filter = state.filter

  return state.entries.filter((entry) => {
    if (filter === "favorites") return entry.favorite
    if (filter.startsWith("type:")) return entry.type === filter.slice(5)
    if (filter.startsWith("folder:")) return entry.folder === filter.slice(7)
    return true
  })
}

function vaultList() {
  if (!state.entries.length) {
    return `
      <div class="empty">
        ${icon("key")}
        <p><strong>Your vault is empty</strong></p>
        <p>Add an item here, sign in on a site and let Nerve save it, or import from another password manager.</p>
        <div class="actions">
          <button class="button" data-action="new-entry">${icon("plus")} New item</button>
          <button class="button secondary" data-action="open-import">Import</button>
        </div>
      </div>`
  }

  const query = state.query.trim().toLowerCase()
  const entries = filteredEntries()

  if (query) {
    const results = sortEntries(entries.filter((entry) => matchesQuery(entry, query)))

    return `
      <section class="section">
        <div class="section-head"><p class="label">Results (${results.length})</p></div>
        ${results.length ? rows(results) : `<div class="empty"><p>Nothing matches “${escapeHtml(state.query)}”.</p></div>`}
      </section>`
  }

  if (state.filter !== "all") {
    return `
      <section class="section">
        <div class="section-head"><p class="label">${escapeHtml(filterLabel())} (${entries.length})</p></div>
        ${entries.length ? rows(sortEntries(entries)) : `<div class="empty"><p>Nothing here yet.</p></div>`}
      </section>`
  }

  const host = currentHost()
  const onSite = host ? sortEntries(entries.filter((entry) => canFillEntry(entry))) : []
  const favorites = sortEntries(entries.filter((entry) => entry.favorite))
  const siteSection = host
    ? `
      <section class="section">
        <div class="section-head">
          <p class="label">On this site</p>
          <span class="host">${escapeHtml(host)}</span>
        </div>
        ${
          onSite.length
            ? rows(onSite, { fill: true })
            : `<div class="row" data-action="new-entry" role="button" tabindex="0">
                 <span class="avatar">${icon("plus")}</span>
                 <span class="row-main"><span class="row-title">Add a login for this site</span>
                 <span class="row-meta">No saved logins for ${escapeHtml(host)}</span></span>
               </div>`
        }
      </section>`
    : ""

  return `
    ${siteSection}
    ${
      favorites.length
        ? `<section class="section">
             <div class="section-head"><p class="label">Favorites</p></div>
             ${rows(favorites)}
           </section>`
        : ""
    }
    <section class="section">
      <div class="section-head"><p class="label">All items (${entries.length})</p></div>
      ${rows(sortEntries(entries))}
    </section>`
}

function filterLabel() {
  if (state.filter === "favorites") return "Favorites"
  if (state.filter.startsWith("type:")) return TYPE_INFO[state.filter.slice(5)]?.plural || ""
  if (state.filter.startsWith("folder:")) return state.filter.slice(7)
  return "All items"
}

function rows(entries, { fill = false } = {}) {
  return `<ul class="rows">${entries.map((entry) => entryRow(entry, fill)).join("")}</ul>`
}

function entryRow(entry, fill) {
  const actions = []

  if (fill) actions.push(`<button class="button" data-action="fill" data-id="${escapeHtml(entry.id)}">Fill</button>`)

  if (entry.type === "login") {
    if (entry.login_username) {
      actions.push(iconAction("copy-username", entry.id, "Copy username", "user"))
    }
    actions.push(iconAction("copy-password", entry.id, "Copy password", "key"))
  } else if (entry.type === "card") {
    actions.push(iconAction("copy-card-number", entry.id, "Copy card number", "copy"))
  } else {
    actions.push(icon("chevron", "chevron"))
  }

  return `
    <li class="row" data-action="open-entry" data-id="${escapeHtml(entry.id)}" role="button" tabindex="0">
      ${avatar(entry)}
      <span class="row-main">
        <span class="row-title">${entry.favorite ? `<span class="star" aria-label="Favorite">${icon("starFilled", "icon")}</span>` : ""}${escapeHtml(entry.title)}</span>
        <span class="row-meta">${escapeHtml(itemSubtitle(entry))}</span>
      </span>
      <span class="row-actions">${actions.join("")}</span>
    </li>`
}

function iconAction(action, id, label, name) {
  return `<button class="icon-button" data-action="${escapeHtml(action)}" data-id="${escapeHtml(id)}" title="${escapeHtml(label)}" aria-label="${escapeHtml(label)}">${icon(name)}</button>`
}

function detailView() {
  const detail = state.detail
  const entry = detail?.entry || findEntry(state.page.id)

  if (!entry) {
    return `${subbar("Item")}<main class="view"><div class="empty"><p>This item no longer exists.</p></div></main>`
  }

  const host = webHost(entry.website)
  const canFill =
    (entry.type === "login" && canFillEntry(entry)) ||
    ((entry.type === "card" || entry.type === "identity") && canFillCurrentTab())
  const deleteArmed = state.armed === `delete:${entry.id}`
  const loading = `<span class="row-meta">Decrypting…</span>`
  const sub = [TYPE_INFO[entry.type].label, entry.folder].filter(Boolean).join(" · ")

  return `
    ${subbar(
      TYPE_INFO[entry.type].label,
      `<button class="icon-button ${entry.favorite ? "starred" : ""}" data-action="toggle-favorite" data-id="${escapeHtml(entry.id)}"
         title="${entry.favorite ? "Remove from favorites" : "Add to favorites"}" aria-pressed="${entry.favorite}">${icon(entry.favorite ? "starFilled" : "star")}</button>
       <button class="icon-button" data-action="edit-entry" data-id="${escapeHtml(entry.id)}" title="Edit" aria-label="Edit">${icon("edit")}</button>`
    )}
    <main class="view">
      <div class="detail-head">
        ${avatar(entry, "large")}
        <div>
          <h2>${escapeHtml(entry.title)}</h2>
          <p>${escapeHtml(host || sub)}</p>
        </div>
      </div>
      ${detail ? detailBody(entry, detail) : `<div class="card"><div class="card-row">${loading}</div></div>`}
      <p class="meta-line">${escapeHtml(dateLine(entry))}</p>
    </main>
    <div class="action-bar">
      ${
        canFill
          ? `<button class="button" data-action="${entry.type === "login" ? "fill" : "fill-form"}" data-id="${escapeHtml(entry.id)}">${icon("fill")} Fill</button>`
          : ""
      }
      <button class="button secondary" data-action="edit-entry" data-id="${escapeHtml(entry.id)}">${icon("edit")} Edit</button>
      <button class="button danger" data-action="delete-entry" data-id="${escapeHtml(entry.id)}"
        title="Delete" aria-label="${deleteArmed ? "Confirm delete" : "Delete"}">
        ${deleteArmed ? "Delete?" : icon("trash")}
      </button>
    </div>`
}

function detailBody(entry, detail) {
  const cards = []
  const extras = detail.extras || {}

  if (entry.type === "login") {
    const strength = passwordStrength(detail.password)
    const loginRows = [
      entry.login_username &&
        fieldRow("Username", `<span>${escapeHtml(entry.login_username)}</span>`, copyButton("username", "Copy username")),
      detail.password &&
        fieldRow(
          `Password <span class="strength s${strength.score}">${strength.label}</span>`,
          secretValue(detail.password),
          `${revealButton()}${copyButton("password", "Copy password")}`
        ),
      extras.totp && totpRow(extras.totp)
    ].filter(Boolean)

    if (loginRows.length) cards.push(loginRows.join(""))

    const uris = [{ uri: entry.website, match: entry.match }, ...entry.uris].filter((item) => item.uri)
    if (uris.length) {
      cards.push(
        uris
          .map((item, index) =>
            fieldRow(
              index ? "Website" : "Website",
              `<span>${escapeHtml(item.uri)}</span>${
                item.match && item.match !== "host"
                  ? `<span class="row-meta">${escapeHtml(MATCH_MODES.find((mode) => mode.value === item.match)?.label || "")}</span>`
                  : ""
              }`,
              webHost(item.uri)
                ? `<button class="icon-button" data-action="open-url" data-url="${escapeAttribute(item.uri)}" title="Open website" aria-label="Open website">${icon("external")}</button>`
                : ""
            )
          )
          .join("")
      )
    }
  }

  if (entry.type === "card") {
    const card = extras.card || {}
    const expiry = [card.exp_month, card.exp_year].filter(Boolean).join(" / ")
    cards.push(
      [
        card.cardholder && fieldRow("Cardholder", `<span>${escapeHtml(card.cardholder)}</span>`, copyButton("card.cardholder", "Copy name")),
        card.brand && fieldRow("Brand", `<span>${escapeHtml(card.brand)}</span>`, ""),
        card.number && fieldRow("Number", secretValue(card.number, true), `${revealButton()}${copyButton("card.number", "Copy number")}`),
        expiry && fieldRow("Expires", `<span>${escapeHtml(expiry)}</span>`, copyButton("card.expiry", "Copy expiry")),
        card.code && fieldRow("Security code", secretValue(card.code), copyButton("card.code", "Copy code"))
      ]
        .filter(Boolean)
        .join("")
    )
  }

  if (entry.type === "identity") {
    const identity = extras.identity || {}
    const name = [identity.title, identity.first_name, identity.middle_name, identity.last_name].filter(Boolean).join(" ")
    const address = [identity.address1, identity.address2, [identity.city, identity.state, identity.postal_code].filter(Boolean).join(", "), identity.country]
      .filter(Boolean)
      .join("\n")
    cards.push(
      [
        name && fieldRow("Name", `<span>${escapeHtml(name)}</span>`, copyButton("identity.name", "Copy name")),
        ...["username", "company", "email", "phone"].map(
          (field) =>
            identity[field] &&
            fieldRow(
              IDENTITY_FIELDS.find(([key]) => key === field)[1],
              `<span>${escapeHtml(identity[field])}</span>`,
              copyButton(`identity.${field}`, "Copy")
            )
        ),
        address && fieldRow("Address", `<span class="notes">${escapeHtml(address)}</span>`, copyButton("identity.address", "Copy address"))
      ]
        .filter(Boolean)
        .join("")
    )
  }

  if (detail.notes) {
    cards.push(fieldRow("Notes", `<span class="notes">${escapeHtml(detail.notes)}</span>`, copyButton("notes", "Copy notes")))
  }

  if (detail.passkeys?.length) {
    cards.push(
      detail.passkeys
        .map((passkey) =>
          fieldRow("Passkey", `<span>${escapeHtml([passkey.rpId, passkey.userName || passkey.userDisplayName].filter(Boolean).join(" · "))}</span>`, "")
        )
        .join("")
    )
  }

  const history = extras.history || []
  const historyLink = history.length
    ? `<button class="card link-row" data-action="open-history" data-id="${escapeHtml(entry.id)}">
         <span>Password history</span><span class="row-meta">${history.length}</span>${icon("chevron")}
       </button>`
    : ""

  return cards.filter(Boolean).map((body) => `<div class="card">${body}</div>`).join("") + historyLink
}

function totpRow(totp) {
  const params = parseTotp(totp)
  if (!params) return fieldRow("Authenticator", `<span class="row-meta">This key isn't valid</span>`, "")

  return fieldRow(
    "Authenticator code",
    `<span class="mono totp-code" data-totp>••• •••</span>`,
    `<span class="totp-timer" data-totp-timer aria-hidden="true"></span>${copyButton("totp", "Copy code")}`
  )
}

function secretValue(value, grouped = false) {
  if (state.reveal) {
    const shown = grouped ? value.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ") : value
    return `<span class="mono">${escapeHtml(shown)}</span>`
  }

  return `<span class="mono">${grouped && value.length > 4 ? `•••• ${escapeHtml(value.slice(-4))}` : "•".repeat(Math.min(16, value.length || 12))}</span>`
}

function startTotpTicker() {
  const codeEl = app.querySelector("[data-totp]")
  const totp = state.detail?.extras?.totp
  if (!codeEl || !totp) return

  const tick = async () => {
    const result = await totpCode(totp)
    if (!result) return
    const half = Math.ceil(result.code.length / 2)
    codeEl.textContent = `${result.code.slice(0, half)} ${result.code.slice(half)}`
    const timer = app.querySelector("[data-totp-timer]")
    if (timer) {
      timer.textContent = String(result.remaining)
      timer.classList.toggle("ending", result.remaining <= 5)
    }
  }

  void tick()
  totpTimer = setInterval(tick, 1000)
}

function historyView() {
  const history = state.detail?.extras?.history || []

  return `
    ${subbar("Password history")}
    <main class="view">
      ${
        history.length
          ? `<div class="card" style="margin-top:16px">${history
              .map((item, index) =>
                fieldRow(
                  escapeHtml(formatDate(item.changed_at, true) || "Earlier"),
                  secretValue(item.password),
                  `${index === 0 ? revealButton() : ""}<button class="icon-button" data-action="copy-history" data-index="${index}" title="Copy" aria-label="Copy">${icon("copy")}</button>`
                )
              )
              .join("")}</div>`
          : `<div class="empty"><p>No earlier passwords.</p></div>`
      }
    </main>`
}

function editView() {
  const draft = state.draft
  const isNew = !state.page.id
  const folders = folderNames(state.entries)
  const typeTabs = isNew
    ? `<div class="segmented" role="radiogroup" aria-label="Type">
         ${ITEM_TYPES.map(
           (type) =>
             `<button type="button" role="radio" aria-checked="${draft.type === type}" data-action="set-type" data-type="${type}">
               ${icon(TYPE_INFO[type].icon)}<span>${TYPE_INFO[type].label === "Secure note" ? "Note" : TYPE_INFO[type].label}</span>
             </button>`
         ).join("")}
       </div>`
    : ""

  return `
    ${subbar(isNew ? "New item" : `Edit ${TYPE_INFO[draft.type].label.toLowerCase()}`)}
    <form class="view view-padded" data-form="entry" id="entryForm" novalidate>
      ${typeTabs}
      ${input("title", "Name", draft.title, { required: true, autofocus: true, maxlength: 120 })}
      ${draft.type === "login" ? loginFields(draft) : ""}
      ${draft.type === "card" ? cardFields(draft) : ""}
      ${draft.type === "identity" ? identityFields(draft) : ""}
      ${draft.passkeys.length || draft.passkeysChanged ? passkeyFields(draft) : ""}
      <div class="field">
        <label for="f-notes">Notes</label>
        <textarea id="f-notes" name="notes" class="${draft.type === "note" ? "tall" : ""}">${escapeHtml(draft.notes)}</textarea>
      </div>
      <div class="row-2">
        <div class="field">
          <label for="f-folder">Folder</label>
          <input id="f-folder" name="folder" list="folderList" maxlength="80" value="${escapeAttribute(draft.folder)}" placeholder="No folder" />
          <datalist id="folderList">${folders.map((folder) => `<option value="${escapeAttribute(folder)}"></option>`).join("")}</datalist>
        </div>
        <label class="toggle inline-toggle">
          <span>Favorite</span>
          <input type="checkbox" name="favorite" ${draft.favorite ? "checked" : ""} />
        </label>
      </div>
    </form>
    <div class="action-bar">
      <button class="button secondary" data-action="back">Cancel</button>
      <button class="button" type="submit" form="entryForm" ${state.busy ? "disabled" : ""}>
        ${state.busy ? "Saving…" : "Save"}
      </button>
    </div>`
}

function loginFields(draft) {
  const strength = draft.password ? passwordStrength(draft.password) : null

  return `
    ${input("login_username", "Username or email", draft.login_username, { autocomplete: "off", maxlength: 255 })}
    <div class="field">
      <label for="f-password">Password ${strength ? `<span class="strength s${strength.score}" data-strength>${strength.label}</span>` : `<span data-strength></span>`}</label>
      <div class="input-group">
        <input id="f-password" name="password" class="mono" maxlength="255" autocomplete="new-password"
          type="${state.reveal ? "text" : "password"}" value="${escapeAttribute(draft.password)}" data-input="password" />
        ${revealButton()}
        <button class="icon-button" type="button" data-action="generate-into-draft" title="Generate password" aria-label="Generate password">${icon("generator")}</button>
      </div>
    </div>
    ${input("totp", "Authenticator key (TOTP)", draft.totp, { autocomplete: "off", placeholder: "otpauth://… or base32 key", mono: true })}
    <div class="field">
      <span class="field-label">Websites</span>
      <div class="uri-list">
        ${[{ uri: draft.website, match: draft.match }, ...draft.uris]
          .map(
            (item, index) => `
              <div class="uri-row">
                <input name="uri.${index}" type="url" maxlength="255" placeholder="https://example.com" value="${escapeAttribute(item.uri)}" aria-label="Website ${index + 1}" />
                <select name="match.${index}" aria-label="Match rule">
                  ${MATCH_MODES.map(
                    (mode) => `<option value="${mode.value}" ${mode.value === (item.match || "host") ? "selected" : ""}>${mode.label}</option>`
                  ).join("")}
                </select>
                ${
                  index
                    ? `<button class="icon-button" type="button" data-action="remove-uri" data-index="${index}" title="Remove" aria-label="Remove website">${icon("close")}</button>`
                    : `<span class="icon-spacer"></span>`
                }
              </div>`
          )
          .join("")}
      </div>
      <button class="text-button add-link" type="button" data-action="add-uri">${icon("plus")} Add website</button>
    </div>`
}

function passkeyFields(draft) {
  return `
    <div class="field">
      <span class="field-label">Passkeys</span>
      ${
        draft.passkeys.length
          ? `<div class="option-list">${draft.passkeys
              .map(
                (passkey, index) => `
                  <div class="settings-row">
                    <span>${escapeHtml(passkey.rpId)}<span class="row-meta">${escapeHtml(passkey.userName || passkey.userDisplayName || "")}</span></span>
                    <button class="icon-button" type="button" data-action="remove-passkey" data-index="${index}" title="Remove passkey" aria-label="Remove passkey">${icon("close")}</button>
                  </div>`
              )
              .join("")}</div>`
          : `<p class="help">Removed when you save.</p>`
      }
    </div>`
}

function cardFields(draft) {
  const card = draft.card
  return `
    ${input("card.cardholder", "Cardholder name", card.cardholder, { autocomplete: "off" })}
    ${input("card.number", "Number", card.number, { autocomplete: "off", mono: true, inputmode: "numeric" })}
    <div class="row-3">
      ${input("card.brand", "Brand", card.brand, { placeholder: "Visa" })}
      ${input("card.exp_month", "Month", card.exp_month, { placeholder: "MM", inputmode: "numeric", maxlength: 2 })}
      ${input("card.exp_year", "Year", card.exp_year, { placeholder: "YYYY", inputmode: "numeric", maxlength: 4 })}
    </div>
    ${input("card.code", "Security code", card.code, { autocomplete: "off", mono: true, inputmode: "numeric", maxlength: 8 })}`
}

function identityFields(draft) {
  const identity = draft.identity
  return `<div class="row-2 wrap">${IDENTITY_FIELDS.map(([key, label]) =>
    input(`identity.${key}`, label, identity[key], { autocomplete: "off" })
  ).join("")}</div>`
}

function input(name, label, value, options = {}) {
  const id = `f-${name.replace(/\W/g, "-")}`
  return `
    <div class="field">
      <label for="${id}">${escapeHtml(label)}</label>
      <input id="${id}" name="${name}" value="${escapeAttribute(value || "")}"
        ${options.required ? "required" : ""} ${options.autofocus ? "data-autofocus" : ""}
        ${options.maxlength ? `maxlength="${options.maxlength}"` : ""}
        ${options.placeholder ? `placeholder="${escapeAttribute(options.placeholder)}"` : ""}
        ${options.autocomplete ? `autocomplete="${options.autocomplete}"` : ""}
        ${options.inputmode ? `inputmode="${options.inputmode}"` : ""}
        ${options.mono ? 'class="mono"' : ""} />
    </div>`
}

function generatorView() {
  const options = state.generator
  const passphrase = options.mode === "passphrase"
  const checked = ["uppercase", "lowercase", "digits", "symbols"].filter((name) => options[name])
  const toggle = (name, label, lockLast = true) => `
    <label class="toggle">
      <span>${label}</span>
      <input type="checkbox" data-change="generator" name="${name}" ${options[name] ? "checked" : ""}
        ${lockLast && checked.length === 1 && options[name] ? "disabled" : ""} />
    </label>`
  const strength = passwordStrength(state.generated)

  return `
    <div class="view-padded">
      <div class="segmented" role="radiogroup" aria-label="Kind">
        <button type="button" role="radio" aria-checked="${!passphrase}" data-action="generator-mode" data-mode="password">Password</button>
        <button type="button" role="radio" aria-checked="${passphrase}" data-action="generator-mode" data-mode="passphrase">Passphrase</button>
      </div>

      <div class="generated">
        <output aria-label="Generated password">${colorizePassword(state.generated)}</output>
        <button class="icon-button" data-action="regenerate" title="Generate another" aria-label="Generate another">${icon("generator")}</button>
        <button class="icon-button" data-action="copy-generated" title="Copy" aria-label="Copy">${icon("copy")}</button>
      </div>
      <p class="help">Strength: <span class="strength s${strength.score}" data-generated-strength>${strength.label}</span></p>

      ${
        passphrase
          ? `<div class="field">
               <span class="field-label">Words</span>
               <div class="range-row">
                 <input type="range" min="3" max="12" value="${options.words}" data-input="words" aria-label="Words" />
                 <output id="rangeValue">${options.words}</output>
               </div>
             </div>
             <div class="option-list">
               <div class="settings-row">
                 <label for="separator">Separator</label>
                 <input id="separator" class="mini-input mono" maxlength="3" value="${escapeAttribute(options.separator)}" data-input="separator" />
               </div>
               ${toggle("capitalize", "Capitalize words", false)}
               ${toggle("includeNumber", "Include a number", false)}
             </div>`
          : `<div class="field">
               <span class="field-label">Length</span>
               <div class="range-row">
                 <input type="range" min="8" max="64" value="${options.length}" data-input="length" aria-label="Length" />
                 <output id="rangeValue">${options.length}</output>
               </div>
             </div>
             <div class="option-list">
               ${toggle("uppercase", "Uppercase A-Z")}
               ${toggle("lowercase", "Lowercase a-z")}
               ${toggle("digits", "Numbers 0-9")}
               ${toggle("symbols", "Symbols !@#$%")}
               ${toggle("avoidAmbiguous", "Avoid look-alikes (I, l, 1, O, 0)", false)}
             </div>`
      }

      <button class="button secondary block" data-action="use-generated">${icon("plus")} Save in a new login</button>
    </div>`
}

function captureView() {
  const tab = state.currentTab
  const capturable = capturableTab(tab)
  if (capturable && !state.clip.projectsLoaded) {
    void loadClipProjects()
  }
  const clipTitle = state.clip.title || tab?.title || webHost(tab?.url || "") || ""

  return `
    <div class="view-padded">
      <p class="help">Clip this page as encrypted Markdown into Engram. Decryption happens only on your devices.</p>
      ${
        capturable
          ? `<div class="capture-card">
               <strong>${escapeHtml(tab.title || webHost(tab.url))}</strong>
               <span>${escapeHtml(tab.url)}</span>
             </div>
             <div class="field-group" style="margin:10px 0;display:flex;flex-direction:column;gap:8px;">
               <label class="label" for="clipMode">Clip mode</label>
               <select id="clipMode" data-clip-field="mode">
                 <option value="article" ${state.clip.mode === "article" ? "selected" : ""}>Article (Readability Markdown)</option>
                 <option value="selection" ${state.clip.mode === "selection" ? "selected" : ""}>Selected text</option>
                 <option value="bookmark" ${state.clip.mode === "bookmark" ? "selected" : ""}>Bookmark link only</option>
               </select>
               <label class="label" for="clipTitle">Title</label>
               <input id="clipTitle" type="text" value="${escapeHtml(clipTitle)}" data-clip-field="title" placeholder="Note title" />
               <label class="label" for="clipProject">Project</label>
               <select id="clipProject" data-clip-field="projectId">
                 <option value="">Inbox</option>
                 ${state.clip.projects
                   .map(
                     (p) =>
                       `<option value="${escapeHtml(String(p.id))}" ${String(state.clip.projectId) === String(p.id) ? "selected" : ""}>${escapeHtml(p.name)}</option>`
                   )
                   .join("")}
               </select>
               <label class="label" for="clipTags">Tags (comma-separated)</label>
               <input id="clipTags" type="text" value="${escapeHtml(state.clip.tags)}" data-clip-field="tags" placeholder="reading, research" />
             </div>`
          : `<div class="capture-card"><strong>Nothing to capture</strong><span>Open a web page first.</span></div>`
      }
      <button class="button block" data-action="capture" ${!capturable || state.busy ? "disabled" : ""}>
        ${icon("capture")} ${state.busy ? "Encrypting & saving…" : "Encrypt & Capture to Engram"}
      </button>
    </div>`
}

function updateClipProjectOptions(projects) {
  const select = app.querySelector("#clipProject")
  if (!select) return
  const currentValue = select.value || String(state.clip.projectId || "")
  const makeOption = (label, value) => {
    if (typeof Option === "function") return new Option(label, value)
    const option = document.createElement("option")
    option.textContent = label
    option.value = value
    return option
  }
  const options = [makeOption("Inbox", "")]
  for (const project of projects) {
    options.push(makeOption(project.name, String(project.id)))
  }
  const wasDisabled = select.disabled
  select.replaceChildren(...options)
  const hasMatch = options.some((option) => option.value === currentValue)
  select.value = hasMatch ? currentValue : ""
  state.clip.projectId = select.value
  select.disabled = wasDisabled
}

async function resolvePopupEngramKey(vaultKeyRes) {
  const vaultKey = vaultKeyRes?.mdk || ""
  const keyScope = vaultKeyRes?.keyScope === "nerve" ? "nerve" : "mdk"
  if (!vaultKey) return null

  if (keyScope === "mdk") {
    const mdkBytes = base64ToBytes(vaultKey)
    try {
      return await deriveEngramKey(mdkBytes)
    } finally {
      mdkBytes.fill(0)
    }
  }

  if (typeof vaultKeyRes?.engramKey === "string" && vaultKeyRes.engramKey.trim() !== "") {
    const engramBytes = base64ToBytes(vaultKeyRes.engramKey.trim())
    try {
      return await importFeatureKey(engramBytes)
    } finally {
      engramBytes.fill(0)
    }
  }

  return null
}

async function loadClipProjects() {
  state.clip.projectsLoaded = true
  try {
    const vaultKeyRes = await runtimeMessage({ type: MESSAGE_TYPES.GET_VAULT_KEY })
    const data = await listEngramProjects(state.settings)
    const raw = Array.isArray(data?.projects) ? data.projects : Array.isArray(data) ? data : []
    const engramKey = await resolvePopupEngramKey(vaultKeyRes)
    const uid = await resolveUserId(state.settings)
    const resolved = await Promise.all(
      raw.map(async (p) => {
        let name = p.name || "Project"
        if (p.encrypted_envelope && engramKey) {
          const opened = await openEngramProject(engramKey, p.encrypted_envelope, {
            userId: uid,
            projectId: p.public_id ?? p.id
          }).catch(() => null)
          if (opened?.name) name = opened.name
        }
        return { id: p.id, name }
      })
    )
    state.clip.projects = resolved
    if (state.status === "ready" && !state.page && state.tab === "capture") {
      updateClipProjectOptions(resolved)
    }
  } catch (_err) {
    // Keep Inbox-only fallback if projects endpoint is unavailable
  }
}

function settingsView() {
  const host = webHost(state.settings.serverUrl) || safeHost(state.settings.serverUrl) || "Not set"
  const accountLabel = sanitizeDisplayUsername(state.settings.username)
  const version = chrome.runtime.getManifest?.().version || ""
  const shortcut = navigator.platform?.toLowerCase().includes("mac") ? "⌘⇧L" : "Ctrl+Shift+L"

  return `
    <div class="view-padded">
      <section class="settings-group">
        <p class="label">Account</p>
        <div class="option-list">
          ${accountLabel ? `<div class="settings-row"><span>Signed in as</span><span class="value">${escapeHtml(accountLabel)}</span></div>` : ""}
          <div class="settings-row"><span>Server</span><span class="value">${escapeHtml(host)}</span></div>
          <button class="settings-row" data-action="open-options"><span>Connection settings</span>${icon("external")}</button>
        </div>
      </section>

      <section class="settings-group">
        <p class="label">Security</p>
        <div class="option-list">
          <div class="settings-row">
            <label for="vaultTimeout">Lock after</label>
            <select id="vaultTimeout" data-change="vault-timeout">
              ${VAULT_TIMEOUTS.map(
                ({ value, label }) =>
                  `<option value="${value}" ${value === state.prefs.vaultTimeout ? "selected" : ""}>${escapeHtml(label)}</option>`
              ).join("")}
            </select>
          </div>
          <button class="settings-row" data-action="open-pin">
            <span>Unlock with PIN</span><span class="value">${state.prefs.pin ? "On" : "Off"}</span>
          </button>
          <div class="settings-row">
            <label for="clipboardClear">Clear clipboard</label>
            <select id="clipboardClear" data-change="clipboard">
              ${CLIPBOARD_OPTIONS.map(
                ([value, label]) =>
                  `<option value="${value}" ${value === Number(state.prefs.clipboardSeconds) ? "selected" : ""}>${label}</option>`
              ).join("")}
            </select>
          </div>
          <button class="settings-row" data-action="check-continuity">
            <span>Continuity manifest</span>
            <span class="value${state.continuity?.failoverActive ? " continuity-alert" : ""}">${escapeHtml(continuityStatusBadgeLabel())}</span>
          </button>
          <button class="settings-row" data-action="lock"><span>Lock now</span>${icon("lock")}</button>
        </div>
      </section>

      <section class="settings-group">
        <p class="label">Autofill</p>
        <div class="option-list">
          <label class="toggle settings-row">
            <span>Save and use passkeys</span>
            <input type="checkbox" data-change="passkeys" ${state.prefs.passkeysEnabled ? "checked" : ""} />
          </label>
          <button class="settings-row" data-action="open-never-save">
            <span>Never-save sites</span><span class="value">${state.prefs.neverSave.length || "None"}</span>
          </button>
          <div class="settings-row"><span>Autofill shortcut</span><span class="value mono">${shortcut}</span></div>
        </div>
      </section>

      <section class="settings-group">
        <p class="label">Vault</p>
        <div class="option-list">
          <button class="settings-row" data-action="open-health"><span>Password health</span>${icon("chevron")}</button>
          <button class="settings-row" data-action="open-import"><span>Import and export</span>${icon("external")}</button>
        </div>
      </section>

      <section class="settings-group">
        <p class="label">Appearance</p>
        <div class="option-list">
          <div class="settings-row"><span>Theme</span><span class="value">Matches your Elektrine theme</span></div>
        </div>
      </section>

      <section class="settings-group">
        <div class="option-list">
          <button class="settings-row danger" data-action="sign-out"><span>Sign out</span></button>
        </div>
      </section>

      <p class="meta-line">Elektrine Nerve ${escapeHtml(version)}</p>
    </div>`
}

function healthView() {
  const health = state.health

  if (!health || health.loading) {
    return `${subbar("Password health")}<main class="view"><div class="empty"><p>Checking ${state.entries.length} items…</p></div></main>`
  }

  const weak = health.items.filter((item) => item.strength.score <= 1)
  const reused = new Set(health.reused.flat())
  const exposed = health.items.filter((item) => item.breaches > 0)
  const list = (items, note) =>
    items.length
      ? `<ul class="rows">${items.map((item) => healthRow(item, note(item))).join("")}</ul>`
      : `<p class="help pad">None. Nice.</p>`

  return `
    ${subbar("Password health")}
    <main class="view">
      <div class="stats">
        <div class="stat ${weak.length ? "bad" : ""}"><strong>${weak.length}</strong><span>Weak</span></div>
        <div class="stat ${reused.size ? "bad" : ""}"><strong>${reused.size}</strong><span>Reused</span></div>
        <div class="stat ${exposed.length ? "bad" : ""}"><strong>${health.breachChecked ? exposed.length : "-"}</strong><span>Exposed</span></div>
      </div>

      <section class="section">
        <div class="section-head"><p class="label">Exposed in breaches</p></div>
        ${
          health.breachChecked
            ? list(exposed, (item) => `Seen ${item.breaches.toLocaleString()} times in breaches`)
            : `<div class="pad">
                 <p class="help">Checks each password against Have I Been Pwned. Only the first 5 characters of each password's SHA-1 hash are sent, never the password.</p>
                 <button class="button secondary block" data-action="check-breaches" ${health.checking ? "disabled" : ""}>
                   ${health.checking ? `Checking ${health.checked || 0} of ${health.items.length}…` : "Check for breaches"}
                 </button>
               </div>`
        }
      </section>

      <section class="section">
        <div class="section-head"><p class="label">Reused</p></div>
        ${list(health.items.filter((item) => reused.has(item.entry.id)), (item) => {
          const group = health.reused.find((ids) => ids.includes(item.entry.id))
          return `Same password as ${group.length - 1} other${group.length > 2 ? "s" : ""}`
        })}
      </section>

      <section class="section">
        <div class="section-head"><p class="label">Weak</p></div>
        ${list(weak, (item) => item.strength.label)}
      </section>
    </main>`
}

function healthRow(item, note) {
  return `
    <li class="row" data-action="open-entry" data-id="${escapeHtml(item.entry.id)}" role="button" tabindex="0">
      ${avatar(item.entry)}
      <span class="row-main">
        <span class="row-title">${escapeHtml(item.entry.title)}</span>
        <span class="row-meta">${escapeHtml(note)}</span>
      </span>
      ${icon("chevron", "icon chevron")}
    </li>`
}

function neverSaveView() {
  const hosts = state.prefs.neverSave

  return `
    ${subbar("Never-save sites")}
    <main class="view view-padded">
      <p class="help">Nerve won't offer to save logins on these sites. Choose “Never for this site” on the save prompt to add one.</p>
      ${
        hosts.length
          ? `<div class="option-list">${hosts
              .map(
                (host) => `
                  <div class="settings-row">
                    <span>${escapeHtml(host)}</span>
                    <button class="icon-button" data-action="remove-never-save" data-host="${escapeAttribute(host)}" title="Remove" aria-label="Remove ${escapeAttribute(host)}">${icon("close")}</button>
                  </div>`
              )
              .join("")}</div>`
          : `<div class="empty"><p>No sites yet.</p></div>`
      }
    </main>`
}

function pinView() {
  return `
    ${subbar("Unlock with PIN")}
    <main class="view view-padded">
      <p class="help">Unlock with a short PIN instead of your account password. Your account password is still needed after the browser restarts, and after 5 wrong PINs.</p>
      ${
        state.prefs.pin
          ? `<div class="option-list">
               <div class="settings-row"><span>PIN unlock</span><span class="value">On</span></div>
               <button class="settings-row danger" data-action="clear-pin"><span>Turn off PIN unlock</span></button>
             </div>`
          : `<form data-form="pin-set">
               <div class="field">
                 <label for="newPin">New PIN</label>
                 <input id="newPin" name="pin" type="password" inputmode="numeric" autocomplete="off" minlength="4" maxlength="32" class="mono pin-input" required data-autofocus />
               </div>
               <div class="field">
                 <label for="confirmPin">Confirm PIN</label>
                 <input id="confirmPin" name="confirm" type="password" inputmode="numeric" autocomplete="off" maxlength="32" class="mono pin-input" required />
               </div>
               <button class="button block" type="submit" ${state.busy ? "disabled" : ""}>${state.busy ? "Saving…" : "Turn on PIN unlock"}</button>
             </form>`
      }
    </main>`
}

function subbar(title, actions = "") {
  return `
    <header class="subbar">
      <button class="icon-button" data-action="back" title="Back" aria-label="Back">${icon("back")}</button>
      <h1>${escapeHtml(title)}</h1>
      ${actions}
    </header>`
}

function fieldRow(label, value, actions) {
  return `
    <div class="card-row">
      <div class="value"><span class="field-label">${label}</span>${value}</div>
      ${actions}
    </div>`
}

function copyButton(field, label) {
  return `<button class="icon-button" data-action="copy-field" data-field="${field}" title="${label}" aria-label="${label}">${icon("copy")}</button>`
}

function revealButton() {
  const label = state.reveal ? "Hide" : "Show"
  return `<button class="icon-button" type="button" data-action="toggle-reveal" title="${label}" aria-label="${label}">${icon(state.reveal ? "eyeOff" : "eye")}</button>`
}

function avatar(entry, size = "") {
  if (entry.type && entry.type !== "login") {
    return `<span class="avatar ${size}" aria-hidden="true">${icon(TYPE_INFO[entry.type].icon)}</span>`
  }

  const letter = (entry.title || webHost(entry.website) || "?").trim().charAt(0) || "?"
  const favicon =
    state.favicons && webHost(entry.website)
      ? `<img class="favicon" alt="" src="${escapeAttribute(
          chrome.runtime.getURL(`/_favicon/?pageUrl=${encodeURIComponent(entry.website)}&size=32`)
        )}" />`
      : ""

  return `<span class="avatar ${size}" aria-hidden="true">${favicon}<span>${escapeHtml(letter)}</span></span>`
}

function colorizePassword(password) {
  return Array.from(password)
    .map((char) => {
      if (/\d/.test(char)) return `<span class="digit">${escapeHtml(char)}</span>`
      if (/[^a-z]/i.test(char)) return `<span class="symbol">${escapeHtml(char)}</span>`
      return escapeHtml(char)
    })
    .join("")
}

function formatDate(value, withTime = false) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ""
  return date.toLocaleString(undefined, withTime ? { dateStyle: "medium", timeStyle: "short" } : { dateStyle: "medium" })
}

function dateLine(entry) {
  const updated = formatDate(entry.updated_at)
  const created = formatDate(entry.inserted_at)
  return [updated && `Updated ${updated}`, created && `Created ${created}`].filter(Boolean).join(" · ")
}

// ---- Events ----------------------------------------------------------------

function bindEvents() {
  app.addEventListener("click", (event) => {
    const target = event.target.closest("[data-action]")
    if (!target || target.disabled) return

    event.preventDefault()
    void runAction(target.dataset.action, target)
  })

  app.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && state.page) {
      event.preventDefault()
      goBack()
      return
    }

    if ((event.key === "Enter" || event.key === " ") && event.target.matches(".row[data-action]")) {
      event.preventDefault()
      void runAction(event.target.dataset.action, event.target)
    }
  })

  // A site without an icon in the browser's cache falls back to its letter.
  app.addEventListener(
    "error",
    (event) => {
      if (event.target.matches?.("img.favicon")) event.target.remove()
    },
    true
  )

  app.addEventListener(
    "load",
    (event) => {
      // The browser answers a missing icon with a generic globe at 16px or less.
      if (event.target.matches?.("img.favicon") && event.target.naturalWidth <= 16) event.target.remove()
    },
    true
  )

  app.addEventListener("input", (event) => {
    const clipField = event.target.closest("[data-clip-field]")
    if (clipField) {
      state.clip[clipField.dataset.clipField] = clipField.value
      return
    }

    const input = event.target.closest("[data-input]")
    if (!input) return

    switch (input.dataset.input) {
      case "search": {
        state.query = input.value
        const list = app.querySelector("#vaultList")
        if (list) list.innerHTML = vaultList()
        break
      }
      case "length":
      case "words":
        state.generator[input.dataset.input] = Number(input.value)
        app.querySelector("#rangeValue").textContent = input.value
        regenerate({ rerender: false })
        break
      case "separator":
        state.generator.separator = input.value
        regenerate({ rerender: false })
        break
      case "password": {
        const badge = app.querySelector("[data-strength]")
        const strength = input.value ? passwordStrength(input.value) : null
        badge.className = strength ? `strength s${strength.score}` : ""
        badge.textContent = strength ? strength.label : ""
        break
      }
      default:
        break
    }
  })

  app.addEventListener("change", (event) => {
    const clipField = event.target.closest("[data-clip-field]")
    if (clipField) {
      state.clip[clipField.dataset.clipField] = clipField.value
    }
    const input = event.target.closest("[data-change]")
    if (input) void handleChange(input)
  })

  app.addEventListener("submit", (event) => {
    const form = event.target.closest("[data-form]")
    if (!form) return

    event.preventDefault()
    const handlers = {
      unlock,
      "sign-in": signIn,
      "sign-in-code": signInCode,
      "pin-unlock": pinUnlock,
      "pin-set": pinSet,
      entry: saveEntry
    }
    void handlers[form.dataset.form]?.(form)
  })

  continuityBanner?.addEventListener("click", (event) => {
    const target = event.target.closest("[data-action]")
    if (target) void runAction(target.dataset.action, target)
  })
}

async function runAction(action, target) {
  const id = Number.parseInt(target.dataset.id || "", 10)

  try {
    switch (action) {
      case "tab":
        clearArmed()
        state.tab = target.dataset.tab
        state.reveal = false
        render()
        if (state.tab === "settings") void loadPrefs()
        break
      case "filter":
        state.filter = target.dataset.filter
        render()
        break
      case "open-entry":
        clearArmed()
        await openEntry(id)
        break
      case "back":
        clearArmed()
        goBack()
        break
      case "new-entry":
        clearArmed()
        startEdit(null)
        break
      case "edit-entry":
        clearArmed()
        await startEdit(id)
        break
      case "set-type":
        syncDraft()
        state.draft.type = target.dataset.type
        render()
        break
      case "add-uri":
        syncDraft()
        state.draft.uris.push({ uri: "", match: "host" })
        render()
        app.querySelector(`[name="uri.${state.draft.uris.length}"]`)?.focus()
        break
      case "remove-passkey":
        syncDraft()
        state.draft.passkeys.splice(Number(target.dataset.index), 1)
        state.draft.passkeysChanged = true
        render()
        break
      case "remove-uri":
        syncDraft()
        state.draft.uris.splice(Number(target.dataset.index) - 1, 1)
        render()
        break
      case "delete-entry":
        await removeEntry(id)
        break
      case "toggle-favorite":
        await toggleFavorite(id)
        break
      case "fill-form":
        await fillForm(id)
        break
      case "fill":
        await fill(id)
        break
      case "copy-username":
        await copy(findEntry(id)?.login_username, "Username copied", target, false)
        break
      case "copy-password":
        await copy((await itemFor(id)).password, "Password copied", target)
        break
      case "copy-card-number":
        await copy((await itemFor(id)).extras?.card?.number, "Card number copied", target)
        break
      case "copy-field":
        await copyField(target.dataset.field, target)
        break
      case "copy-history":
        await copy(state.detail?.extras?.history?.[Number(target.dataset.index)]?.password, "Password copied", target)
        break
      case "copy-generated":
        await copy(state.generated, "Copied", target)
        break
      case "sign-in-back":
        state.signIn = { username: state.signIn?.username || "" }
        render()
        break
      case "confirm-legacy-sign-in":
        if (state.signIn?.username && state.signIn?.password) {
          await submitSignIn({
            username: state.signIn.username,
            password: state.signIn.password,
            twoFactorCode: state.signIn.twoFactorCode,
            allowLegacyUpgrade: true
          })
        }
        break
      case "toggle-reveal": {
        const gateInput =
          target.closest?.(".input-group")?.querySelector("#signInPassword, #unlockPassword") ||
          (state.status === "disconnected" || state.status === "locked"
            ? app.querySelector("#signInPassword, #unlockPassword")
            : null)
        if (gateInput) {
          state.reveal = !state.reveal
          gateInput.type = state.reveal ? "text" : "password"
          const label = state.reveal ? "Hide" : "Show"
          target.title = label
          target.setAttribute("aria-label", label)
          target.innerHTML = icon(state.reveal ? "eyeOff" : "eye")
          break
        }
        syncDraft()
        state.reveal = !state.reveal
        render()
        break
      }
      case "open-url":
        openUrl(target.dataset.url)
        break
      case "open-history":
        state.page = { type: "history", id, from: state.page }
        render()
        break
      case "regenerate":
        regenerate()
        break
      case "generator-mode":
        state.generator.mode = target.dataset.mode
        regenerate()
        break
      case "use-generated":
        startEdit(null, { password: state.generated })
        break
      case "generate-into-draft":
        syncDraft()
        state.draft.password = generate()
        state.reveal = true
        render()
        break
      case "capture":
        await capture()
        break
      case "lock":
        await lock()
        break
      case "sign-out":
        await signOut(target)
        break
      case "retry":
        setStatus("loading")
        await refresh()
        break
      case "retry-sync":
        await refresh()
        if (state.offline) showToast("Still offline", "info")
        break
      case "use-pin":
        state.usePassword = false
        render()
        break
      case "use-password":
        state.usePassword = true
        render()
        break
      case "open-pin":
        state.page = { type: "pin" }
        render()
        break
      case "clear-pin":
        await runtimeMessage({ type: MESSAGE_TYPES.PIN_CLEAR })
        state.prefs.pin = false
        state.prefs.pinReady = false
        render()
        showToast("PIN unlock turned off")
        break
      case "open-health":
        await openHealth()
        break
      case "check-breaches":
        await checkBreaches()
        break
      case "open-never-save":
        state.prefs.neverSave = await getNeverSaveHosts()
        state.page = { type: "never-save" }
        render()
        break
      case "remove-never-save":
        await removeNeverSaveHost(target.dataset.host)
        state.prefs.neverSave = await getNeverSaveHosts()
        render()
        break
      case "open-import":
        openExtensionTab("options.html#data")
        break
      case "sign-in-passkey":
        openExtensionTab("options.html?connect=1")
        break
      case "unlock-passkey":
        openExtensionTab("options.html?connect=1&unlock=1")
        break
      case "open-options":
        chrome.runtime.openOptionsPage()
        window.close()
        break
      case "open-encryption":
        openUrl(`${state.settings.serverUrl.replace(/\/+$/, "")}/account/encrypted-data`)
        break
      case "check-continuity": {
        const res = await runtimeMessage({ type: MESSAGE_TYPES.CONTINUITY_CHECK_FAILOVER })
        state.continuity = res
        renderContinuityBanner()
        if (state.status === "ready" && state.tab === "settings" && !state.page) render()
        if (res?.failoverActive) {
          showToast(res.error || "Primary failed verification - failover mirrors ready", "error")
        } else if (res?.status === "verified") {
          showToast(`Continuity verified (#${res.sequence}${res.pqVerified ? " · PQ" : ""})`)
        } else {
          showToast(res?.error || "Continuity status updated", "info")
        }
        break
      }
      case "open-continuity-failover": {
        const fallbackUrl =
          target.dataset.url ||
          state.continuity?.failoverBanner?.recommendedOrigin ||
          state.continuity?.failoverOrigins?.[0]?.origin ||
          ""
        if (fallbackUrl) openUrl(fallbackUrl)
        break
      }
      default:
        break
    }
  } catch (error) {
    showToast(error.message, "error")
  }
}

async function handleChange(input) {
  try {
    switch (input.dataset.change) {
      case "generator":
        state.generator[input.name] = input.checked
        regenerate()
        break
      case "vault-timeout":
        await setVaultTimeout(input.value)
        state.prefs.vaultTimeout = input.value
        showToast("Lock timeout saved")
        break
      case "clipboard":
        await setClipboardClearSeconds(Number(input.value))
        state.prefs.clipboardSeconds = Number(input.value)
        showToast("Saved")
        break
      case "passkeys":
        await setPasskeysEnabled(input.checked)
        state.prefs.passkeysEnabled = input.checked
        showToast(input.checked ? "Passkeys on" : "Passkeys off")
        break
      default:
        break
    }
  } catch (error) {
    showToast(error.message, "error")
  }
}

// ---- Actions ---------------------------------------------------------------

async function signIn(form) {
  const username = form.elements.username.value.trim()
  const password = form.elements.password.value
  if (!username || !password) return

  state.signIn = { username, error: "" }
  await submitSignIn({ username, password })
}

async function signInCode(form) {
  const twoFactorCode = form.elements.code.value.trim()
  if (!twoFactorCode) return

  const { username, password, allowLegacyUpgrade } = state.signIn
  state.signIn = { ...state.signIn, error: "" }
  await submitSignIn({
    username,
    password,
    twoFactorCode,
    ...(allowLegacyUpgrade ? { allowLegacyUpgrade: true } : {})
  })
}

async function submitSignIn(credentials) {
  await withBusy(async () => {
    let reply
    try {
      reply = await runtimeMessage({
        type: MESSAGE_TYPES.SIGN_IN,
        serverUrl: state.settings.serverUrl,
        ...credentials
      })
    } catch (error) {
      const baseMessage = error?.message || "Could not sign in."
      const isTwoFactor = Boolean(credentials.twoFactorCode || state.signIn?.needsCode)
      const needsMonarchHint =
        !isTwoFactor &&
        !String(credentials.username || "").includes("@") &&
        (error?.status === 401 || /invalid username|invalid.*credentials|incorrect|unauthorized|401/i.test(baseMessage))
      const displayMessage = needsMonarchHint
        ? `${baseMessage} For Monarch accounts, enter your full username@domain.`
        : baseMessage
      state.signIn = isTwoFactor
        ? { ...state.signIn, username: credentials.username, error: displayMessage }
        : { username: credentials.username, error: displayMessage }
      throw new Error(displayMessage)
    }

    if (reply.status === "two_factor_required") {
      state.signIn = {
        username: credentials.username,
        password: credentials.password,
        allowLegacyUpgrade: Boolean(credentials.allowLegacyUpgrade),
        needsCode: true
      }
      return
    }

    if (reply.status === "legacy_upgrade_confirmation_required") {
      state.signIn = {
        username: credentials.username,
        password: credentials.password,
        twoFactorCode: credentials.twoFactorCode,
        warning: reply.warning,
        needsLegacyConfirm: true
      }
      return
    }

    state.signIn = null
    state.reveal = false
    state.settings = await getSettings()
    applyTheme(state.settings)
    await refresh()
  })
}

async function unlock(form) {
  const password = form.elements.password.value
  if (!password) return

  await withBusy(async () => {
    await runtimeMessage({ type: MESSAGE_TYPES.UNLOCK_VAULT, passphrase: password })
    state.reveal = false
    state.usePassword = false
    state.clip.projectsLoaded = false
    state.settings = await getSettings()
    applyTheme(state.settings)
    void loadPrefs()
    await refresh()
  })
}

async function pinUnlock(form) {
  const pin = form.elements.pin.value
  if (!pin) return

  await withBusy(async () => {
    try {
      await runtimeMessage({ type: MESSAGE_TYPES.PIN_UNLOCK, pin })
    } catch (error) {
      // Too many wrong PINs drops the PIN copy until the next password unlock.
      const status = await runtimeMessage({ type: MESSAGE_TYPES.PIN_STATUS }).catch(() => ({}))
      state.prefs.pinReady = Boolean(status.enabled && status.available)
      throw error
    }
    state.clip.projectsLoaded = false
    state.settings = await getSettings()
    applyTheme(state.settings)
    await refresh()
  })
}

async function pinSet(form) {
  const pin = form.elements.pin.value
  if (!/^\d{4,32}$/.test(pin)) {
    showToast("Use 4 or more digits", "error")
    return
  }
  if (pin !== form.elements.confirm.value) {
    showToast("The PINs don't match", "error")
    return
  }

  await withBusy(async () => {
    await runtimeMessage({ type: MESSAGE_TYPES.PIN_SET, pin })
    state.prefs.pin = true
    state.prefs.pinReady = true
    state.page = null
    render()
    showToast("PIN unlock on")
  })
}

async function withBusy(work) {
  state.busy = true
  render()

  try {
    await work()
  } catch (error) {
    showToast(error.message, "error")
  } finally {
    state.busy = false
    render()
  }
}

async function lock() {
  clearAccountKeyCache()
  await runtimeMessage({ type: MESSAGE_TYPES.LOCK_VAULT })
  state.key = null
  state.entries = []
  state.detail = null
  state.page = null
  state.health = null
  state.clip.projects = []
  state.clip.projectsLoaded = false
  state.tab = "vault"
  setStatus("locked")
}

async function signOut(target) {
  if (!arm("sign-out", target, "Sign out? Click again")) return

  try {
    await logoutWithAccount(state.settings)
  } catch (_error) {
    // The token is dropped locally either way.
  }

  clearAccountKeyCache()
  await runtimeMessage({ type: MESSAGE_TYPES.LOCK_VAULT })
  await runtimeMessage({ type: MESSAGE_TYPES.PIN_CLEAR }).catch(() => {})
  await clearVaultCache()
  state.settings = {
    serverUrl: state.settings.serverUrl,
    apiToken: "",
    theme: null,
    userId: null,
    username: null,
    monarchMode: false,
    dpopBound: false
  }
  await saveSettings(state.settings)
  applyTheme(state.settings)
  state.key = null
  state.entries = []
  state.detail = null
  state.page = null
  state.prefs.pin = false
  state.prefs.pinReady = false
  state.clip.projects = []
  state.clip.projectsLoaded = false
  state.tab = "vault"
  setStatus("disconnected")
}

async function openEntry(id) {
  state.page = { type: "detail", id, from: state.page?.type === "health" ? state.page : undefined }
  state.detail = null
  state.reveal = false
  render()

  const item = await loadItem(state.settings, state.key, id)
  if (state.page?.type === "detail" && state.page.id === id) {
    state.detail = item
    render()
  }
}

async function startEdit(id, overrides = {}) {
  let draft

  if (id) {
    const item = state.detail?.entry?.id === id ? state.detail : await loadItem(state.settings, state.key, id)
    state.detail = item
    draft = { ...formFromItem(item), passkeys: item.passkeys || [], passkeysChanged: false }
  } else {
    const host = currentHost()
    const type = state.filter.startsWith("type:") ? state.filter.slice(5) : "login"
    draft = {
      ...formFromItem(null, type),
      title: host && type === "login" ? host.replace(/^www\./, "") : "",
      website: host && type === "login" ? new URL(state.currentTab.url).origin : "",
      password: type === "login" ? generate() : "",
      folder: state.filter.startsWith("folder:") ? state.filter.slice(7) : "",
      favorite: state.filter === "favorites",
      passkeys: [],
      passkeysChanged: false
    }
  }

  state.draft = { ...draft, ...overrides }
  state.page = { type: "edit", id, from: state.page }
  state.reveal = !id
  render()
}

function syncDraft() {
  const form = app.querySelector("#entryForm")
  if (!form || !state.draft) return

  const draft = state.draft
  const uris = []

  for (const element of form.elements) {
    if (!element.name) continue
    const value = element.type === "checkbox" ? element.checked : element.value
    const [group, key] = element.name.split(".")

    if (group === "card" || group === "identity") {
      draft[group][key] = value
    } else if (group === "uri" || group === "match") {
      const index = Number(key)
      uris[index] = { ...(uris[index] || {}), [group === "uri" ? "uri" : "match"]: value }
    } else {
      draft[group] = value
    }
  }

  if (uris.length) {
    draft.website = uris[0]?.uri || ""
    draft.match = uris[0]?.match || "host"
    draft.uris = uris.slice(1)
  }
}

async function saveEntry(form) {
  syncDraft()
  const draft = state.draft
  const type = draft.type

  if (!draft.title.trim()) {
    form.elements.title.focus()
    showToast("Give this item a name", "error")
    return
  }

  if (type === "login" && !draft.password && !draft.passkeys.length) {
    form.elements.password.focus()
    showToast("Add a password", "error")
    return
  }

  const metadata = metadataFromForm(draft)
  for (const uri of [metadata.website, ...(metadata.uris || []).map((item) => item.uri)].filter(Boolean)) {
    if (!webHost(uri)) {
      showToast(`“${uri}” isn't a web address (https://…)`, "error")
      return
    }
  }

  if (type === "login" && draft.totp.trim() && !isValidTotp(draft.totp)) {
    form.elements.totp.focus()
    showToast("That authenticator key isn't valid", "error")
    return
  }

  const item = {
    metadata,
    password: type === "login" ? draft.password : "",
    notes: draft.notes.trim(),
    extras: extrasFromForm(draft),
    passkeys: draft.passkeysChanged ? draft.passkeys : undefined
  }

  await withBusy(async () => {
    const previous = state.page.id ? state.detail : null
    const result = await saveItem(state.settings, state.key, item, previous)
    const savedId = result?.entry?.id || state.page.id

    state.draft = null
    await refresh()
    if (savedId) await openEntry(savedId)
    else state.page = null
    showToast(previous ? "Saved" : "Item saved")
  })
}

async function toggleFavorite(id) {
  const item = state.detail?.entry?.id === id ? state.detail : await loadItem(state.settings, state.key, id)
  const favorite = !item.entry.favorite

  await saveItem(
    state.settings,
    state.key,
    { metadata: { favorite: favorite || undefined }, password: item.password, notes: item.notes, extras: {} },
    item
  )
  await refresh()
  await openEntry(id)
  showToast(favorite ? "Added to favorites" : "Removed from favorites")
}

async function removeEntry(id) {
  if (!arm(`delete:${id}`)) return

  await deleteEntry(state.settings, id)
  state.entries = state.entries.filter((entry) => entry.id !== id)
  state.page = null
  state.detail = null
  render()
  showToast("Item deleted")
}

// Cards and identities fill whatever checkout or address form the page has;
// the background decrypts the item and fills the tab only on this request.
async function fillForm(id) {
  if (!canFillCurrentTab()) throw new Error("Open a web page with a form first.")

  const reply = await runtimeMessage({ type: MESSAGE_TYPES.FILL_ITEM, tabId: state.currentTab.id, entryId: id })
  const count = reply.filled?.count || 0
  if (!count) throw new Error(reply.error || "No matching fields on this page.")

  void recordEntryUsed(id)
  if (!state.windowed) window.close()
  showToast(`Filled ${count} field${count === 1 ? "" : "s"}`)
}

async function fill(id) {
  const entry = findEntry(id)

  if (!entry || !canFillEntry(entry)) {
    throw new Error("This login doesn't belong to the current site.")
  }

  const item = await itemFor(id)
  const liveTab = await getActiveTab()
  if (
    !liveTab?.id ||
    liveTab.id !== state.currentTab?.id ||
    !/^https?:\/\//.test(liveTab.url || "")
  ) {
    throw new Error("This login doesn't belong to the current site.")
  }
  state.currentTab = liveTab

  if (
    !item?.entry ||
    item.entry.metadataVerified !== true ||
    !canFillEntry(item.entry) ||
    !entryAllowedForPage(item.entry, liveTab.url) ||
    (entry.public_id && item.entry.public_id !== entry.public_id)
  ) {
    throw new Error("This login doesn't belong to the current site.")
  }

  let expectedOrigin
  try {
    expectedOrigin = new URL(liveTab.url).origin
  } catch (_error) {
    throw new Error("This login doesn't belong to the current site.")
  }

  const response = await sendTabMessage(liveTab.id, {
    type: "fill_credentials",
    payload: {
      entryId: entry.id,
      expectedOrigin,
      username: item.entry.login_username || "",
      password: item.password
    }
  })

  if (!response?.ok) {
    throw new Error(response?.error || "Couldn't fill this page.")
  }

  void recordEntryUsed(entry.id)

  // Like Bitwarden: after filling, the 2FA code is on the clipboard for the next step.
  let totpNote = ""
  if (item.extras?.totp) {
    const result = await totpCode(item.extras.totp)
    if (result) {
      await writeClipboard(result.code)
      totpNote = " · 2FA code copied"
    }
  }

  const filled = response.result?.filled || {}

  if (filled.password || (!response.staged && filled.username)) {
    if (!state.windowed && !totpNote) window.close()
    showToast(`${filled.password ? "Filled" : "Username filled"}${totpNote}`)
    return
  }

  showToast(
    response.staged ? "Continue to the password step and Nerve will fill it there." : "Nothing to fill on this page.",
    "info"
  )
}

async function copyField(field, target) {
  const detail = state.detail
  if (!detail) return

  const card = detail.extras.card || {}
  const identity = detail.extras.identity || {}
  const values = {
    username: detail.entry.login_username,
    password: detail.password,
    notes: detail.notes,
    "card.cardholder": card.cardholder,
    "card.number": (card.number || "").replace(/\s+/g, ""),
    "card.expiry": [card.exp_month, card.exp_year].filter(Boolean).join("/"),
    "card.code": card.code,
    "identity.name": [identity.first_name, identity.middle_name, identity.last_name].filter(Boolean).join(" "),
    "identity.address": [identity.address1, identity.address2, identity.city, identity.state, identity.postal_code, identity.country]
      .filter(Boolean)
      .join(", ")
  }

  if (field === "totp") {
    const result = await totpCode(detail.extras.totp)
    await copy(result?.code, "Code copied", target)
    return
  }

  const value = field in values ? values[field] : identity[field.split(".")[1]]
  const secret = ["password", "card.number", "card.code", "notes"].includes(field)
  await copy(value, "Copied", target, secret)
}

async function openHealth() {
  state.page = { type: "health" }
  state.health = { loading: true }
  render()

  // The local copy holds every entry's ciphertext and was synced on open.
  const data =
    (await cachedVault(state.settings).catch(() => null))?.data ||
    (await listAllEntries(state.settings, { secrets: true }))
  const userId = normalizeUserId(data.user_id ?? state.settings.userId) || (await resolveUserId(state.settings))
  const items = []

  for (const raw of data.entries || []) {
    const entry = await openMetadata(raw, state.key, userId).catch(() => null)
    if (!entry || entry.type !== "login" || !raw.encrypted_password) continue

    // An item that won't decrypt is left out rather than failing the report.
    const password = await openSecrets(entry, state.key, userId).then((secrets) => secrets.password).catch(() => "")
    if (password) items.push({ entry, password, strength: passwordStrength(password), breaches: 0 })
  }

  if (!items.length && (data.entries || []).length && !(data.entries || []).some((entry) => entry.encrypted_password)) {
    // An older server without bulk secrets: open each login on its own.
    for (const entry of state.entries.filter((item) => item.type === "login")) {
      const password = await loadItem(state.settings, state.key, entry.id).then((item) => item.password).catch(() => "")
      if (password) items.push({ entry, password, strength: passwordStrength(password), breaches: 0 })
    }
  }

  state.health = {
    items,
    reused: reusedGroups(items.map((item) => ({ id: item.entry.id, password: item.password }))),
    breachChecked: false
  }
  if (state.page?.type === "health") render()
}

async function checkBreaches() {
  const health = state.health
  health.checking = true
  health.checked = 0
  render()

  const seen = new Map()

  try {
    for (const item of health.items) {
      if (!seen.has(item.password)) seen.set(item.password, await breachCount(item.password))
      item.breaches = seen.get(item.password)
      health.checked += 1
      const button = app.querySelector("[data-action=check-breaches]")
      if (button) button.textContent = `Checking ${health.checked} of ${health.items.length}…`
    }
    health.breachChecked = true
  } finally {
    health.checking = false
    if (state.page?.type === "health") render()
  }
}

async function capture() {
  state.busy = true
  const modeEl = app.querySelector("#clipMode")
  const titleEl = app.querySelector("#clipTitle")
  const projectEl = app.querySelector("#clipProject")
  const tagsEl = app.querySelector("#clipTags")
  if (modeEl) state.clip.mode = modeEl.value
  if (titleEl) state.clip.title = titleEl.value.trim()
  if (projectEl) state.clip.projectId = projectEl.value
  if (tagsEl) state.clip.tags = tagsEl.value.trim()
  render()

  try {
    const vaultKeyRes = await runtimeMessage({ type: MESSAGE_TYPES.GET_VAULT_KEY })
    const vaultKey = vaultKeyRes.mdk || ""
    if (!vaultKey) {
      await lock()
      throw new Error("Unlock Nerve first before capturing to Engram.")
    }
    const engramKey = await resolvePopupEngramKey(vaultKeyRes)
    if (!engramKey) {
      throw new Error("Reconnect Nerve or unlock with your account password before capturing to Engram.")
    }
    const page = await pageCapture(state.currentTab)
    const clipPayload = {
      ...page,
      mode: state.clip.mode || (page.selectionText ? "selection" : "article"),
      title: state.clip.title || page.title,
      customTitle: Boolean(state.clip.title),
      tags: state.clip.tags,
      project_id: state.clip.projectId || null
    }
    const uid = await resolveUserId(state.settings).catch(() => 0)
    const attrs = await prepareEncryptedEngramSource(clipPayload, engramKey, {
      userId: uid || null
    })
    const data = await createEngramSource(state.settings, attrs)
    const what = clipPayload.mode === "selection" ? "Selection" : clipPayload.mode === "bookmark" ? "Bookmark" : "Article"
    state.clip.title = ""
    state.clip.tags = ""
    showToast(`${what} encrypted & saved to Engram${data?.source?.public_id ? "" : ""}`)
  } catch (error) {
    showToast(engramErrorMessage(error), "error")
  } finally {
    state.busy = false
    render()
  }
}

async function pageCapture(tab) {
  const fallback = { url: tab?.url || "", title: tab?.title || webHost(tab?.url) || "Captured page", selectionText: "" }

  try {
    const response = await sendTabMessage(tab.id, { type: "engram:get-page-capture" })

    if (response?.ok && response.capture) {
      return {
        ...fallback,
        ...response.capture,
        url: response.capture.url || fallback.url,
        title: response.capture.title || fallback.title
      }
    }
  } catch (_error) {
    // Pages without the content script still capture their link.
  }

  return fallback
}

function generate() {
  const options = state.generator
  return options.mode === "passphrase" ? createPassphrase(WORDS, options) : createPassword(options)
}

function regenerate({ rerender = true } = {}) {
  state.generated = generate()
  void setGeneratorOptions(state.generator)

  if (rerender) {
    render()
    return
  }

  const output = app.querySelector(".generated output")
  if (output) output.innerHTML = colorizePassword(state.generated)
  const badge = app.querySelector("[data-generated-strength]")
  if (badge) {
    const strength = passwordStrength(state.generated)
    badge.className = `strength s${strength.score}`
    badge.textContent = strength.label
  }
}

function goBack() {
  const page = state.page

  if (page?.type === "edit" || page?.type === "history") {
    state.draft = null
    state.page = page.from?.type === "detail" ? page.from : null
  } else if (page?.type === "detail" && page.from) {
    state.page = page.from
  } else {
    state.page = null
    state.detail = null
  }

  state.reveal = false
  state.busy = false
  render()
}

async function copy(value, message, target, secret = true) {
  if (!value) throw new Error("Nothing to copy.")

  await writeClipboard(value, secret)
  showToast(message)

  if (target?.classList.contains("icon-button")) {
    target.classList.add("done")
    target.innerHTML = icon("check")
  }
}

async function writeClipboard(value, secret = true) {
  await navigator.clipboard.writeText(value)

  if (secret && Number(state.prefs.clipboardSeconds) > 0) {
    // The background reads the delay itself; the secret never leaves this page.
    await runtimeMessage({ type: MESSAGE_TYPES.CLIPBOARD_CLEAR }).catch(() => {})
  }
}

async function itemFor(id) {
  if (state.detail?.entry?.id === id) return state.detail
  return loadItem(state.settings, state.key, id)
}

function clearArmed() {
  clearTimeout(armTimer)
  armTimer = null
  state.armed = ""
}

// Destructive actions take a second click within a few seconds.
function arm(key, target = null, label = "") {
  if (state.armed === key) {
    clearArmed()
    return true
  }

  state.armed = key
  clearTimeout(armTimer)
  armTimer = setTimeout(() => {
    if (state.armed !== key) return
    state.armed = ""
    if (
      state.page?.type === "detail" ||
      (state.status === "ready" && !state.page && state.tab === "settings")
    ) {
      render()
    }
  }, ARM_TIMEOUT_MS)

  if (label && target) {
    target.querySelector("span").textContent = label
  } else {
    render()
  }

  return false
}

function showToast(message, type = "success") {
  clearTimeout(toastTimer)
  toast.textContent = message
  toast.className = `toast ${type}${hasNav() ? "" : " no-nav"}`
  toastTimer = setTimeout(() => toast.classList.add("hidden"), type === "error" ? TOAST_MS * 2 : TOAST_MS)
}

// ---- Helpers ---------------------------------------------------------------

function isConfigured() {
  return Boolean(state.settings.serverUrl && state.settings.apiToken)
}

function findEntry(id) {
  return state.entries.find((entry) => entry.id === id) || null
}

function canFillEntry(entry) {
  return (
    entry.metadataVerified === true &&
    entry.type === "login" &&
    canFillCurrentTab() &&
    entryAllowedForPage(entry, state.currentTab.url)
  )
}

function sortEntries(entries) {
  return [...entries].sort((left, right) => (left.title || "").localeCompare(right.title || ""))
}

function matchesQuery(entry, query) {
  return searchText(entry).includes(query)
}

function currentHost() {
  return canFillCurrentTab() ? webHost(state.currentTab.url) : ""
}

function canFillCurrentTab() {
  return Boolean(state.currentTab?.id) && /^https?:\/\//.test(state.currentTab?.url || "")
}

function capturableTab(tab) {
  return Boolean(tab?.id) && /^https?:\/\//.test(tab?.url || "")
}

function openUrl(url) {
  if (!webHost(url)) return
  createTabAndClose(url)
}

function openExtensionTab(path) {
  createTabAndClose(chrome.runtime.getURL(path))
}

function createTabAndClose(url) {
  let closed = false
  const done = () => {
    if (closed) return
    closed = true
    window.close()
  }
  try {
    const maybePromise = chrome.tabs.create({ url }, done)
    if (maybePromise && typeof maybePromise.then === "function") {
      maybePromise.then(done, done)
    }
  } catch (_err) {
    done()
  }
}

function getActiveTab() {
  const tabId = targetTabId()

  return new Promise((resolve) => {
    if (tabId) {
      chrome.tabs.get(tabId, (tab) => resolve(chrome.runtime.lastError ? null : tab || null))
      return
    }

    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => resolve(tabs?.[0] || null))
  })
}

function targetTabId() {
  const tabId = Number.parseInt(new URLSearchParams(window.location.search).get("tabId") || "", 10)
  return Number.isInteger(tabId) && tabId > 0 ? tabId : null
}

function sendTabMessage(tabId, message, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    let settled = false
    const done = (err, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (err) reject(err)
      else resolve(value)
    }
    const timer = setTimeout(() => {
      done(new Error("This page took too long to respond. Reload it and try again."))
    }, timeoutMs)
    timer?.unref?.()

    try {
      chrome.tabs.sendMessage(tabId, message, (response) => {
        if (chrome.runtime.lastError) {
          done(new Error("Reload the page and try again."))
          return
        }

        done(null, response)
      })
    } catch (_error) {
      done(new Error("Reload the page and try again."))
    }
  })
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
}

function escapeAttribute(value) {
  return escapeHtml(value)
}
