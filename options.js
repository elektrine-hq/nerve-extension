import { listEntries, logoutWithAccount, normalizeServerUrl } from "./lib/api.js"
import {
  createDpopProof,
  getCachedNonce,
  isUseDpopNonceError,
  rememberNonce,
  wipeDpopKey
} from "./lib/dpop.js"
import { clearAccountKeyCache } from "./lib/crypto.js"
import { clearPinState } from "./lib/pin.js"
import {
  clearPendingPairing,
  getPasskeysEnabled,
  getSettings,
  getVaultTimeout,
  saveSettings,
  setPasskeysEnabled,
  setPendingPairing,
  setVaultTimeout,
  VAULT_TIMEOUTS
} from "./lib/storage.js"
import { applyTheme } from "./lib/theme.js"
import { clearVaultCache } from "./lib/cache.js"
import { runtimeMessage } from "./lib/runtime.js"
import { runNerveTransparencyAudit } from "./lib/transparency_audit.js"
import {
  isMonarchPseudonym,
  normalizeUserId,
  resolveUserId,
  sanitizeDisplayUsername
} from "./lib/vault.js"

const state = {
  settings: { serverUrl: "", apiToken: "", userId: null, username: null }
}
const MESSAGE_TYPES = {
  LOCK_VAULT: "nerve:lock-vault",
  PIN_CLEAR: "nerve:pin-clear",
  PAIRING_UNLOCK: "nerve:pairing-unlock"
}

const refs = {}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", init)
}

async function init() {
  captureRefs()
  bindEvents()

  state.settings = await getSettings()

  applyTheme(state.settings)
  refs.serverUrl.value = state.settings.serverUrl
  refs.passkeysEnabled.checked = await getPasskeysEnabled()
  renderVaultTimeoutOptions(await getVaultTimeout())

  renderConnectionState()

  const params = new URLSearchParams(window.location.search)
  const autoConnect = params.get("connect") === "1"
  const unlockReconnect = params.get("unlock") === "1"
  if (autoConnect) {
    params.delete("connect")
    params.delete("unlock")
    const qs = params.toString()
    const cleanUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`
    window.history?.replaceState?.(null, "", cleanUrl)
    if (!hasStoredSession() || unlockReconnect) {
      void handleConnect({ preserveExistingSession: unlockReconnect })
    }
  }
}

function captureRefs() {
  refs.serverUrl = document.querySelector("#serverUrl")
  refs.connectButton = document.querySelector("#connectButton")
  refs.testButton = document.querySelector("#testButton")
  refs.signOutButton = document.querySelector("#signOutButton")
  refs.lockButton = document.querySelector("#lockButton")
  refs.vaultTimeout = document.querySelector("#vaultTimeout")
  refs.connectionSummary = document.querySelector("#connectionSummary")
  refs.statusMessage = document.querySelector("#statusMessage")
  refs.passkeysEnabled = document.querySelector("#passkeysEnabled")
  refs.auditButton = document.querySelector("#auditTransparencyButton")
  refs.auditSummary = document.querySelector("#auditSummary")
  refs.auditResults = document.querySelector("#auditResults")
}

function bindEvents() {
  refs.serverUrl.addEventListener("change", handleServerChange)
  refs.connectButton.addEventListener("click", handleConnect)
  refs.testButton.addEventListener("click", handleTest)
  refs.signOutButton.addEventListener("click", handleSignOut)
  refs.lockButton.addEventListener("click", handleLock)
  refs.vaultTimeout.addEventListener("change", handleVaultTimeoutChange)
  refs.passkeysEnabled.addEventListener("change", handlePasskeysToggle)
  refs.auditButton?.addEventListener("click", handleTransparencyAudit)
}

// The toolbar sign-in uses this server. A signed-in browser keeps its server
// until it signs in again.
async function handleServerChange() {
  if (hasStoredSession()) return

  try {
    state.settings = { ...state.settings, serverUrl: normalizeServerUrl(currentServerUrl()) }
    await saveSettings(state.settings)
    refs.serverUrl.value = state.settings.serverUrl
    setStatus("Server saved.", "success")
  } catch (error) {
    setStatus(error.message, "error")
  }
}

async function handlePasskeysToggle() {
  try {
    await setPasskeysEnabled(refs.passkeysEnabled.checked)
    setStatus(refs.passkeysEnabled.checked ? "Passkeys are on." : "Passkeys are off.", "success")
  } catch (error) {
    setStatus(error.message, "error")
  }
}

function setStatus(message, type = "info") {
  refs.statusMessage.textContent = message
  refs.statusMessage.className = `feedback ${type}`
}

function setBusy(button, busy) {
  button.disabled = busy
}

function currentServerUrl() {
  return refs.serverUrl.value.trim()
}

function hasStoredSession() {
  return Boolean(state.settings.apiToken)
}

function renderConnectionState() {
  const signedIn = hasStoredSession()
  const serverUrl = signedIn
    ? state.settings.serverUrl
    : currentServerUrl() || state.settings.serverUrl

  if (signedIn) {
    const displayUsername = sanitizeDisplayUsername(state.settings.username)
    const asWho = displayUsername ? ` as ${displayUsername}` : ""
    refs.connectionSummary.textContent = serverUrl
      ? `Signed in${asWho} on this browser. Current server: ${serverUrl}`
      : `Signed in${asWho} on this browser.`
  } else {
    refs.connectionSummary.textContent = "Not signed in on this browser yet."
  }

  refs.serverUrl.disabled = signedIn
  if (signedIn && state.settings.serverUrl) {
    refs.serverUrl.value = state.settings.serverUrl
  }
  refs.testButton.disabled = !signedIn
  refs.signOutButton.disabled = !signedIn
}

async function handleConnect({ preserveExistingSession = false } = {}) {
  const serverUrl = preserveExistingSession && state.settings.serverUrl
    ? state.settings.serverUrl
    : currentServerUrl()

  try {
    const normalizedServerUrl = normalizeServerUrl(serverUrl)
    if (!preserveExistingSession) {
      state.settings = {
        serverUrl: normalizedServerUrl,
        apiToken: "",
        theme: null,
        userId: null,
        username: null,
        monarchMode: false
      }
      await saveSettings(state.settings)
      applyTheme(state.settings)
    }
    refs.serverUrl.value = normalizedServerUrl

    setBusy(refs.connectButton, true)
    setStatus(
      preserveExistingSession
        ? "Continue in the website tab to unlock Nerve with your passkey."
        : "Continue in the website tab to approve the extension.",
      "info"
    )

    const callback = await launchPairingFlow(normalizedServerUrl, randomState())

    state.settings = {
      serverUrl: normalizedServerUrl,
      apiToken: callback.token,
      theme: callback.theme,
      userId: callback.userId || null,
      username: callback.monarchMode ? "Monarch" : callback.username || null,
      monarchMode: Boolean(callback.monarchMode),
      dpopBound: Boolean(callback.dpopBound)
    }
    await saveSettings(state.settings)
    if (!state.settings.userId) {
      await resolveUserId(state.settings).catch(() => {})
    }
    applyTheme(state.settings)
    const unlockReply = await runtimeMessage({
      type: MESSAGE_TYPES.PAIRING_UNLOCK,
      encryptedIdentity: callback.encryptedIdentity || null,
      monarchMode: Boolean(callback.monarchMode)
    })
    state.settings = await getSettings()
    const connectedAs =
      sanitizeDisplayUsername(
        unlockReply?.username || state.settings.username || callback.username,
        { monarchMode: Boolean(callback.monarchMode) }
      ) || "your account"

    renderConnectionState()
    if (unlockReply?.unlocked) {
      setStatus(
        `Connected and unlocked as ${connectedAs}. Nerve and Engram are ready to use.`,
        "success"
      )
    } else {
      setStatus(
        `Connected as ${connectedAs}. Unlock Nerve from the toolbar button to access your vault.`,
        "success"
      )
    }
  } catch (error) {
    setStatus(error.message, "error")
  } finally {
    await clearPendingPairing()
    setBusy(refs.connectButton, false)
  }
}

async function handleTest() {
  try {
    if (!hasStoredSession()) {
      throw new Error("Sign in with your account first.")
    }

    const normalizedServerUrl = normalizeServerUrl(state.settings.serverUrl)

    setBusy(refs.testButton, true)
    const settings = {
      serverUrl: normalizedServerUrl,
      apiToken: state.settings.apiToken,
      dpopBound: Boolean(state.settings.dpopBound)
    }
    const data = await listEntries(settings)

    const isMonarch = Boolean(
      data.monarch_mode || data.encrypted_identity || state.settings.monarchMode
    )
    const existingUsername = sanitizeDisplayUsername(state.settings.username)
    const serverUsername = sanitizeDisplayUsername(data.username || data.user?.username, {
      monarchMode: isMonarch
    })
    const nextUsername = isMonarch
      ? "Monarch"
      : existingUsername && existingUsername !== "Monarch"
        ? existingUsername
        : serverUsername || existingUsername || null

    await saveSettings({
      ...settings,
      theme: data.theme || state.settings.theme || null,
      userId: normalizeUserId(data.user_id) || state.settings.userId || null,
      username: nextUsername,
      monarchMode: isMonarch
    })
    state.settings = await getSettings()
    applyTheme(state.settings)
    refs.serverUrl.value = normalizedServerUrl
    renderConnectionState()

    const configured = data.master_configured
      ? "encrypted data enabled"
      : "encrypted data not enabled yet"
    setStatus(`Connected successfully. ${configured}.`, "success")
  } catch (error) {
    setStatus(error.message, "error")
  } finally {
    setBusy(refs.testButton, false)
  }
}

async function handleSignOut() {
  const serverUrl = currentServerUrl()

  try {
    const normalizedServerUrl = serverUrl ? normalizeServerUrl(serverUrl) : state.settings.serverUrl
    setBusy(refs.signOutButton, true)
    if (state.settings.apiToken) {
      // Offline, this browser still signs out; the token then lapses unused.
      await logoutWithAccount(state.settings).catch(() => {})
    }
    clearAccountKeyCache()
    await runtimeMessage({ type: MESSAGE_TYPES.LOCK_VAULT }).catch(() => {})
    await runtimeMessage({ type: MESSAGE_TYPES.PIN_CLEAR }).catch(() => {})
    await clearPinState().catch(() => {})
    await clearVaultCache()
    await wipeDpopKey().catch(() => {})

    state.settings = {
      serverUrl: normalizedServerUrl,
      apiToken: "",
      theme: null,
      userId: null,
      username: null,
      monarchMode: false,
      dpopBound: false
    }

    await saveSettings(state.settings)
    applyTheme(state.settings)
    refs.serverUrl.value = normalizedServerUrl
    renderConnectionState()
    setStatus("Signed out successfully.", "success")
  } catch (error) {
    setStatus(error.message, "error")
  } finally {
    setBusy(refs.signOutButton, false)
  }
}

async function handleLock() {
  try {
    setBusy(refs.lockButton, true)
    clearAccountKeyCache()
    await runtimeMessage({ type: MESSAGE_TYPES.LOCK_VAULT })
    setStatus("Nerve locked.", "success")
  } catch (error) {
    setStatus(error.message, "error")
  } finally {
    setBusy(refs.lockButton, false)
  }
}

function renderVaultTimeoutOptions(selected) {
  refs.vaultTimeout.replaceChildren(
    ...VAULT_TIMEOUTS.map(({ value, label }) => new Option(label, value, false, value === selected))
  )
}

async function handleVaultTimeoutChange() {
  try {
    await setVaultTimeout(refs.vaultTimeout.value)
    setStatus("Vault timeout saved.", "success")
  } catch (error) {
    setStatus(error.message, "error")
  }
}

// Always a normal tab. The page can hand this browser's unlocked key to the
// content script there, which only this extension's secret can start. A
// chrome.identity redirect could carry the key to any extension that asked.
async function launchPairingFlow(serverUrl, flowState) {
  const pairingId = randomHex(16)
  const pairingSecret = randomHex(32)
  const connectUrl = websitePairingUrl(serverUrl, pairingId, flowState)

  await setPendingPairing({ pairingId, pairingSecret, origin: new URL(serverUrl).origin })

  chrome.tabs.create({ url: connectUrl })
  return pollPairingStatus(serverUrl, pairingId, pairingSecret)
}

export async function pollPairingStatus(
  serverUrl,
  pairingId,
  pairingSecret,
  { maxWaitMs = 5 * 60 * 1000, pollIntervalMs = 1500, pollTimeoutMs = 15_000 } = {}
) {
  const deadline = Date.now() + maxWaitMs
  const statusUrl = new URL(`/api/ext/v1/nerve/extension/connect/${pairingId}`, serverUrl)

  while (Date.now() < deadline) {
    await delay(pollIntervalMs)
    const remaining = deadline - Date.now()
    if (remaining <= 0) break

    const controller = typeof AbortController === "function" ? new AbortController() : null
    let timer = null
    if (controller) {
      timer = setTimeout(() => {
        controller.abort(new Error("pairing-poll-timeout"))
      }, Math.min(pollTimeoutMs, remaining))
      timer?.unref?.()
    }

    let response
    let payload
    try {
      const pollOnce = async (nonceToUse) => {
        const headers = { Accept: "application/json", "X-Pairing-Secret": pairingSecret }
        const proof = await createDpopProof({
          method: "GET",
          url: statusUrl.toString(),
          nonce: nonceToUse
        })
        if (!proof) {
          throw new Error("Could not generate DPoP proof for pairing.")
        }
        headers.DPoP = proof
        const resp = await fetch(statusUrl.toString(), {
          headers,
          ...(controller ? { signal: controller.signal } : {})
        })
        const nextNonce = rememberNonce(serverUrl, resp)
        const json = resp.status === 202 ? null : await resp.json().catch(() => null)
        return { resp, json, nextNonce }
      }

      let attempt = await pollOnce(getCachedNonce(serverUrl))
      if (attempt.nextNonce && isUseDpopNonceError(attempt.resp, attempt.json)) {
        attempt = await pollOnce(attempt.nextNonce)
      }
      response = attempt.resp
      payload = attempt.json

      if (response.status === 202) {
        continue
      }
    } catch (error) {
      if (error?.name === "AbortError" || controller?.signal?.aborted) {
        continue
      }
      throw error
    } finally {
      if (timer !== null) clearTimeout(timer)
    }

    if (!response.ok) {
      throw new Error(payload?.error || `Connection failed (${response.status}).`)
    }

    if (payload?.status === "connected" && payload.token) {
      const rawUsername = payload.user?.username || payload.username || ""
      const encryptedIdentity =
        payload.user?.encrypted_identity || payload.encrypted_identity || null
      const monarchMode = Boolean(
        payload.user?.monarch_mode ||
          payload.monarch_mode ||
          encryptedIdentity ||
          isMonarchPseudonym(rawUsername)
      )
      return {
        token: payload.token,
        dpopBound: Boolean(payload.dpop_bound),
        username: sanitizeDisplayUsername(rawUsername, { monarchMode }),
        encryptedIdentity,
        monarchMode,
        theme: payload.user?.theme || payload.theme || null,
        userId:
          normalizeUserId(payload.user?.id ?? payload.user?.user_id ?? payload.user_id) || null
      }
    }
  }

  throw new Error("Website connection timed out. Try connecting again.")
}

function websitePairingUrl(serverUrl, pairingId, stateValue) {
  const url = new URL("/account/nerve/extension/connect", serverUrl)
  url.searchParams.set("pairing_id", pairingId)
  url.searchParams.set("state", stateValue)
  return url.toString()
}

function randomState() {
  return randomHex(16)
}

function randomHex(byteCount) {
  const bytes = new Uint8Array(byteCount)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function handleTransparencyAudit() {
  if (!refs.auditButton || !refs.auditSummary || !refs.auditResults) return
  setBusy(refs.auditButton, true)
  refs.auditSummary.classList.remove("hidden")
  refs.auditSummary.textContent = "Running independent cryptographic audit..."
  refs.auditResults.classList.add("hidden")
  refs.auditResults.replaceChildren()

  try {
    const rawUrl = currentServerUrl() || "https://elektrine.com"
    const origin = normalizeServerUrl(rawUrl)
    const report = await runNerveTransparencyAudit(origin)
    const { pass, warn, fail, total } = report.summary
    refs.auditSummary.textContent =
      fail > 0
        ? `${fail} of ${total} checks FAILED on ${report.origin} (${pass} passed, ${warn} notes, ${report.durationMs}ms)`
        : `Verified ${pass}/${total} checks on ${report.origin} (${warn} notes, ${report.durationMs}ms)`

    for (const check of report.checks) {
      const li = document.createElement("li")
      li.textContent = `[${check.status.toUpperCase()}] ${check.title}: ${check.summary}`
      refs.auditResults.appendChild(li)
    }
    refs.auditResults.classList.remove("hidden")
    setStatus(
      fail > 0 ? `Transparency audit found ${fail} failure(s).` : "Transparency audit verified.",
      fail > 0 ? "error" : "success"
    )
  } catch (error) {
    refs.auditSummary.textContent = `Audit failed: ${error?.message || String(error)}`
    setStatus(error?.message || "Audit failed.", "error")
  } finally {
    setBusy(refs.auditButton, false)
  }
}
