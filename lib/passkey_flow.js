import { createEntry, getEntry, updateEntry } from "./api.js"
import { decryptValue, isClientPayload, nerveRowBoundAad } from "./crypto.js"
import {
  createPasskey,
  matchingPasskeys,
  passkeyAssociatedData,
  rpIdAllowed,
  signAssertion,
  unsupportedRequest,
  withPasskey
} from "./passkey.js"
import { isOfficialElektrineOrigin, sameNormalizedOrigin } from "./release_key.js"
import { registrableDomain } from "./psl.js"
import { originFromUrl, safeHost } from "./url.js"
import {
  detectRowEnvelopeVersion,
  normalizeUserId,
  openMetadata,
  openSecrets,
  resolveUserId,
  sealItem
} from "./vault.js"

const FALLBACK = { action: "fallback" }
const CANCEL = { action: "cancel" }
const PROMPT_SIZE = { width: 420, height: 600 }
const MAX_ABANDONED_PER_TAB = 64

/**
 * Passkey requests from pages. Nerve answers only when it can: passkeys on,
 * the extension connected, a request it supports, and (for a sign-in) a
 * saved passkey for the site. Everything else goes back to the browser.
 */
export function createPasskeyFlow({
  getNerveSession,
  unlockSession,
  getSettings,
  passkeysEnabled,
  passkeyEntries,
  hasSavedPasskeys = null,
  onPasskeysChanged = null
}) {
  // `${tabId}:${pageRequestId}` -> the open request and its prompt window.
  const requests = new Map()
  // tabId -> bounded Set of request keys the page gave up on before their prompt opened.
  const abandonedByTab = new Map()

  function markAbandoned(tabId, key) {
    let tabSet = abandonedByTab.get(tabId)
    if (!tabSet) {
      tabSet = new Set()
      abandonedByTab.set(tabId, tabSet)
    }
    if (tabSet.has(key)) {
      tabSet.delete(key)
    } else if (tabSet.size >= MAX_ABANDONED_PER_TAB) {
      const oldest = tabSet.values().next().value
      if (oldest !== undefined) tabSet.delete(oldest)
    }
    tabSet.add(key)
  }

  function consumeAbandoned(tabId, key) {
    const tabSet = abandonedByTab.get(tabId)
    if (!tabSet || !tabSet.delete(key)) return false
    if (tabSet.size === 0) abandonedByTab.delete(tabId)
    return true
  }

  function clearTab(tabId) {
    abandonedByTab.delete(tabId)
    for (const [key, open] of requests) {
      if (open.tabId === tabId) finish(key, CANCEL)
    }
  }

  async function request(sender, message) {
    const origin = originFromUrl(sender.url)
    const kind = message.kind
    const options = message.options || {}

    if (!(await passkeysEnabled())) return FALLBACK

    const settings = await getSettings()

    if (!settings.serverUrl || !settings.apiToken) return FALLBACK
    // Elektrine's own sign-in and vault unlock keep using the browser.
    if (
      sameNormalizedOrigin(settings.serverUrl, origin) ||
      (isOfficialElektrineOrigin(settings.serverUrl) && isOfficialElektrineOrigin(origin))
    ) {
      return FALLBACK
    }

    const rpId = ((kind === "create" ? options.rp?.id : options.rpId) || safeHost(origin)).toLowerCase()

    // Never intercept passkeys targeting Elektrine's own rpId (e.g. from a companion subdomain).
    if (
      rpId &&
      isOfficialElektrineOrigin(settings.serverUrl) &&
      isOfficialElektrineOrigin(`https://${rpId}`)
    ) {
      return FALLBACK
    }

    if (!rpIdAllowed(rpId, origin) || unsupportedRequest(kind, options)) return FALLBACK
    if (kind === "create" && message.conditional) return FALLBACK

    const session = await getNerveSession()

    if (session.status !== "ready" && session.status !== "locked") return FALLBACK

    if (kind === "get" && session.status === "ready") {
      // Per WebAuthn conditional mediation spec, ignore allowCredentials so pages
      // cannot silently probe arbitrary credentialIds without user interaction.
      const allowCredentials = message.conditional ? [] : options.allowCredentials
      const candidates = await candidatesFor(session, rpId, allowCredentials, {
        discoverableOnly: Boolean(message.conditional)
      })
      if (!candidates.length) return FALLBACK
      if (message.conditional) return { action: "offer", rpId }
    } else if (kind === "get") {
      // While locked, Nerve cannot tell which site its passkeys are for.
      // Ask only someone who keeps passkeys in Nerve, and never for autofill.
      if (message.conditional) return FALLBACK
      const hasPasskeys =
        typeof hasSavedPasskeys === "function"
          ? await hasSavedPasskeys(session)
          : (await passkeyEntries(session)).some((entry) => hasLegacyPasskeyEnvelope(entry))
      if (!hasPasskeys) return FALLBACK
    }

    return openPrompt({
      key: `${sender.tab.id}:${message.id}`,
      tabId: sender.tab.id,
      kind,
      origin,
      rpId,
      options
    })
  }

  // One prompt per tab: a page that asks again replaces its earlier request.
  async function openPrompt(request) {
    if (consumeAbandoned(request.tabId, request.key)) return { action: "aborted" }

    for (const [key, open] of requests) {
      if (open.tabId === request.tabId) finish(key, CANCEL)
    }

    return new Promise((resolve) => {
      requests.set(request.key, { ...request, resolve, windowId: null, userVerified: false })

      const url = chrome.runtime.getURL(`passkey.html?request=${encodeURIComponent(request.key)}`)

      chrome.windows.create({ url, type: "popup", focused: true, ...PROMPT_SIZE }, (window) => {
        const open = requests.get(request.key)

        if (chrome.runtime.lastError || !window) {
          requests.delete(request.key)
          resolve(FALLBACK)
          return
        }

        if (open) open.windowId = window.id
        else chrome.windows.remove(window.id, () => void chrome.runtime.lastError)
      })
    })
  }

  function finish(key, reply) {
    const open = requests.get(key)
    if (!open) return

    requests.delete(key)

    if (open.windowId) {
      chrome.windows.remove(open.windowId, () => void chrome.runtime.lastError)
    }

    // The browser's own prompt needs the page focused again.
    if (reply.action === "fallback") focusTab(open.tabId)

    open.resolve(reply)
  }

  function abort(sender, id) {
    const tabId = sender.tab.id
    const key = `${tabId}:${id}`

    if (requests.has(key)) finish(key, { action: "aborted" })
    else markAbandoned(tabId, key)

    return { aborted: true }
  }

  function windowClosed(windowId) {
    for (const [key, open] of requests) {
      if (open.windowId === windowId) {
        open.windowId = null
        finish(key, CANCEL)
      }
    }
  }

  function requiresUserVerification(open) {
    if (open.kind === "create") {
      return open.options?.authenticatorSelection?.userVerification === "required"
    }
    return open.options?.userVerification === "required"
  }

  async function promptDetails(key) {
    const open = requireRequest(key)
    const session = await getNerveSession()
    const uvRequired = requiresUserVerification(open)
    const details = {
      kind: open.kind,
      rpId: open.rpId,
      origin: open.origin,
      userName: open.options.user?.name || "",
      status: uvRequired && !open.userVerified ? "locked" : session.status,
      userVerificationRequired: uvRequired,
      userVerified: Boolean(open.userVerified)
    }

    if (details.status !== "ready") return details

    if (open.kind === "create") {
      return {
        ...details,
        entries: session.entries
          .filter((entry) => hostMatchesRpId(safeHost(entry.website), open.rpId))
          .map((entry) => ({ id: entry.id, title: entry.title, login_username: entry.login_username }))
      }
    }

    return {
      ...details,
      candidates: (await candidatesFor(session, open.rpId, open.options.allowCredentials)).map(
        ({ entry, record }) => ({
          entryId: entry.id,
          credentialId: record.credentialId,
          title: entry.title,
          userName: record.userName || record.userDisplayName || entry.login_username || ""
        })
      )
    }
  }

  async function promptUnlock(key, passphrase) {
    const open = requireRequest(key)
    await unlockSession(passphrase)
    open.userVerified = true
    return promptDetails(key)
  }

  async function promptResolve(key, choice = {}) {
    const open = requireRequest(key)

    if (choice.action === "fallback" || choice.action === "cancel") {
      finish(key, choice.action === "fallback" ? FALLBACK : CANCEL)
      return { done: true }
    }

    const session = await getNerveSession()

    if (session.status !== "ready") throw new Error("Unlock Elektrine first.")
    if (requiresUserVerification(open) && !open.userVerified) {
      throw new Error("User verification is required for this passkey request.")
    }

    const reply =
      open.kind === "create"
        ? await savePasskey(session, open, choice.entryId || null)
        : await usePasskey(session, open, choice)

    finish(key, reply)
    return { done: true }
  }

  async function savePasskey(session, open, entryId) {
    const excluded = new Set((open.options.excludeCredentials || []).map((credential) => credential.id))

    if (excluded.size) {
      const saved = await candidatesFor(session, open.rpId, [])

      if (saved.some(({ record }) => excluded.has(record.credentialId))) {
        return {
          action: "error",
          name: "InvalidStateError",
          message: "A passkey for this account is already saved in Elektrine."
        }
      }
    }

    const { record, credential } = await createPasskey({
      origin: open.origin,
      options: { ...open.options, rp: { ...open.options.rp, id: open.rpId } },
      userVerified: Boolean(open.userVerified)
    })

    if (entryId) {
      const { entry } = await getEntry(session.settings, entryId)
      const userId = await resolveUserId(
        session.settings,
        entry?.user_id ?? entry?.uid ?? session.userId
      )
      // Saving over metadata, secrets, or passkeys that did not decrypt would destroy them.
      const openedEntry = await openMetadata(entry, session.key, userId)
      const secrets = await openSecrets(openedEntry, session.key, userId)
      const records = await openPasskeys(entry, session.key, { strict: true, userId })
      const prevRev = Number(entry.revision) || 1
      const nextRev = prevRev + 1
      const publicId = entry.public_id || entry.rid || crypto.randomUUID()

      const sealed = await sealItem(session.key, {
        metadata: openedEntry.meta,
        password: secrets.password,
        notes: secrets.notes,
        extras: secrets.extras,
        passkeys: withPasskey(records, record),
        public_id: publicId,
        revision: nextRev,
        user_id: userId,
        settings: session.settings
      })

      await updateEntry(session.settings, entry.id ?? entryId, {
        ...sealed,
        expected_revision: prevRev
      })
    } else {
      const userId = await resolveUserId(session.settings, session.userId)
      const metadata = {
        type: "login",
        title: open.options.rp?.name || open.rpId,
        login_username: open.options.user?.name || "",
        website: `https://${open.rpId}`
      }

      const sealed = await sealItem(session.key, {
        metadata,
        password: "",
        notes: "",
        extras: {},
        passkeys: [record],
        revision: 1,
        user_id: userId,
        settings: session.settings
      })

      await createEntry(session.settings, sealed)
    }

    if (typeof onPasskeysChanged === "function") {
      await Promise.resolve(onPasskeysChanged(session)).catch(() => {})
    }

    return { action: "result", credential }
  }

  async function usePasskey(session, open, choice) {
    const candidate = (await candidatesFor(session, open.rpId, open.options.allowCredentials)).find(
      ({ entry, record }) => entry.id === choice.entryId && record.credentialId === choice.credentialId
    )

    if (!candidate) throw new Error("That passkey is not saved for this site.")

    return {
      action: "result",
      credential: await signAssertion({
        record: candidate.record,
        origin: open.origin,
        options: open.options,
        userVerified: Boolean(open.userVerified)
      })
    }
  }

  function ping(key) {
    return { open: requests.has(key) }
  }

  function requireRequest(key) {
    const open = requests.get(key)
    if (!open) throw new Error("This passkey request has ended.")
    return open
  }

  async function candidatesFor(session, rpId, allowCredentials, { discoverableOnly = false } = {}) {
    const candidates = []
    const fallbackUid = normalizeUserId(
      session.userId ?? session.settings?.userId ?? session.settings?.user_id
    )

    for (const entry of await passkeyEntries(session)) {
      if (entry?.meta && entry.meta.has_passkey === false) continue
      const uid = normalizeUserId(entry?.user_id ?? entry?.uid) || fallbackUid
      for (const record of matchingPasskeys(await openPasskeys(entry, session.key, { userId: uid }), rpId, allowCredentials)) {
        if (discoverableOnly && record.discoverable === false) continue
        candidates.push({ entry, record })
      }
    }

    return candidates
  }

  return { request, abort, clearTab, windowClosed, promptDetails, promptUnlock, promptResolve, ping }
}

export async function openPasskeys(entry, key, { strict = false, userId = null } = {}) {
  if (!entry?.encrypted_passkeys) return []

  let payload = entry.encrypted_passkeys
  if (typeof payload === "string") {
    try {
      payload = JSON.parse(payload)
    } catch (_err) {
      if (strict) throw new Error("This entry's saved passkeys could not be decrypted.")
      return []
    }
  }

  if (!isClientPayload(payload)) {
    if (strict) throw new Error("This entry's saved passkeys could not be decrypted.")
    return []
  }

  if (detectRowEnvelopeVersion(entry).mixed) {
    if (strict) throw new Error("Mixed v2/v3 envelope versions across Nerve entry columns.")
    return []
  }

  const version = Number(payload.version) || 2
  try {
    if (version >= 3) {
      const publicId = entry.public_id || entry.rid || ""
      const uid = normalizeUserId(userId ?? entry.user_id ?? entry.uid)
      const revision = Number(entry.revision) || 1
      if (!publicId || !uid) {
        throw new Error("Missing row-bound AAD context for v3 passkeys.")
      }
      const aad = nerveRowBoundAad({
        field: "encrypted_passkeys",
        rid: publicId,
        uid,
        revision
      })
      const records = JSON.parse(await decryptValue(payload, key, aad))
      if (Array.isArray(records)) return records
    } else {
      const records = JSON.parse(await decryptValue(payload, key, passkeyAssociatedData()))
      if (Array.isArray(records)) return records
    }
  } catch (_error) {
    // Handled below: never fall back from v3 to legacy passkeyAssociatedData().
  }

  if (strict) throw new Error("This entry's saved passkeys could not be decrypted.")
  return []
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
  if (!isClientPayload(payload)) return false
  return (Number(payload.version) || 2) < 3
}

function hostMatchesRpId(host, rpId) {
  const cleanHost = String(host || "").toLowerCase().replace(/\.+$/, "")
  const cleanRpId = String(rpId || "").toLowerCase().replace(/\.+$/, "")
  if (!cleanHost || !cleanRpId) return false
  if (cleanHost === cleanRpId) return true
  if (!cleanHost.endsWith(`.${cleanRpId}`)) return false
  const hostReg = registrableDomain(cleanHost)
  const rpReg = registrableDomain(cleanRpId)
  return Boolean(hostReg && rpReg && hostReg === rpReg)
}

function focusTab(tabId) {
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab) return

    chrome.windows.update(tab.windowId, { focused: true }, () => void chrome.runtime.lastError)
    chrome.tabs.update(tabId, { active: true }, () => void chrome.runtime.lastError)
  })
}
