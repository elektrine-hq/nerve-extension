import {
  createDpopProof,
  getCachedNonce,
  isUseDpopNonceError,
  rememberNonce
} from "./dpop.js"

function isLoopbackHostname(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]"
}

export function isOnionHostname(hostname) {
  const clean = String(hostname || "").toLowerCase().replace(/\.$/, "")
  return clean.endsWith(".onion") && clean.length > ".onion".length
}

function hasProtocol(value) {
  return /^[a-z][a-z\d+.-]*:\/\//i.test(value)
}

function coerceLocalDevelopmentUrl(value) {
  if (hasProtocol(value)) {
    return value
  }

  if (/^(localhost|127\.0\.0\.1)(:\d+)?(\/.*)?$/i.test(value)) {
    return `http://${value}`
  }

  if (/^\[::1\](:\d+)?(\/.*)?$/i.test(value)) {
    return `http://${value}`
  }

  if (/^[a-z0-9.-]+\.onion(:\d+)?(\/.*)?$/i.test(value)) {
    return `http://${value}`
  }

  return value
}

export function normalizeServerUrl(value) {
  const trimmed = coerceLocalDevelopmentUrl((value || "").trim())

  if (!trimmed) {
    throw new Error("Server URL is required.")
  }

  let url

  try {
    url = new URL(trimmed)
  } catch (_error) {
    throw new Error("Enter a valid server URL, including https://, http://*.onion, or http://localhost.")
  }

  const isAllowedHttpServer =
    url.protocol === "http:" && (isLoopbackHostname(url.hostname) || isOnionHostname(url.hostname))

  if (url.protocol !== "https:" && !isAllowedHttpServer) {
    throw new Error("Server URL must start with https://, or use http:// for .onion or localhost.")
  }

  url.pathname = url.pathname.replace(/\/+$/, "")
  url.hash = ""
  url.search = ""

  return url.toString().replace(/\/+$/, "")
}

async function parseJson(response) {
  try {
    return await response.json()
  } catch (_error) {
    return null
  }
}

function errorMessage(payload, response, options = {}) {
  const code = payload?.error?.code
  const message = payload?.error?.message || payload?.error || payload?.message

  if (options.auth === false) {
    return typeof message === "string" && message.trim() ? message : `Request failed (${response.status}).`
  }

  if (
    response.status === 401 ||
    code === "invalid_token" ||
    code === "token_revoked" ||
    code === "token_expired" ||
    code === "invalid_token_format" ||
    code === "missing_token"
  ) {
    if (code === "token_expired") {
      return "Your sign-in expired. Sign in again."
    }

    if (code === "token_revoked" || code === "invalid_token") {
      return "Your sign-in is no longer valid, which happens after a password change. Sign in again."
    }

    if (typeof message === "string" && message.trim()) {
      return `${message} Sign in again if this keeps failing.`
    }

    return "Not signed in. Sign in again."
  }

  if (typeof message === "string" && message.trim()) {
    return message
  }

  return `Request failed (${response.status}).`
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000

async function fetchWithTimeout(url, fetchOptions, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS, externalSignal = null) {
  const effectiveTimeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : DEFAULT_REQUEST_TIMEOUT_MS
  const controller = typeof AbortController === "function" ? new AbortController() : null
  let timer = null
  const onExternalAbort = () => controller?.abort(externalSignal.reason)

  if (controller) {
    if (externalSignal?.aborted) {
      controller.abort(externalSignal.reason)
    } else if (externalSignal && typeof externalSignal.addEventListener === "function") {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true })
    }
    timer = setTimeout(() => {
      controller.abort(new Error("request-timeout"))
    }, effectiveTimeout)
    timer?.unref?.()
  }

  const cleanup = () => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
    if (externalSignal && typeof externalSignal.removeEventListener === "function") {
      externalSignal.removeEventListener("abort", onExternalAbort)
    }
  }

  try {
    const response = await fetch(url, controller ? { ...fetchOptions, signal: controller.signal } : fetchOptions)
    return { response, cleanup }
  } catch (error) {
    cleanup()
    throw error
  }
}

export async function request(settings, path, options = {}) {
  const serverUrl = normalizeServerUrl(settings.serverUrl)
  const token = ((options.token ?? settings.apiToken) || "").trim()
  const method = (options.method || "GET").toUpperCase()
  const fullUrl = `${serverUrl}${path}`
  const useDpopAuth = options.auth !== false && Boolean(options.dpopBound ?? settings.dpopBound)
  const attachDpopIssuance = options.auth === false && options.attachDpopIssuance === true

  if (options.auth !== false && !token) {
    throw new Error("Not signed in. Sign in from the toolbar button.")
  }

  const executeAttempt = async (nonceToUse) => {
    const headers = {
      Accept: "application/json"
    }

    const fetchOptions = {
      method,
      headers
    }

    if (options.auth !== false) {
      if (useDpopAuth) {
        const proof = await createDpopProof({
          method,
          url: fullUrl,
          accessToken: token,
          nonce: nonceToUse
        })
        if (!proof) {
          throw new Error("Could not generate DPoP proof for bound API token.")
        }
        headers.Authorization = `DPoP ${token}`
        headers.DPoP = proof
      } else {
        headers.Authorization = `Bearer ${token}`
      }
    } else if (attachDpopIssuance) {
      const proof = await createDpopProof({
        method,
        url: fullUrl,
        nonce: nonceToUse
      })
      if (!proof) {
        throw new Error("Could not generate DPoP proof for token issuance.")
      }
      headers.DPoP = proof
    }

    if (options.formData !== undefined) {
      fetchOptions.body = options.formData
    } else if (options.body !== undefined) {
      headers["Content-Type"] = "application/json"
      fetchOptions.body = JSON.stringify(options.body)
    }

    let response
    let cleanup = () => {}

    try {
      ;({ response, cleanup } = await fetchWithTimeout(
        fullUrl,
        fetchOptions,
        options.timeoutMs,
        options.signal
      ))
    } catch (_error) {
      throw new Error("Could not reach the Elektrine server.")
    }

    let payload
    try {
      payload = await parseJson(response)
    } finally {
      cleanup()
    }

    const freshNonce = rememberNonce(serverUrl, response)
    return { response, payload, freshNonce }
  }

  let { response, payload, freshNonce } = await executeAttempt(getCachedNonce(serverUrl))

  if (
    (useDpopAuth || attachDpopIssuance) &&
    freshNonce &&
    isUseDpopNonceError(response, payload)
  ) {
    ;({ response, payload } = await executeAttempt(freshNonce))
  }

  if (!response.ok) {
    const error = new Error(errorMessage(payload, response, options))
    error.status = response.status
    error.reason = payload?.reason
    throw error
  }

  return payload?.data ?? payload
}

export function listEntries(settings) {
  return request(settings, "/api/ext/v1/nerve/entries?limit=100")
}

export function getVaultStatus(settings) {
  return request(settings, "/api/ext/v1/nerve/vault/status")
}

export function getAuthMe(settings, options = {}) {
  return request(settings, "/api/auth/me", options)
}

const PAGE_SIZE = 100
const MAX_PAGES = 200

// Every entry, a page at a time. The reply is the first page's with all the
// entries; `secrets` adds each entry's ciphertext for the health report.
export async function listAllEntries(settings, { secrets = false } = {}) {
  const extra = secrets ? "&secrets=true" : ""
  let first = null
  const entries = []

  for (let page = 0; page < MAX_PAGES; page += 1) {
    const data = await request(
      settings,
      `/api/ext/v1/nerve/entries?limit=${PAGE_SIZE}&offset=${page * PAGE_SIZE}${extra}`
    )
    const batch = Array.isArray(data?.entries) ? data.entries : []

    first = first || data
    entries.push(...batch)

    if (batch.length < PAGE_SIZE) break
  }

  return { ...first, entries }
}

// Paginates all entries because v3 rows always carry a non-null encrypted_passkeys
// envelope, so ?passkeys=true&limit=1000 hits every v3 row and truncates >1000 rows.
export function listPasskeyEntries(settings) {
  return listAllEntries(settings)
}

export function getEntry(settings, entryId) {
  return request(settings, `/api/ext/v1/nerve/entries/${entryId}`)
}

export function createEntry(settings, attrs) {
  return request(settings, "/api/ext/v1/nerve/entries", {
    method: "POST",
    body: {
      entry: attrs
    }
  })
}

export function updateEntry(settings, entryId, attrs) {
  return request(settings, `/api/ext/v1/nerve/entries/${entryId}`, {
    method: "PUT",
    body: {
      entry: attrs
    }
  })
}

// The server's encrypted backup: ciphertext only, restorable on Elektrine.
export function exportBackup(settings) {
  return request(settings, "/api/ext/v1/nerve/export")
}

export function deleteEntry(settings, entryId) {
  return request(settings, `/api/ext/v1/nerve/entries/${entryId}`, { method: "DELETE" })
}

export function listEngramProjects(settings) {
  return request(settings, "/api/ext/v1/engram/projects")
}

export function createEngramSource(settings, attrs) {
  return request(settings, "/api/ext/v1/engram/sources", {
    method: "POST",
    body: {
      source: attrs
    }
  })
}

export function createEngramFileSource(settings, file, attrs = {}) {
  const formData = new FormData()
  const filename = file?.name || attrs.title || "engram-file"

  formData.append("source[file]", file, filename)

  for (const [key, value] of Object.entries(attrs)) {
    appendFormValue(formData, `source[${key}]`, value)
  }

  return request(settings, "/api/ext/v1/engram/sources", {
    method: "POST",
    formData
  })
}

function appendFormValue(formData, field, value) {
  if (value === undefined || value === null || value === "") {
    return
  }

  if (Array.isArray(value)) {
    value.forEach((item) => appendFormValue(formData, `${field}[]`, item))
    return
  }

  if (typeof value === "object") {
    for (const [nestedKey, nestedValue] of Object.entries(value)) {
      appendFormValue(formData, `${field}[${nestedKey}]`, nestedValue)
    }
    return
  }

  formData.append(field, value)
}

export function isPersonalAccessToken(token) {
  return ((token || "").trim()).startsWith("ekt_")
}

export function loginWithAccount(serverUrl, username, password, options = {}) {
  return request(
    { serverUrl, apiToken: "" },
    "/api/auth/login",
    {
      method: "POST",
      auth: false,
      attachDpopIssuance: true,
      body: {
        username,
        password,
        ...options
      }
    }
  )
}

export function srpChallenge(serverUrl, username, extraBody = {}) {
  return request({ serverUrl, apiToken: "" }, "/api/auth/srp/challenge", {
    method: "POST",
    auth: false,
    body: { username, ...extraBody }
  })
}

export function srpVerify(serverUrl, body) {
  return request({ serverUrl, apiToken: "" }, "/api/auth/srp/verify", {
    method: "POST",
    auth: false,
    attachDpopIssuance: true,
    body
  })
}

export function opaqueParams(serverUrl) {
  return request({ serverUrl, apiToken: "" }, "/api/auth/opaque/params", {
    method: "GET",
    auth: false
  })
}

export function opaqueVerify(serverUrl, body) {
  return request({ serverUrl, apiToken: "" }, "/api/auth/opaque/verify", {
    method: "POST",
    auth: false,
    attachDpopIssuance: true,
    body
  })
}

export function opaqueConfirm(settings, ke1, pqCt = null) {
  const path = isPersonalAccessToken(settings?.apiToken)
    ? "/api/ext/v1/auth/opaque/confirm"
    : "/api/auth/opaque/confirm"
  return request(settings, path, {
    method: "POST",
    body: pqCt ? { ke1, pq_ct: pqCt } : { ke1 }
  })
}

export function opaqueConfirmVerify(settings, challengeId, ke3) {
  if (!challengeId || !ke3) return Promise.resolve(null)
  const path = isPersonalAccessToken(settings?.apiToken)
    ? "/api/ext/v1/auth/opaque/confirm"
    : "/api/auth/opaque/confirm"
  return request(settings, path, {
    method: "POST",
    body: { challenge_id: challengeId, ke3 }
  })
}

export function logoutWithAccount(settings) {
  // Revokes this browser's extension token on the server, not just here.
  if (isPersonalAccessToken(settings.apiToken)) {
    return request(settings, "/api/ext/v1/nerve/extension/token", { method: "DELETE" })
  }

  return request(settings, "/api/auth/logout", {
    method: "POST"
  })
}
