(function codeVerifyContentScript() {
  const EXECUTABLE_TYPES = [
    "",
    "module",
    "importmap",
    "speculationrules",
    "text/javascript",
    "application/javascript",
    "text/ecmascript",
    "application/ecmascript",
    "application/x-javascript",
    "text/x-javascript",
    "application/x-ecmascript",
    "text/x-ecmascript",
    "text/jscript",
    "text/livescript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5"
  ]
  const LINK_SELECTOR =
    "link[rel~='stylesheet'], link[rel='modulepreload'], link[rel='preload'][as='script'], link[rel='preload'][as='worker'], link[rel='preload'][href*='.wasm']"
  const NON_CODE_LINK_SELECTOR =
    "link[rel='manifest'], link[rel~='icon'], link[rel='apple-touch-icon'], link[rel='mask-icon'], link[rel='preload'][as='font'], link[rel='preload'][as='image']"
  const NON_CODE_LINK_RELS = new Set([
    "manifest",
    "icon",
    "shortcut",
    "apple-touch-icon",
    "mask-icon"
  ])
  const NON_CODE_PRELOAD_AS = new Set(["font", "image"])
  const NON_CODE_LINK_PATHS = new Set(["/site.webmanifest", "/favicon.ico"])
  const NON_CODE_MEDIA_FONT_RE = /\.(?:webp|png|jpe?g|gif|avif|svg|ico|woff2?|ttf|otf)(\?|$)/i
  const WASM_META_SELECTOR = "meta[name='elektrine-wasm-integrity']"
  const SENSITIVE_INPUT_SELECTOR = [
    "input[type='password']",
    "[data-vault-unlock-input]",
    "[data-soma-unlock-input]",
    "[data-engram-master-unlock-input]",
    "[data-private-mailbox-passphrase]",
    "[data-private-mailbox-master-unlock-input]",
    "[data-elektrined-secret-input]",
    "[data-monarch-password-input]",
    "#vault-recover-code",
    "#vault-setup-password",
    "#vault-newCode-password"
  ].join(", ")
  const UNSAFE_URL_SCHEMES = /^(?:javascript|data|blob):/i
  const URL_SCHEME_STRIP_RE = /[\u0000-\u001F\u007F\s]+/g
  const FORBIDDEN_PASSWORD_PHX_ATTRS = new Set([
    "phx-submit",
    "phx-click",
    "phx-click-away",
    "phx-change",
    "phx-blur",
    "phx-focus",
    "phx-keyup",
    "phx-keydown",
    "phx-trigger-action",
    "phx-auto-recover"
  ])
  const ALLOWED_SENSITIVE_PHX_ATTRS = new Set([
    "phx-update",
    "phx-hook",
    "phx-feedback-for",
    "phx-debounce",
    "phx-throttle",
    "phx-disable-with",
    "phx-mounted",
    "phx-remove",
    "phx-disconnected",
    "phx-connected",
    "phx-track-static",
    "phx-no-format",
    "phx-page-loading"
  ])
  const SENSITIVE_INPUT_ATTRS = [
    "data-vault-unlock-input",
    "data-soma-unlock-input",
    "data-engram-master-unlock-input",
    "data-private-mailbox-passphrase",
    "data-private-mailbox-master-unlock-input",
    "data-elektrined-secret-input",
    "data-monarch-password-input"
  ]
  const SENSITIVE_INPUT_IDS = new Set([
    "vault-recover-code",
    "vault-setup-password",
    "vault-newCode-password"
  ])
  const EXPECTED_AUTH_CRYPTO_HOOKS = new Set([
    "SrpLogin",
    "RegisterVault",
    "RegisterVaultHook",
    "AuthForm",
    "SrpConfirm",
    "ElektrinedConnect",
    "MonarchUpgrade",
    "RecoveryPhraseReset"
  ])
  const EXPECTED_AUTH_CRYPTO_FORM_ATTRS = [
    "data-elektrine-crypto-form",
    "data-srp-login-form",
    "data-srp-reset-form",
    "data-private-mailbox-login-form",
    "data-private-mailbox-password-form"
  ]
  const CSS_ATTR_EXFIL_SELECTOR_RE =
    /(?:input\s*\[\s*value\b|\[\s*value\s*(?:\^=|\$=|\*=|~=|!=|=))/i
  const CSS_URL_CALL_RE = /(?:\burl|(?:^|[^a-z0-9_])(?:-webkit-)?image-set)\s*\(/i
  const DEBOUNCE_MS = 200
  const MAX_SCHEDULE_WAIT_MS = 500

  const encoder = new TextEncoder()
  const discoveredTags = new Map()
  const discoveredInlineTexts = new Set()
  const discoveredInlineHashes = new Set()
  const discoveredResources = new Map()
  const discoveredInlineHandlers = new Set()
  const discoveredUnsafeUrls = new Set()
  const observedShadowRoots = new WeakSet()
  const observedPerfResources = []
  let activePerformanceObserver = null
  let activeMutationObserver = null
  let discoveredWasmMetaJson = null
  let discoveredWasmMetaMap = null
  let discoveredWasmMetaMalformed = false
  let discoveredImportMapJson = null
  let discoveredImportMapIntegrity = null
  let discoveredImportMapMalformed = false
  let discoveredModuleScriptBeforeImportMap = false
  let headCompletedNotified = Boolean(document?.body)

  let enabledState = null // null = pending, true = enabled, false = disabled
  let timer = null
  let timerIsImmediate = false
  let firstScheduledAt = null
  let reportInFlight = false
  let reportNeedsRerun = false
  let lockdownActive = false
  let lockdownProblems = []
  let lockdownListenersAttached = false
  let lockdownBannerEl = null
  let lockdownBannerRefs = null

  function stripControlAndWhitespace(value) {
    return String(value || "").replace(URL_SCHEME_STRIP_RE, "")
  }

  function message(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (response) => {
        void chrome.runtime.lastError
        resolve(response || {})
      })
    })
  }

  async function digest(algorithm, bytes) {
    const hash = new Uint8Array(await crypto.subtle.digest(algorithm, bytes))
    let binary = ""
    hash.forEach((byte) => {
      binary += String.fromCharCode(byte)
    })
    return btoa(binary)
  }

  function isSameHttpOrigin(url) {
    try {
      const parsed = new URL(url, location.href)
      return (parsed.protocol === "https:" || parsed.protocol === "http:") && parsed.origin === location.origin
    } catch (_err) {
      return false
    }
  }

  const CSS_TEXT_SECURITY_RE = /(?:^|;)\s*(?:-webkit-)?text-security\s*:\s*(?!none\b)[a-z-]+/i

  async function hashUrl(url, { isWorker = false } = {}) {
    if (navigator?.serviceWorker?.controller) {
      return "sha384-SW_CONTROLLED_REJECTED"
    }
    const timeoutMs = Number(globalThis.__ELEKTRINE_CODE_VERIFY_FETCH_TIMEOUT_MS) || 15_000
    const controller = typeof AbortController === "function" ? new AbortController() : null
    let timer = null
    if (controller) {
      timer = setTimeout(() => {
        controller.abort(new Error("code-verify-fetch-timeout"))
      }, timeoutMs)
      timer?.unref?.()
    }
    try {
      const response = await fetch(url, {
        cache: "force-cache",
        credentials: "same-origin",
        ...(controller ? { signal: controller.signal } : {})
      })
      if (response?.ok === false) return "sha384-FETCH_FAILED"
      const cacheControl = String(response?.headers?.get?.("cache-control") || "").toLowerCase()
      if (/\bno-store\b/.test(cacheControl)) return "sha384-NO_STORE_REJECTED"
      if (/\bno-cache\b|\bmust-revalidate\b|\bmax-age\s*=\s*0\b/.test(cacheControl)) {
        return "sha384-UNCACHEABLE_REJECTED"
      }
      const vary = String(response?.headers?.get?.("vary") || "").toLowerCase()
      const varyTokens = vary
        .split(",")
        .map((token) => token.trim())
        .filter(Boolean)
      if (
        varyTokens.some(
          (token) =>
            token === "*" ||
            token === "sec-fetch-dest" ||
            token === "sec-fetch-mode" ||
            token === "accept"
        )
      ) {
        return "sha384-VARY_REJECTED"
      }
      if (isWorker) {
        const hasPositiveMaxAge = /\bmax-age\s*=\s*[1-9]\d*\b/.test(cacheControl)
        const hasImmutable = /\bimmutable\b/.test(cacheControl)
        if (!hasPositiveMaxAge && !hasImmutable) {
          return "sha384-WORKER_TOCTOU_REJECTED"
        }
      }
      return `sha384-${await digest("SHA-384", new Uint8Array(await response.arrayBuffer()))}`
    } catch (_err) {
      return "sha384-FETCH_ERROR"
    } finally {
      if (timer !== null) clearTimeout(timer)
    }
  }

  function resolveAttrUrl(raw) {
    if (typeof raw !== "string") return ""
    const trimmed = raw.trim()
    if (!trimmed) return ""
    try {
      return new URL(trimmed, location.href).href
    } catch (_err) {
      return trimmed
    }
  }

  function recordTag(rawUrl, integrity, options = {}) {
    const strippedRaw = stripControlAndWhitespace(rawUrl)
    const url = resolveAttrUrl(rawUrl)
    if (!url && !strippedRaw) return false
    if (UNSAFE_URL_SCHEMES.test(strippedRaw)) {
      discoveredUnsafeUrls.add(UNSAFE_URL_SCHEMES.test(url) ? url : strippedRaw)
    } else if (UNSAFE_URL_SCHEMES.test(url)) {
      discoveredUnsafeUrls.add(url)
    }
    if (!url) return false
    const suppressResource = options.suppressResource !== false
    const sriRequired = options.sriRequired !== false
    const nextIntegrity = suppressResource && integrity ? integrity : null
    const existing = discoveredTags.get(url)
    if (!existing) {
      discoveredTags.set(url, {
        url,
        integrity: nextIntegrity,
        hash: undefined,
        suppressResource,
        sriRequired
      })
      return true
    }

    let changed = false
    // Never upgrade existing.integrity from null/"" to a non-null string on DOM mutation.
    if (existing.integrity && (!nextIntegrity || existing.integrity !== nextIntegrity)) {
      existing.integrity = null
      existing.hash = undefined
      changed = true
    }
    // Once any script/enforced-link loads this URL, SRI remains required even if a
    // non-enforced preload tag also references it.
    if (sriRequired && !existing.sriRequired) {
      existing.sriRequired = true
      changed = true
    }
    if (!suppressResource && existing.suppressResource) {
      existing.suppressResource = false
      changed = true
    }
    return changed
  }

  function browserSupportsImportMapIntegrity() {
    const supportsImportMap =
      typeof HTMLScriptElement === "function" &&
      typeof HTMLScriptElement.supports === "function" &&
      HTMLScriptElement.supports("importmap")
    if (!supportsImportMap) return false

    const brands = navigator?.userAgentData?.brands
    if (Array.isArray(brands)) {
      for (const entry of brands) {
        const brand = String(entry?.brand || "")
        const major = Number.parseInt(String(entry?.version || ""), 10)
        if (!Number.isFinite(major)) continue
        if (/Chromium|Google Chrome|Microsoft Edge|Brave|Opera/i.test(brand) && major >= 127) {
          return true
        }
      }
    }

    const ua = String(navigator?.userAgent || "")
    const chromiumMatch = ua.match(/(?:Chrom(?:e|ium)|Edg|OPR)\/(\d+)/i)
    if (chromiumMatch) return Number.parseInt(chromiumMatch[1], 10) >= 127
    const firefoxMatch = ua.match(/Firefox\/(\d+)/i)
    if (firefoxMatch) return Number.parseInt(firefoxMatch[1], 10) >= 133
    const safariMatch = ua.match(/Version\/(\d+)(?:\.\d+)?\s+Safari\//i)
    if (safariMatch) return Number.parseInt(safariMatch[1], 10) >= 18
    return false
  }

  function inspectImportMapText(text) {
    if (!text) {
      if (!discoveredImportMapMalformed) {
        discoveredImportMapMalformed = true
        return true
      }
      return false
    }
    if (discoveredImportMapJson !== null && discoveredImportMapJson !== text) {
      if (!discoveredImportMapMalformed) {
        discoveredImportMapMalformed = true
        return true
      }
      return false
    }
    if (discoveredImportMapJson === text) return false

    discoveredImportMapJson = text
    try {
      const parsed = JSON.parse(text)
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        discoveredImportMapMalformed = true
        return true
      }
      const keys = Object.keys(parsed)
      if (keys.length !== 1 || keys[0] !== "integrity") {
        discoveredImportMapMalformed = true
        return true
      }
      const integrity = parsed.integrity
      if (!integrity || typeof integrity !== "object" || Array.isArray(integrity)) {
        discoveredImportMapMalformed = true
        return true
      }
      const cleanMap = {}
      for (const [k, v] of Object.entries(integrity)) {
        if (typeof k !== "string" || !k.trim() || typeof v !== "string" || !v.trim()) {
          discoveredImportMapMalformed = true
          return true
        }
        cleanMap[k] = v
      }
      discoveredImportMapIntegrity = cleanMap
    } catch (_err) {
      discoveredImportMapMalformed = true
    }
    return true
  }

  function inspectScriptNode(script) {
    // Browsers do NOT enforce SRI (`integrity`) on SVGScriptElement (`<svg><script href/xlink:href>`)
    // and ignore `src` on it. Reject any non-HTML <script> or any <script> carrying href/xlink:href.
    const ns = typeof script.namespaceURI === "string" ? script.namespaceURI : null
    const hasHrefAttr = Boolean(
      script.hasAttribute?.("href") ||
        script.hasAttribute?.("xlink:href") ||
        script.getAttribute?.("href") ||
        script.getAttribute?.("xlink:href") ||
        (script.href && (typeof script.href === "string" ? script.href : script.href.baseVal))
    )
    if ((ns && ns !== "http://www.w3.org/1999/xhtml") || hasHrefAttr) {
      const before = discoveredInlineHandlers.size
      discoveredInlineHandlers.add("svg:script")
      return discoveredInlineHandlers.size !== before
    }

    const rawType = typeof script.type === "string" ? script.type : (script.getAttribute?.("type") || "")
    // Strip MIME parameters (e.g. "; charset=utf-8") matching WHATWG HTML/MIME essence parsing.
    const type = rawType.split(";")[0].trim().toLowerCase()
    if (!EXECUTABLE_TYPES.includes(type)) return false

    const rawSrc = script.src || script.getAttribute?.("src") || ""
    if (type === "module" && discoveredImportMapJson === null) {
      discoveredModuleScriptBeforeImportMap = true
    }
    if (rawSrc) {
      const integrity = script.integrity || script.getAttribute?.("integrity") || null
      return recordTag(rawSrc, integrity, { suppressResource: true })
    }

    const text = String(script.textContent || "").trim()
    if (type === "importmap") {
      return inspectImportMapText(text)
    }
    if (!text) return false
    const before = discoveredInlineTexts.size
    discoveredInlineTexts.add(text)
    return discoveredInlineTexts.size !== before
  }

  function inspectLinkNode(link) {
    const rel = String(link.rel || link.getAttribute?.("rel") || "").trim().toLowerCase()
    const relTokens = rel.split(/\s+/).filter(Boolean)
    const asAttr = String(link.as || link.getAttribute?.("as") || "").trim().toLowerCase()
    const href = String(link.href || link.getAttribute?.("href") || "")
    if (!href) return false

    const isEnforcedLink =
      relTokens.includes("stylesheet") ||
      relTokens.includes("modulepreload") ||
      (relTokens.includes("preload") && (asAttr === "script" || asAttr === "style"))

    if (isEnforcedLink) {
      const integrity = link.integrity || link.getAttribute?.("integrity") || null
      return recordTag(href, integrity, { suppressResource: true })
    }

    if (relTokens.includes("preload") && (asAttr === "worker" || /\.wasm(\?|$)/i.test(href))) {
      // Browsers do not enforce SRI on worker/wasm preloads; never trust integrity or suppress resource checks.
      return recordTag(href, null, { suppressResource: false, sriRequired: false })
    }

    return false
  }

  function isForbiddenPasswordPhxAttr(attrName) {
    const lower = String(attrName || "").toLowerCase()
    if (!lower.startsWith("phx-")) return false
    if (FORBIDDEN_PASSWORD_PHX_ATTRS.has(lower) || lower.startsWith("phx-window-")) return true
    if (ALLOWED_SENSITIVE_PHX_ATTRS.has(lower) || lower.startsWith("phx-value-")) return false
    return true
  }

  function isCssMaskedTextInput(el) {
    if (!el || typeof el !== "object") return false
    const tag = String(el.nodeName || el.tagName || "").toLowerCase()
    if (tag && tag !== "input" && tag !== "textarea") return false
    if (tag === "input") {
      const type = String(el.getAttribute?.("type") || el.type || "text").trim().toLowerCase()
      if (type && !["text", "search", "email", "tel", "url"].includes(type)) return false
    }
    const inlineWebkit = String(el.style?.webkitTextSecurity || "").trim().toLowerCase()
    const inlineStd = String(el.style?.textSecurity || "").trim().toLowerCase()
    if ((inlineWebkit && inlineWebkit !== "none") || (inlineStd && inlineStd !== "none")) {
      return true
    }
    const styleAttr =
      typeof el.getAttribute === "function" ? String(el.getAttribute("style") || "") : ""
    if (styleAttr && CSS_TEXT_SECURITY_RE.test(styleAttr)) {
      return true
    }
    if (typeof globalThis.getComputedStyle === "function") {
      try {
        const computed = globalThis.getComputedStyle(el)
        const computedWebkit = String(
          computed?.webkitTextSecurity || computed?.getPropertyValue?.("-webkit-text-security") || ""
        )
          .trim()
          .toLowerCase()
        const computedStd = String(
          computed?.textSecurity || computed?.getPropertyValue?.("text-security") || ""
        )
          .trim()
          .toLowerCase()
        if ((computedWebkit && computedWebkit !== "none") || (computedStd && computedStd !== "none")) {
          return true
        }
      } catch (_err) {
        // Ignore mock elements that are not real DOM nodes for getComputedStyle.
      }
    }
    return false
  }

  function isPasswordInputElement(el) {
    if (!el || typeof el !== "object") return false
    const tag = String(el.nodeName || el.tagName || "").toLowerCase()
    if (tag !== "input") return false
    const type = String(el.getAttribute?.("type") || el.type || "").trim().toLowerCase()
    return type === "password" || isCssMaskedTextInput(el)
  }

  function isSensitiveInputElement(el) {
    if (!el || typeof el !== "object") return false
    const tag = String(el.nodeName || el.tagName || "").toLowerCase()
    if (tag && tag !== "input" && tag !== "textarea") return false
    if (tag === "input") {
      if (isPasswordInputElement(el)) return true
    } else if (isCssMaskedTextInput(el)) {
      return true
    }
    if (typeof el.matches === "function") {
      try {
        if (el.matches(SENSITIVE_INPUT_SELECTOR)) return true
      } catch (_err) {
        // Fall through for minimal mock nodes.
      }
    }
    const id = String((typeof el.getAttribute === "function" ? el.getAttribute("id") : null) || el.id || "")
    if (id && SENSITIVE_INPUT_IDS.has(id)) return true
    for (const attr of SENSITIVE_INPUT_ATTRS) {
      if (
        (typeof el.hasAttribute === "function" && el.hasAttribute(attr)) ||
        (typeof el.getAttribute === "function" && el.getAttribute(attr) !== null)
      ) {
        return true
      }
    }
    if (el.attributes) {
      for (const a of Array.from(el.attributes)) {
        const name = String(a?.name || "").toLowerCase()
        if (SENSITIVE_INPUT_ATTRS.includes(name)) return true
        if (name === "id" && SENSITIVE_INPUT_IDS.has(String(a?.value || ""))) return true
      }
    }
    return false
  }

  function elementContainsSensitiveInput(el) {
    if (!el || typeof el !== "object") return false
    if (typeof el.querySelector === "function") {
      try {
        if (el.querySelector(SENSITIVE_INPUT_SELECTOR)) return true
      } catch (_err) {
        // Fall through for minimal mock nodes.
      }
    }
    if (el.elements && typeof el.elements.length === "number") {
      for (let i = 0; i < el.elements.length; i += 1) {
        if (isSensitiveInputElement(el.elements[i])) return true
      }
    }
    if (Array.isArray(el.children)) {
      for (const child of el.children) {
        if (isSensitiveInputElement(child) || elementContainsSensitiveInput(child)) return true
      }
    }
    return false
  }

  function formContainsPasswordInput(form) {
    if (!form || typeof form !== "object") return false
    if (elementContainsSensitiveInput(form)) return true
    const formId =
      (typeof form.getAttribute === "function" ? form.getAttribute("id") : null) || form.id || ""
    if (formId && typeof document?.querySelectorAll === "function") {
      try {
        const escaped =
          typeof CSS !== "undefined" && typeof CSS.escape === "function"
            ? CSS.escape(formId)
            : String(formId).replace(/["\\]/g, "\\$&")
        for (const el of document.querySelectorAll(`[form="${escaped}"]`)) {
          if (isSensitiveInputElement(el)) return true
        }
      } catch (_err) {
        // Ignore selector errors on synthetic mock nodes.
      }
    }
    return false
  }

  const ALLOWED_SRCDOC_SANDBOX_TOKENS = new Set([
    "allow-popups",
    "allow-popups-to-escape-sandbox"
  ])

  const SRCDOC_FORBIDDEN_ROUTE_PREFIXES = [
    "/login",
    "/register",
    "/password",
    "/account",
    "/oauth",
    "/confirm",
    "/two_factor",
    "/two-factor",
    "/recovery"
  ]

  const SRCDOC_NAMED_ENTITIES = {
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    amp: "&",
    tab: "\t",
    newline: "\n",
    equals: "=",
    sol: "/",
    colon: ":",
    semi: ";",
    nbsp: " "
  }

  function isSrcdocForbiddenRoutePathname(pathname) {
    const p = String(pathname || "").trim().toLowerCase()
    if (!p) return false
    if (isAuthRoutePathname(p)) return true
    return SRCDOC_FORBIDDEN_ROUTE_PREFIXES.some(
      (prefix) => p === prefix || p.startsWith(`${prefix}/`)
    )
  }

  function decodeSrcdocHtmlEntities(raw) {
    let cur = String(raw || "").replace(/\u0000/g, "")
    for (let pass = 0; pass < 2; pass += 1) {
      const next = cur
        .replace(/&#x([0-9a-fA-F]{1,6});?/gi, (_m, hex) => {
          const cp = Number.parseInt(hex, 16)
          if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff) return ""
          try {
            return String.fromCodePoint(cp)
          } catch (_err) {
            return ""
          }
        })
        .replace(/&#([0-9]{1,7});?/g, (_m, dec) => {
          const cp = Number.parseInt(dec, 10)
          if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff) return ""
          try {
            return String.fromCodePoint(cp)
          } catch (_err) {
            return ""
          }
        })
        .replace(/&([a-z]+);/gi, (match, name) => {
          const mapped = SRCDOC_NAMED_ENTITIES[String(name).toLowerCase()]
          return mapped !== undefined ? mapped : match
        })
        .replace(/\u0000/g, "")
      if (next === cur) break
      cur = next
    }
    return cur
  }

  function srcdocContainsForbiddenMarkup(rawSrcdoc) {
    const raw = String(rawSrcdoc || "").replace(/\u0000/g, "")
    if (!raw) return false
    const decoded = decodeSrcdocHtmlEntities(raw)
    const interactiveFormTagRe = /<\s*(?:form|input|button|textarea|select)(?=[\s/>]|$)/i
    if (interactiveFormTagRe.test(raw) || interactiveFormTagRe.test(decoded)) {
      return true
    }
    const metaTagRe = /<\s*meta\b(?:[^>]*>|$)/gi
    for (const candidate of [raw, decoded]) {
      for (const match of candidate.matchAll(metaTagRe)) {
        const normMeta = decodeSrcdocHtmlEntities(match[0]).replace(/[\u0000-\u0020]+/g, " ")
        if (
          /\bhttp-equiv\s*=\s*(?:["']\s*refresh\b|refresh\b)/i.test(normMeta) ||
          (/\bhttp-equiv\b/i.test(normMeta) && /\brefresh\b/i.test(normMeta))
        ) {
          return true
        }
      }
    }
    return false
  }

  function isAuthRoutePathname(pathname) {
    const p = String(pathname || "")
    return (
      p === "/login" ||
      p === "/register" ||
      p.startsWith("/register/") ||
      p === "/account" ||
      p.startsWith("/account/") ||
      p === "/password/reset" ||
      p.startsWith("/password/reset/")
    )
  }

  function isRecognizedAuthPasswordAction(routePath, actionPath) {
    if (routePath === "/login") {
      return actionPath === "/login"
    }
    if (routePath === "/register" || routePath.startsWith("/register/")) {
      return actionPath === "/register"
    }
    if (routePath === "/password/reset" || routePath.startsWith("/password/reset/")) {
      return /^\/password\/reset(?:\/[^/?#]+)?$/.test(actionPath)
    }
    if (routePath === "/account" || routePath.startsWith("/account/")) {
      return (
        actionPath === "/account" ||
        actionPath === "/account/password" ||
        actionPath === "/account/two_factor/enable" ||
        actionPath === "/account/two_factor/disable" ||
        actionPath === "/account/two_factor/regenerate" ||
        actionPath === "/account/elektrined/connect"
      )
    }
    return true
  }

  function currentRoutePathname() {
    try {
      if (typeof location?.pathname === "string" && location.pathname) return location.pathname
      if (typeof location?.href === "string" && location.href) return new URL(location.href).pathname
    } catch (_err) {
      // Ignore malformed location in synthetic environments.
    }
    return ""
  }

  function elementHasAttribute(el, attrsList, name) {
    const lower = String(name || "").toLowerCase()
    if (typeof el?.hasAttribute === "function") {
      try {
        if (el.hasAttribute(lower)) return true
      } catch (_err) {
        // Ignore on synthetic mock nodes.
      }
    }
    if (typeof el?.getAttribute === "function") {
      try {
        if (el.getAttribute(lower) !== null) return true
      } catch (_err) {
        // Ignore on synthetic mock nodes.
      }
    }
    return (
      Array.isArray(attrsList) &&
      attrsList.some((a) => String(a?.name || "").toLowerCase() === lower)
    )
  }

  function elementGetAttribute(el, attrsList, name) {
    const lower = String(name || "").toLowerCase()
    if (typeof el?.getAttribute === "function") {
      try {
        const value = el.getAttribute(lower)
        if (value !== null && value !== undefined) return String(value)
      } catch (_err) {
        // Ignore on synthetic mock nodes.
      }
    }
    if (Array.isArray(attrsList)) {
      const found = attrsList.find((a) => String(a?.name || "").toLowerCase() === lower)
      if (found && found.value !== undefined && found.value !== null) return String(found.value)
    }
    return null
  }

  function formHasExpectedAuthCryptoHook(form, attrsList, routePath) {
    const phxHook = (elementGetAttribute(form, attrsList, "phx-hook") || "").trim()
    if (phxHook && EXPECTED_AUTH_CRYPTO_HOOKS.has(phxHook)) {
      return true
    }

    for (const marker of EXPECTED_AUTH_CRYPTO_FORM_ATTRS) {
      if (elementHasAttribute(form, attrsList, marker)) {
        const val = (elementGetAttribute(form, attrsList, marker) || "").trim().toLowerCase()
        if (val !== "false") return true
      }
    }

    // Account sub-forms may bind per-input `data-srp-confirm` or an enclosing LiveView crypto hook.
    if (routePath === "/account" || routePath.startsWith("/account/")) {
      const inputs = []
      if (typeof form?.querySelectorAll === "function") {
        try {
          inputs.push(...form.querySelectorAll("input[type='password']"))
        } catch (_err) {
          // Fall through for synthetic mock nodes.
        }
      }
      if (form?.elements && typeof form.elements.length === "number") {
        for (let i = 0; i < form.elements.length; i += 1) {
          if (isPasswordInputElement(form.elements[i])) inputs.push(form.elements[i])
        }
      }
      if (
        inputs.some((inp) => {
          const inpAttrs = inp?.attributes ? Array.from(inp.attributes) : []
          return (
            elementHasAttribute(inp, inpAttrs, "data-srp-confirm") ||
            elementHasAttribute(inp, inpAttrs, "data-elektrine-crypto-form")
          )
        })
      ) {
        return true
      }

      // Client-only Svelte unlock islands (e.g. UnlockBanner inside VaultUnlock or
      // EngramUnlockBanner on /account/encrypted-data and /account/storage) handle
      // unlock purely in memory: no action, no method, no phx-submit, and no named
      // sensitive inputs, enclosed in a signed SvelteHook island.
      const hasNoFormActionOrSubmit =
        !elementHasAttribute(form, attrsList, "action") &&
        !elementHasAttribute(form, attrsList, "method") &&
        !elementHasAttribute(form, attrsList, "phx-submit")
      if (hasNoFormActionOrSubmit) {
        const sensitiveInputs = [...inputs]
        if (typeof form?.querySelectorAll === "function") {
          try {
            for (const candidate of form.querySelectorAll("input, textarea")) {
              if (!sensitiveInputs.includes(candidate) && isSensitiveInputElement(candidate)) {
                sensitiveInputs.push(candidate)
              }
            }
          } catch (_err) {
            // Ignore synthetic mock nodes.
          }
        }
        const allUnnamed = sensitiveInputs.every((inp) => {
          const inpAttrs = inp?.attributes ? Array.from(inp.attributes) : []
          return !elementHasAttribute(inp, inpAttrs, "name")
        })
        if (allUnnamed) {
          let svelteAnc = form?.parentElement || form?.parentNode || null
          while (svelteAnc && svelteAnc !== document && svelteAnc !== document.documentElement) {
            const ancAttrs = svelteAnc.attributes ? Array.from(svelteAnc.attributes) : []
            const ancHook = (elementGetAttribute(svelteAnc, ancAttrs, "phx-hook") || "").trim()
            if (ancHook === "SvelteHook" && elementHasAttribute(svelteAnc, ancAttrs, "data-name")) {
              return true
            }
            svelteAnc = svelteAnc.parentElement || svelteAnc.parentNode || null
          }
        }
      }

      let ancestor = form?.parentElement || form?.parentNode || null
      while (ancestor && ancestor !== document && ancestor !== document.documentElement) {
        const ancAttrs = ancestor.attributes ? Array.from(ancestor.attributes) : []
        const ancHook = (elementGetAttribute(ancestor, ancAttrs, "phx-hook") || "").trim()
        if (ancHook && EXPECTED_AUTH_CRYPTO_HOOKS.has(ancHook)) return true
        ancestor = ancestor.parentElement || ancestor.parentNode || null
      }
    }

    // Password reset LiveView wraps the form in an ancestor `phx-hook="RecoveryPhraseReset"`.
    if (routePath === "/password/reset" || routePath.startsWith("/password/reset/")) {
      let ancestor = form?.parentElement || form?.parentNode || null
      while (ancestor && ancestor !== document && ancestor !== document.documentElement) {
        const ancAttrs = ancestor.attributes ? Array.from(ancestor.attributes) : []
        const ancHook = (elementGetAttribute(ancestor, ancAttrs, "phx-hook") || "").trim()
        if (ancHook === "RecoveryPhraseReset") return true
        ancestor = ancestor.parentElement || ancestor.parentNode || null
      }
    }

    return false
  }

  function inspectPasswordFormOrInput(element, tagName, attrs, { knownHasPassword = false } = {}) {
    let changed = false
    const isPwInput = isSensitiveInputElement(element)
    const isPwForm = tagName === "form" && (knownHasPassword || formContainsPasswordInput(element))
    // Only scan descendants for sensitive inputs when this non-form container
    // actually carries a forbidden phx-* attribute. Avoids O(N^2) querySelector
    // walks across every div/span/svg in the document.
    let hasForbiddenPhxAttr = false
    if (!isPwInput && !isPwForm && attrs.length > 0) {
      for (const attr of attrs) {
        if (isForbiddenPasswordPhxAttr(String(attr?.name || "").toLowerCase())) {
          hasForbiddenPhxAttr = true
          break
        }
      }
    }
    const isSensitiveContainer =
      !isPwInput && !isPwForm && hasForbiddenPhxAttr && elementContainsSensitiveInput(element)
    const routePath = currentRoutePathname()
    const isAuthRoute = isAuthRoutePathname(routePath)

    if (isPwInput) {
      for (const attr of attrs) {
        const attrName = String(attr?.name || "").toLowerCase()
        if (isForbiddenPasswordPhxAttr(attrName)) {
          const key = `input[type=password][${attrName}]`
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
      }
      if (!isAuthRoute && elementHasAttribute(element, attrs, "name")) {
        const key = "input[type=password][name]"
        if (!discoveredInlineHandlers.has(key)) {
          discoveredInlineHandlers.add(key)
          changed = true
        }
      }
      const parentForm =
        element.form || (typeof element.closest === "function" ? element.closest("form") : null)
      if (parentForm && parentForm !== element) {
        const formAttrs = parentForm.attributes ? Array.from(parentForm.attributes) : []
        if (inspectPasswordFormOrInput(parentForm, "form", formAttrs, { knownHasPassword: true })) {
          changed = true
        }
      }
      let ancestor = element.parentElement || element.parentNode || null
      while (ancestor && ancestor !== document && ancestor !== document.documentElement) {
        if (ancestor !== parentForm && ancestor.attributes) {
          const ancTag = String(ancestor.nodeName || ancestor.tagName || "element").toLowerCase()
          for (const attr of Array.from(ancestor.attributes)) {
            const attrName = String(attr?.name || "").toLowerCase()
            if (isForbiddenPasswordPhxAttr(attrName)) {
              const key = `${ancTag}:password[${attrName}]`
              if (!discoveredInlineHandlers.has(key)) {
                discoveredInlineHandlers.add(key)
                changed = true
              }
            }
          }
        }
        ancestor = ancestor.parentElement || ancestor.parentNode || null
      }
    }

    if (isSensitiveContainer) {
      for (const attr of attrs) {
        const attrName = String(attr?.name || "").toLowerCase()
        if (isForbiddenPasswordPhxAttr(attrName)) {
          const key = `${tagName}:password[${attrName}]`
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
      }
    }

    if (isPwForm) {
      for (const attr of attrs) {
        const attrName = String(attr?.name || "").toLowerCase()
        if (isForbiddenPasswordPhxAttr(attrName)) {
          const key = `form:password[${attrName}]`
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
      }

      const hasActionAttr = elementHasAttribute(element, attrs, "action")
      const rawAction = elementGetAttribute(element, attrs, "action")
      const trimmedAction = typeof rawAction === "string" ? rawAction.trim() : ""

      if (!isAuthRoute) {
        if (hasActionAttr) {
          const key = trimmedAction ? `form:password[action=${trimmedAction}]` : "form:password[action]"
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
        if (elementHasAttribute(element, attrs, "method")) {
          const rawMethod = elementGetAttribute(element, attrs, "method")
          const trimmedMethod = typeof rawMethod === "string" ? rawMethod.trim().toLowerCase() : ""
          const key = trimmedMethod ? `form:password[method=${trimmedMethod}]` : "form:password[method]"
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
      } else if (trimmedAction) {
        try {
          const parsed = new URL(trimmedAction, location.href)
          if (
            (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
            parsed.origin !== location.origin ||
            !isRecognizedAuthPasswordAction(routePath, parsed.pathname)
          ) {
            const label = parsed.origin === location.origin ? parsed.pathname : trimmedAction
            const key = `form:password[action=${label}]`
            if (!discoveredInlineHandlers.has(key)) {
              discoveredInlineHandlers.add(key)
              changed = true
            }
          }
        } catch (_err) {
          const key = `form:password[action=${trimmedAction}]`
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
      }

      // On all auth routes (/login, /register*, /account*, /password/reset*),
      // every password form MUST carry its expected client-side cryptographic
      // hook (e.g. phx-hook="SrpLogin" / "RegisterVault" / "RecoveryPhraseReset"
      // or data-elektrine-crypto-form / data-srp-reset-form). A tampered server
      // stripping the hook would downgrade the form into a plaintext password POST.
      if (isAuthRoute && !formHasExpectedAuthCryptoHook(element, attrs, routePath)) {
        const key = "form:password[missing-crypto-hook]"
        if (!discoveredInlineHandlers.has(key)) {
          discoveredInlineHandlers.add(key)
          changed = true
        }
      }
    }

    if ((tagName === "button" || tagName === "input") && !isPwForm) {
      const hasFormAction = elementHasAttribute(element, attrs, "formaction")
      const hasFormMethod = elementHasAttribute(element, attrs, "formmethod")
      if (hasFormAction || hasFormMethod) {
        const ownerForm =
          element.form || (typeof element.closest === "function" ? element.closest("form") : null)
        if (ownerForm && formContainsPasswordInput(ownerForm)) {
          const rawFormAction = elementGetAttribute(element, attrs, "formaction")
          const trimmedFormAction = typeof rawFormAction === "string" ? rawFormAction.trim() : ""
          if (!isAuthRoute) {
            if (hasFormAction) {
              const key = trimmedFormAction
                ? `${tagName}:password[formaction=${trimmedFormAction}]`
                : `${tagName}:password[formaction]`
              if (!discoveredInlineHandlers.has(key)) {
                discoveredInlineHandlers.add(key)
                changed = true
              }
            }
            if (hasFormMethod) {
              const rawFormMethod = elementGetAttribute(element, attrs, "formmethod")
              const trimmedFormMethod =
                typeof rawFormMethod === "string" ? rawFormMethod.trim().toLowerCase() : ""
              const key = trimmedFormMethod
                ? `${tagName}:password[formmethod=${trimmedFormMethod}]`
                : `${tagName}:password[formmethod]`
              if (!discoveredInlineHandlers.has(key)) {
                discoveredInlineHandlers.add(key)
                changed = true
              }
            }
          } else if (trimmedFormAction) {
            try {
              const parsed = new URL(trimmedFormAction, location.href)
              if (
                (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
                parsed.origin !== location.origin ||
                !isRecognizedAuthPasswordAction(routePath, parsed.pathname)
              ) {
                const label = parsed.origin === location.origin ? parsed.pathname : trimmedFormAction
                const key = `${tagName}:password[formaction=${label}]`
                if (!discoveredInlineHandlers.has(key)) {
                  discoveredInlineHandlers.add(key)
                  changed = true
                }
              }
            } catch (_err) {
              // Malformed formaction handled by unsafe URL checks.
            }
          }
        }
      }
    }

    return changed
  }

  function inspectElementAttributes(element) {
    let changed = false
    const tagName = String(element.nodeName || element.tagName || "element").toLowerCase()
    const attrs = element.attributes ? Array.from(element.attributes) : []

    if (inspectPasswordFormOrInput(element, tagName, attrs)) {
      changed = true
    }

    if (tagName === "base" || tagName === "object" || tagName === "embed") {
      const key = `${tagName}`
      if (!discoveredInlineHandlers.has(key)) {
        discoveredInlineHandlers.add(key)
        changed = true
      }
    }

    if (tagName === "meta") {
      const httpEquiv = String(element.getAttribute?.("http-equiv") || "").trim().toLowerCase()
      if (httpEquiv === "refresh") {
        const key = "meta[http-equiv=refresh]"
        if (!discoveredInlineHandlers.has(key)) {
          discoveredInlineHandlers.add(key)
          changed = true
        }
      }
    }

    for (const attr of attrs) {
      const attrName = String(attr?.name || "").toLowerCase()
      if (!attrName) continue

      if (attrName === "shadowrootmode" && tagName === "template") {
        const key = "template[shadowrootmode]"
        if (!discoveredInlineHandlers.has(key)) {
          discoveredInlineHandlers.add(key)
          changed = true
        }
      } else if (attrName.startsWith("on")) {
        const key = `${tagName}[${attrName}]`
        if (!discoveredInlineHandlers.has(key)) {
          discoveredInlineHandlers.add(key)
          changed = true
        }
      } else if (attrName === "style") {
        const rawStyle = String(attr?.value || "")
        if (rawStyle.trim() && inspectCssText(rawStyle, { source: `${tagName}[style]` })) {
          changed = true
        }
      } else if (attrName === "srcdoc" && tagName === "iframe") {
        const hasSandbox =
          typeof element.hasAttribute === "function"
            ? element.hasAttribute("sandbox")
            : element.sandbox !== undefined && element.sandbox !== null
        const sandboxRaw =
          typeof element.getAttribute === "function"
            ? element.getAttribute("sandbox")
            : element.sandbox
        const sandboxTokens = String(sandboxRaw || "")
          .trim()
          .toLowerCase()
          .split(/\s+/)
          .filter(Boolean)
        const srcdocValue = String(
          attr?.value ??
            (typeof element.getAttribute === "function" ? element.getAttribute("srcdoc") : "") ??
            ""
        )
        const routePath = currentRoutePathname()
        const strictlyIsolated =
          hasSandbox &&
          sandboxTokens.every((token) => ALLOWED_SRCDOC_SANDBOX_TOKENS.has(token)) &&
          !isSrcdocForbiddenRoutePathname(routePath) &&
          !srcdocContainsForbiddenMarkup(srcdocValue)
        if (!strictlyIsolated) {
          const key = "iframe[srcdoc]"
          if (!discoveredInlineHandlers.has(key)) {
            discoveredInlineHandlers.add(key)
            changed = true
          }
        }
      } else if (["src", "href", "xlink:href", "action", "formaction", "data"].includes(attrName)) {
        const rawVal = String(attr?.value || "")
        const val = rawVal.trim()
        const normalizedSchemeVal = stripControlAndWhitespace(rawVal)
        if (/^javascript:/i.test(normalizedSchemeVal)) {
          if (!discoveredUnsafeUrls.has(normalizedSchemeVal)) {
            discoveredUnsafeUrls.add(normalizedSchemeVal)
            changed = true
          }
        } else if (
          UNSAFE_URL_SCHEMES.test(normalizedSchemeVal) &&
          (tagName === "script" || tagName === "iframe" || tagName === "object" || tagName === "embed")
        ) {
          const resolved = UNSAFE_URL_SCHEMES.test(val) ? resolveAttrUrl(val) : normalizedSchemeVal
          if (!discoveredUnsafeUrls.has(resolved)) {
            discoveredUnsafeUrls.add(resolved)
            changed = true
          }
        } else if (
          val &&
          ((tagName === "iframe" && attrName === "src") ||
            (tagName === "form" && attrName === "action") ||
            ((tagName === "button" || tagName === "input") && attrName === "formaction")) &&
          !isSameHttpOrigin(val)
        ) {
          const resolved = resolveAttrUrl(val)
          if (!discoveredUnsafeUrls.has(resolved)) {
            discoveredUnsafeUrls.add(resolved)
            changed = true
          }
        }
      }
    }

    return changed
  }

  /**
   * Decodes CSS comments and backslash escapes before scanning inline `<style>`
   * blocks. Legitimate Elektrine pages only emit inline `<style>` for critical
   * boot gradients (`critical_boot_style`) and scoped Svelte SSR rules - neither
   * uses `@import`, `url(data:/javascript:/blob:)`, cross-origin `url(...)`, or
   * non-media/font `url(...)` targets.
   */
  function normalizeCssForInspection(rawCss) {
    return String(rawCss || "")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\\([0-9a-fA-F]{1,6})[\t\n\f\r ]?/g, (_match, hex) => {
        const cp = Number.parseInt(hex, 16)
        if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff) return ""
        try {
          return String.fromCodePoint(cp)
        } catch (_err) {
          return ""
        }
      })
      .replace(/\\([^\n\r\f0-9a-fA-F])/g, "$1")
  }

  function inspectCssText(rawCss, { source = "style" } = {}) {
    const cssStr = String(rawCss || "")
    if (!cssStr.trim()) return false
    // Fast path: CSS without escapes, comments, @import, attribute selectors,
    // url(), or image-set() (such as cursor-glow CSS variable updates) cannot
    // trigger any CSS injection or exfiltration vector.
    if (!/[\\/@\[]|url\s*\(|image-set\s*\(/i.test(cssStr)) return false
    const normalized = normalizeCssForInspection(cssStr)
    let changed = false

    if (/@import\b/i.test(normalized)) {
      const key = `${source}[@import]`
      if (!discoveredInlineHandlers.has(key)) {
        discoveredInlineHandlers.add(key)
        changed = true
      }
    }

    if (CSS_ATTR_EXFIL_SELECTOR_RE.test(normalized) && CSS_URL_CALL_RE.test(normalized)) {
      const key = `${source}[attr-selector-exfil]`
      if (!discoveredInlineHandlers.has(key)) {
        discoveredInlineHandlers.add(key)
        changed = true
      }
    }

    const inspectCssUrlCandidate = (rawCandidate) => {
      const candidate = String(rawCandidate || "").trim()
      if (!candidate || candidate.startsWith("#")) return
      const stripped = stripControlAndWhitespace(candidate)
      if (UNSAFE_URL_SCHEMES.test(stripped)) {
        if (!discoveredUnsafeUrls.has(stripped)) {
          discoveredUnsafeUrls.add(stripped)
          changed = true
        }
        return
      }
      const resolved = resolveAttrUrl(candidate)
      if (!isSameHttpOrigin(resolved)) {
        if (!discoveredUnsafeUrls.has(resolved)) {
          discoveredUnsafeUrls.add(resolved)
          changed = true
        }
        return
      }
      try {
        const parsed = new URL(resolved, location.href)
        if (!NON_CODE_MEDIA_FONT_RE.test(parsed.pathname)) {
          if (!discoveredUnsafeUrls.has(resolved)) {
            discoveredUnsafeUrls.add(resolved)
            changed = true
          }
        }
      } catch (_err) {
        if (!discoveredUnsafeUrls.has(resolved)) {
          discoveredUnsafeUrls.add(resolved)
          changed = true
        }
      }
    }

    // Match quoted, unquoted, and unclosed url(...) expressions (CSS Syntax Level 3).
    const urlRe = /url\s*\(\s*(?:"([^"]*)"|'([^']*)'|([^)\n\r]*))/gi
    let match
    while ((match = urlRe.exec(normalized)) !== null) {
      inspectCssUrlCandidate(match[1] ?? match[2] ?? match[3] ?? "")
    }

    // Match CSS Images Level 4 image-set(...) and -webkit-image-set(...) bare string URLs.
    const imageSetRe = /(?:^|[^a-z0-9_])(?:-webkit-)?image-set\s*\(/gi
    let imgSetMatch
    while ((imgSetMatch = imageSetRe.exec(normalized)) !== null) {
      let idx = imgSetMatch.index + imgSetMatch[0].length
      let depth = 1
      while (idx < normalized.length && depth > 0) {
        const ch = normalized[idx]
        if (ch === "(") {
          depth += 1
          idx += 1
        } else if (ch === ")") {
          depth -= 1
          idx += 1
        } else if (ch === '"' || ch === "'") {
          const quote = ch
          const start = idx + 1
          idx += 1
          while (idx < normalized.length && normalized[idx] !== quote) {
            idx += 1
          }
          const strVal = normalized.slice(start, idx)
          if (idx < normalized.length && normalized[idx] === quote) {
            idx += 1
          }
          // Only top-level strings inside image-set(...) are bare URL candidates;
          // nested strings like type("image/webp") sit at depth >= 2.
          if (depth === 1) {
            inspectCssUrlCandidate(strVal)
          }
        } else {
          idx += 1
        }
      }
    }

    return changed
  }

  function inspectStyleNode(style) {
    if (!style || typeof style !== "object") return false
    return inspectCssText(String(style.textContent || ""), { source: "style" })
  }

  function inspectWasmMetaNode(meta) {
    const nameAttr = String(meta.name || meta.getAttribute?.("name") || "").trim().toLowerCase()
    if (nameAttr !== "elektrine-wasm-integrity") return false

    const rawContent = String(meta.content ?? meta.getAttribute?.("content") ?? "").trim()
    if (!rawContent) {
      if (!discoveredWasmMetaMalformed) {
        discoveredWasmMetaMalformed = true
        return true
      }
      return false
    }

    if (discoveredWasmMetaJson !== null && discoveredWasmMetaJson !== rawContent) {
      if (!discoveredWasmMetaMalformed) {
        discoveredWasmMetaMalformed = true
        return true
      }
      return false
    }

    if (discoveredWasmMetaJson === rawContent) return false

    discoveredWasmMetaJson = rawContent
    try {
      const parsed = JSON.parse(rawContent)
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        discoveredWasmMetaMalformed = true
      } else {
        discoveredWasmMetaMap = parsed
      }
    } catch (_err) {
      discoveredWasmMetaMalformed = true
    }
    return true
  }

  function isSensitiveInput(el) {
    if (!el || typeof el !== "object") return false
    if (isCssMaskedTextInput(el)) return true
    if (typeof el.matches === "function") {
      try {
        return el.matches(SENSITIVE_INPUT_SELECTOR)
      } catch (_err) {
        // Fall through to attribute check for minimal mock nodes.
      }
    }
    const type = String(el.type || el.getAttribute?.("type") || "").trim().toLowerCase()
    if (type === "password") return true
    if (el.dataset?.vaultUnlockInput !== undefined) return true
    if (typeof el.hasAttribute === "function" && el.hasAttribute("data-vault-unlock-input")) return true
    return false
  }

  const LOCKED_INPUT_PLACEHOLDER = "Disabled by Nerve - page code not signed"
  let lastRenderedLockdownKey = null

  function lockSingleInput(input) {
    if (!input || typeof input !== "object") return
    try {
      if (input.value !== "") {
        input.value = ""
      }
      if (input.disabled !== true) {
        input.disabled = true
      }
      if (input.readOnly !== true) {
        input.readOnly = true
      }
      if (typeof input.setAttribute === "function") {
        const currentBlocked =
          typeof input.getAttribute === "function"
            ? input.getAttribute("data-elektrine-code-blocked")
            : input.dataset?.elektrineCodeBlocked
        if (currentBlocked !== "true") {
          input.setAttribute("data-elektrine-code-blocked", "true")
        }
        const currentPlaceholder =
          typeof input.getAttribute === "function"
            ? input.getAttribute("placeholder")
            : input.placeholder
        if (currentPlaceholder !== LOCKED_INPUT_PLACEHOLDER) {
          input.setAttribute("placeholder", LOCKED_INPUT_PLACEHOLDER)
        }
      } else if (input.dataset && input.dataset.elektrineCodeBlocked !== "true") {
        input.dataset.elektrineCodeBlocked = "true"
      }
    } catch (_err) {
      // Best-effort DOM lock.
    }
  }

  function lockSensitiveInputs() {
    if (!lockdownActive || !document || typeof document.querySelectorAll !== "function") return
    for (const input of document.querySelectorAll(SENSITIVE_INPUT_SELECTOR)) {
      lockSingleInput(input)
    }
    for (const candidate of document.querySelectorAll("input, textarea")) {
      if (isCssMaskedTextInput(candidate)) {
        lockSingleInput(candidate)
      }
    }
  }

  function formatLockdownPlainMessage() {
    const detailText =
      lockdownProblems.length > 0 ? ` (${lockdownProblems[0]})` : ""
    return (
      "Unverified page code: This page's frontend or WASM code is not signed by Elektrine" +
      detailText +
      ". Password and unlock fields on this page have been disabled so you don't accidentally enter your password on a modified page. This can happen during an update or because of another browser extension, but it can also mean the page was tampered with (such as a compromised server or targeted attack). Your account isn't locked; try reloading in a moment. If it persists, contact support@elektrine.com."
    )
  }

  const LOCKDOWN_BANNER_STYLES = `
    :host {
      all: initial;
      position: fixed;
      top: 0;
      left: 0;
      right: 0;
      z-index: 2147483647;
      display: block;
      font-family: "Geist", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 14px;
      line-height: 1.45;
      color: #dce6f0;
      -webkit-font-smoothing: antialiased;
    }
    *, *::before, *::after {
      box-sizing: border-box;
    }
    .bar {
      background: #c81e1e;
      color: #ffffff;
      border-bottom: 1px solid #991b1b;
    }
    .inner {
      max-width: 960px;
      margin: 0 auto;
      padding: 12px 20px;
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .main {
      flex: 1 1 420px;
      min-width: 0;
    }
    .title {
      margin: 0 0 3px;
      font-size: 15px;
      font-weight: 700;
      color: #ffffff;
    }
    .copy {
      margin: 0;
      color: rgba(255, 255, 255, 0.94);
      font-size: 14px;
      line-height: 1.45;
    }
    .copy a {
      color: #ffffff;
      font-weight: 600;
      text-decoration: underline;
      text-underline-offset: 2px;
    }
    .details {
      margin-top: 7px;
    }
    .details[hidden] {
      display: none;
    }
    .details summary {
      cursor: pointer;
      color: rgba(255, 255, 255, 0.86);
      font-size: 13px;
      user-select: none;
      width: fit-content;
    }
    .details summary:hover {
      color: #ffffff;
      text-decoration: underline;
      text-underline-offset: 2px;
    }
    .details-list {
      margin: 6px 0 0;
      padding: 8px 10px 8px 24px;
      background: rgba(0, 0, 0, 0.28);
      border: 1px solid rgba(255, 255, 255, 0.24);
      font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      line-height: 1.45;
      color: #ffffff;
      overflow-wrap: anywhere;
    }
    .details-list li + li {
      margin-top: 3px;
    }
    .btn {
      appearance: none;
      -webkit-appearance: none;
      align-self: center;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 34px;
      padding: 0 14px;
      border-radius: 0;
      background: #ffffff;
      border: 1px solid #ffffff;
      color: #180205;
      font-family: inherit;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
    }
    .btn:hover {
      background: rgba(255, 255, 255, 0.9);
      border-color: rgba(255, 255, 255, 0.9);
    }
    .btn:focus-visible {
      outline: 2px solid #ffffff;
      outline-offset: 2px;
    }
  `

  function updateLockdownBannerDetails() {
    if (!lockdownBannerRefs) return
    const nextKey = lockdownProblems.join("\n")
    if (lastRenderedLockdownKey === nextKey) return
    lastRenderedLockdownKey = nextKey
    const { details, detailsList } = lockdownBannerRefs
    if (lockdownProblems.length === 0) {
      details.hidden = true
      detailsList.textContent = ""
      return
    }

    details.hidden = false
    detailsList.textContent = ""
    for (const problem of lockdownProblems) {
      const li = document.createElement("li")
      li.textContent = problem
      detailsList.appendChild(li)
    }
  }

  function buildShadowLockdownBanner(banner) {
    const shadow = banner.attachShadow({ mode: "closed" })

    const style = document.createElement("style")
    style.textContent = LOCKDOWN_BANNER_STYLES
    shadow.appendChild(style)

    const bar = document.createElement("div")
    bar.className = "bar"

    const inner = document.createElement("div")
    inner.className = "inner"

    const main = document.createElement("div")
    main.className = "main"

    const title = document.createElement("p")
    title.className = "title"
    title.textContent = "Unverified page code - password fields disabled"

    const copy = document.createElement("p")
    copy.className = "copy"
    const leadText =
      "This page's frontend or WASM code is not signed by Elektrine. Password and unlock fields on this page have been disabled so you don't accidentally enter your password on a modified page. This can happen during an update or because of another browser extension, but it can also mean the page was tampered with (such as a compromised server or targeted attack). Your account isn't locked; try reloading in a moment. If it persists, contact "
    copy.appendChild(
      document.createTextNode
        ? document.createTextNode(leadText)
        : Object.assign(document.createElement("span"), { textContent: leadText })
    )
    const supportLink = document.createElement("a")
    supportLink.href = "mailto:support@elektrine.com"
    supportLink.textContent = "support@elektrine.com"
    copy.appendChild(supportLink)
    copy.appendChild(
      document.createTextNode
        ? document.createTextNode(".")
        : Object.assign(document.createElement("span"), { textContent: "." })
    )

    const details = document.createElement("details")
    details.className = "details"
    details.hidden = true

    const summary = document.createElement("summary")
    summary.textContent = "Technical details"

    const detailsList = document.createElement("ul")
    detailsList.className = "details-list"

    details.appendChild(summary)
    details.appendChild(detailsList)

    main.appendChild(title)
    main.appendChild(copy)
    main.appendChild(details)

    const reloadBtn = document.createElement("button")
    reloadBtn.type = "button"
    reloadBtn.className = "btn"
    reloadBtn.textContent = "Reload"
    reloadBtn.addEventListener?.("click", () => {
      try {
        location?.reload?.()
      } catch (_err) {
        // Ignore reload errors in restricted contexts.
      }
    })

    inner.appendChild(main)
    inner.appendChild(reloadBtn)
    bar.appendChild(inner)
    shadow.appendChild(bar)

    lockdownBannerRefs = { shadow, details, detailsList }
    updateLockdownBannerDetails()
  }

  function renderLockdownBanner() {
    if (!lockdownActive || !document || typeof document.createElement !== "function") return
    const plainMessage = formatLockdownPlainMessage()
    const existingConnected =
      lockdownBannerEl &&
      (typeof lockdownBannerEl.isConnected === "boolean" ? lockdownBannerEl.isConnected : true)

    if (existingConnected) {
      if (lockdownBannerRefs) {
        updateLockdownBannerDetails()
        if (
          typeof lockdownBannerEl.setAttribute === "function" &&
          (typeof lockdownBannerEl.getAttribute !== "function" ||
            lockdownBannerEl.getAttribute("aria-label") !== plainMessage)
        ) {
          lockdownBannerEl.setAttribute("aria-label", plainMessage)
        }
      } else if (lockdownBannerEl.textContent !== plainMessage) {
        lockdownBannerEl.textContent = plainMessage
      }
      return
    }

    lockdownBannerEl = null
    lockdownBannerRefs = null
    lastRenderedLockdownKey = null

    const banner = document.createElement("div")
    banner.id = "elektrine-code-verify-alert"
    if (typeof banner.setAttribute === "function") {
      banner.setAttribute("role", "alert")
      banner.setAttribute("data-elektrine-code-verify-alert", "true")
      banner.setAttribute("aria-label", plainMessage)
    }

    if (typeof banner.attachShadow === "function") {
      buildShadowLockdownBanner(banner)
    } else {
      if (typeof banner.setAttribute === "function") {
        banner.setAttribute(
          "style",
          "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#c81e1e;color:#ffffff;border-bottom:1px solid #991b1b;padding:12px 20px;font:500 13px/1.45 'Geist',ui-sans-serif,system-ui,-apple-system,sans-serif;"
        )
      }
      banner.textContent = plainMessage
    }

    const container = document.documentElement || document.body
    if (container && typeof container.prepend === "function") {
      container.prepend(banner)
    } else if (container && typeof container.appendChild === "function") {
      container.appendChild(banner)
    }
    lockdownBannerEl = banner
  }

  function engageCodeIntegrityLockdown(problems = []) {
    lockdownActive = true
    if (Array.isArray(problems) && problems.length > 0) {
      lockdownProblems = [...new Set([...lockdownProblems, ...problems])]
    }
    lockSensitiveInputs()
    renderLockdownBanner()

    if (!lockdownListenersAttached && typeof document?.addEventListener === "function") {
      lockdownListenersAttached = true
      const intercept = (event) => {
        if (!lockdownActive) return
        const target = event?.target
        if (
          isSensitiveInput(target) ||
          (event?.type === "submit" &&
            typeof target?.querySelector === "function" &&
            target.querySelector(SENSITIVE_INPUT_SELECTOR))
        ) {
          if (isSensitiveInput(target)) lockSingleInput(target)
          event.preventDefault?.()
          event.stopImmediatePropagation?.()
        }
      }
      for (const evt of ["keydown", "beforeinput", "input", "paste", "submit"]) {
        document.addEventListener(evt, intercept, true)
      }
    }
  }

  function getElementShadowRoot(element) {
    if (!element || typeof element !== "object") return null
    try {
      if (
        typeof chrome !== "undefined" &&
        chrome?.dom &&
        typeof chrome.dom.openOrClosedShadowRoot === "function"
      ) {
        const sr = chrome.dom.openOrClosedShadowRoot(element)
        if (sr) return sr
      }
    } catch (_err) {
      // Fall back to direct properties.
    }
    try {
      if (element.openOrClosedShadowRoot) return element.openOrClosedShadowRoot
    } catch (_err) {
      // Ignore restricted accessors.
    }
    return element.shadowRoot || null
  }

  function inspectShadowRoot(shadow) {
    if (!shadow || typeof shadow !== "object" || shadow === lockdownBannerRefs?.shadow) return false
    let changed = false
    if (activeMutationObserver && !observedShadowRoots.has(shadow)) {
      observedShadowRoots.add(shadow)
      try {
        activeMutationObserver.observe(shadow, {
          childList: true,
          subtree: true,
          attributes: true
        })
      } catch (_err) {
        // Ignore observer errors on synthetic test nodes.
      }
    }
    if (typeof shadow.querySelectorAll === "function") {
      // Elektrine never executes <script> or loads external code from Shadow DOM.
      for (const _script of shadow.querySelectorAll("script")) {
        if (!discoveredInlineHandlers.has("shadow-root:script")) {
          discoveredInlineHandlers.add("shadow-root:script")
          changed = true
        }
      }
      for (const link of shadow.querySelectorAll(LINK_SELECTOR)) {
        if (inspectLinkNode(link)) changed = true
        if (inspectElementAttributes(link)) changed = true
      }
      for (const style of shadow.querySelectorAll("style")) {
        if (inspectStyleNode(style)) changed = true
      }
      for (const el of shadow.querySelectorAll("*")) {
        if (inspectElementAttributes(el)) changed = true
        const nestedShadow = getElementShadowRoot(el)
        if (nestedShadow && inspectShadowRoot(nestedShadow)) changed = true
      }
    }
    return changed
  }

  function inspectSingleNode(node) {
    if (!node || typeof node !== "object" || node === lockdownBannerEl) return false
    let changed = false
    const nodeName = String(node.nodeName || node.tagName || "").toUpperCase()

    if (nodeName === "SCRIPT") {
      if (inspectScriptNode(node)) changed = true
    } else if (nodeName === "LINK") {
      if (inspectLinkNode(node)) changed = true
    } else if (nodeName === "META") {
      if (inspectWasmMetaNode(node)) changed = true
    } else if (nodeName === "STYLE") {
      if (inspectStyleNode(node)) changed = true
    }

    if (lockdownActive && isSensitiveInput(node)) {
      lockSingleInput(node)
    }

    if (inspectElementAttributes(node)) changed = true

    const nodeShadow = getElementShadowRoot(node)
    if (nodeShadow && inspectShadowRoot(nodeShadow)) changed = true

    return changed
  }

  function isSecurityRelevantAttributeMutation(node, attrName) {
    if (!attrName) return true
    if (attrName.startsWith("on") || attrName.startsWith("phx-")) return true
    if (
      attrName === "style" ||
      attrName === "href" ||
      attrName === "xlink:href" ||
      attrName === "src" ||
      attrName === "action" ||
      attrName === "formaction" ||
      attrName === "data"
    ) {
      return true
    }
    const tag = String(node?.nodeName || node?.tagName || "").toUpperCase()
    if (tag === "SCRIPT") {
      return attrName === "type" || attrName === "integrity" || attrName === "nomodule"
    }
    if (tag === "LINK") {
      return attrName === "rel" || attrName === "as" || attrName === "integrity"
    }
    if (tag === "META") {
      return attrName === "name" || attrName === "content" || attrName === "http-equiv"
    }
    if (tag === "FORM") {
      return (
        attrName === "method" ||
        attrName === "id" ||
        attrName.startsWith("data-elektrine-crypto") ||
        attrName.startsWith("data-srp")
      )
    }
    if (tag === "INPUT" || tag === "TEXTAREA") {
      if (
        lockdownActive &&
        attrName === "data-elektrine-code-blocked" &&
        (typeof node?.getAttribute === "function"
          ? node.getAttribute("data-elektrine-code-blocked") === "true"
          : node?.dataset?.elektrineCodeBlocked === "true")
      ) {
        return false
      }
      if (
        lockdownActive &&
        (attrName === "disabled" || attrName === "readonly") &&
        node?.disabled === true &&
        node?.readOnly === true
      ) {
        return false
      }
      return (
        attrName === "type" ||
        attrName === "name" ||
        attrName === "form" ||
        attrName === "formmethod" ||
        attrName === "class" ||
        attrName === "id" ||
        attrName.startsWith("data-") ||
        (lockdownActive && (attrName === "disabled" || attrName === "readonly"))
      )
    }
    if (tag === "BUTTON") {
      return attrName === "form" || attrName === "formmethod"
    }
    if (tag === "IFRAME") {
      return attrName === "srcdoc" || attrName === "sandbox"
    }
    if (tag === "TEMPLATE") {
      return attrName === "shadowrootmode"
    }
    return false
  }

  function inspectNode(node) {
    if (!node || typeof node !== "object" || node === lockdownBannerEl) return false
    let changed = inspectSingleNode(node)

    if (typeof node.querySelectorAll === "function") {
      const inspectedAttrNodes = new Set([node])
      for (const script of node.querySelectorAll("script")) {
        if (inspectScriptNode(script)) changed = true
        if (!inspectedAttrNodes.has(script)) {
          inspectedAttrNodes.add(script)
          if (inspectElementAttributes(script)) changed = true
        }
      }
      for (const link of node.querySelectorAll(LINK_SELECTOR)) {
        if (inspectLinkNode(link)) changed = true
        if (!inspectedAttrNodes.has(link)) {
          inspectedAttrNodes.add(link)
          if (inspectElementAttributes(link)) changed = true
        }
      }
      for (const meta of node.querySelectorAll(WASM_META_SELECTOR)) {
        if (inspectWasmMetaNode(meta)) changed = true
      }
      for (const style of node.querySelectorAll("style")) {
        if (inspectStyleNode(style)) changed = true
      }
      for (const descendant of node.querySelectorAll("*")) {
        if (descendant === lockdownBannerEl) continue
        if (!inspectedAttrNodes.has(descendant)) {
          inspectedAttrNodes.add(descendant)
          if (inspectElementAttributes(descendant)) changed = true
        }
        const descShadow = getElementShadowRoot(descendant)
        if (descShadow && inspectShadowRoot(descShadow)) changed = true
      }
      if (lockdownActive) {
        for (const input of node.querySelectorAll(SENSITIVE_INPUT_SELECTOR)) {
          lockSingleInput(input)
        }
      }
    }

    return changed
  }

  function scanCurrentDom() {
    if (!document || typeof document.querySelectorAll !== "function") return false
    let changed = false
    const inspectedAttrNodes = new Set()

    for (const script of document.querySelectorAll("script")) {
      if (inspectScriptNode(script)) changed = true
      if (!inspectedAttrNodes.has(script)) {
        inspectedAttrNodes.add(script)
        if (inspectElementAttributes(script)) changed = true
      }
    }

    for (const link of document.querySelectorAll(LINK_SELECTOR)) {
      if (inspectLinkNode(link)) changed = true
      if (!inspectedAttrNodes.has(link)) {
        inspectedAttrNodes.add(link)
        if (inspectElementAttributes(link)) changed = true
      }
    }

    for (const meta of document.querySelectorAll(WASM_META_SELECTOR)) {
      if (inspectWasmMetaNode(meta)) changed = true
    }

    for (const style of document.querySelectorAll("style")) {
      if (inspectStyleNode(style)) changed = true
    }

    if (document.documentElement) {
      inspectedAttrNodes.add(document.documentElement)
      if (inspectElementAttributes(document.documentElement)) changed = true
      const rootShadow = getElementShadowRoot(document.documentElement)
      if (rootShadow && inspectShadowRoot(rootShadow)) changed = true
    }

    for (const el of document.querySelectorAll("*")) {
      if (el === lockdownBannerEl) continue
      if (!inspectedAttrNodes.has(el)) {
        inspectedAttrNodes.add(el)
        if (inspectElementAttributes(el)) changed = true
      }
      const elShadow = getElementShadowRoot(el)
      if (elShadow && inspectShadowRoot(elShadow)) changed = true
    }

    if (lockdownActive) {
      lockSensitiveInputs()
    }

    return changed
  }

  async function report() {
    if (enabledState !== true) return

    scanCurrentDom()

    for (const text of discoveredInlineTexts) {
      const inlineHash = `sha256-${await digest("SHA-256", encoder.encode(text))}`
      discoveredInlineHashes.add(inlineHash)
    }

    const tags = []
    const taggedUrls = new Set()
    for (const entry of discoveredTags.values()) {
      if (entry.hash === undefined && isSameHttpOrigin(entry.url)) {
        entry.hash = await hashUrl(entry.url)
      }
      const tagItem = {
        url: entry.url,
        integrity: entry.integrity,
        sriEnforced: entry.sriRequired !== false
      }
      if (entry.hash !== undefined) tagItem.hash = entry.hash
      tags.push(tagItem)
      if (entry.suppressResource !== false) {
        taggedUrls.add(entry.url)
      }
    }
    const perfEntries = [
      ...observedPerfResources,
      ...(typeof performance?.getEntriesByType === "function"
        ? performance.getEntriesByType("resource")
        : [])
    ]

    const nonCodeLinkUrls = new Set()
    if (typeof document?.querySelectorAll === "function") {
      for (const link of document.querySelectorAll(NON_CODE_LINK_SELECTOR)) {
        const relTokens = String(link.rel || link.getAttribute?.("rel") || "")
          .trim()
          .toLowerCase()
          .split(/\s+/)
          .filter(Boolean)
        const asAttr = String(link.as || link.getAttribute?.("as") || "")
          .trim()
          .toLowerCase()
        const href = String(link.href || link.getAttribute?.("href") || "").trim()
        const isNonCodeRel =
          relTokens.length > 0 && relTokens.every((token) => NON_CODE_LINK_RELS.has(token))
        const isNonCodePreload =
          relTokens.length === 1 &&
          relTokens[0] === "preload" &&
          NON_CODE_PRELOAD_AS.has(asAttr)
        if (href && (isNonCodeRel || isNonCodePreload)) {
          try {
            nonCodeLinkUrls.add(new URL(href, location.href).href)
          } catch (_err) {
            // Ignore malformed hrefs.
          }
        }
      }
    }

    const isBenignNonCodeLink = (url) => {
      if (
        taggedUrls.has(url) ||
        /\.(m?js|css|wasm)(\?|$)/i.test(url) ||
        UNSAFE_URL_SCHEMES.test(stripControlAndWhitespace(url))
      ) {
        return false
      }
      if (nonCodeLinkUrls.has(url)) return true
      try {
        const parsed = new URL(url, location.href)
        return parsed.origin === location.origin && NON_CODE_LINK_PATHS.has(parsed.pathname)
      } catch (_err) {
        return false
      }
    }

    const isBenignCssSubresource = (url) => {
      if (
        taggedUrls.has(url) ||
        /\.(m?js|css|wasm)(\?|$)/i.test(url) ||
        UNSAFE_URL_SCHEMES.test(stripControlAndWhitespace(url))
      ) {
        return false
      }
      if (!isSameHttpOrigin(url)) {
        return false
      }
      try {
        const parsed = new URL(url, location.href)
        return NON_CODE_MEDIA_FONT_RE.test(parsed.pathname)
      } catch (_err) {
        return false
      }
    }

    for (const entry of perfEntries) {
      const url = entry?.name
      if (!url) continue
      const initiator = String(entry.initiatorType || "").toLowerCase()
      if (initiator === "link" && isBenignNonCodeLink(url)) continue
      if (initiator === "css" && isBenignCssSubresource(url)) continue
      const strippedUrl = stripControlAndWhitespace(url)
      const isUnsafeScheme = UNSAFE_URL_SCHEMES.test(strippedUrl)
      const isCode =
        ["script", "link", "css", "worker", "sharedworker", "serviceworker"].includes(initiator) ||
        /\.(m?js|css|wasm)(\?|$)/i.test(url) ||
        (isUnsafeScheme && initiator !== "img")

      if (!isCode) continue
      if (isUnsafeScheme) {
        discoveredUnsafeUrls.add(UNSAFE_URL_SCHEMES.test(url) ? url : strippedUrl)
      }
      const existingResource = discoveredResources.get(url)
      const isWorkerInitiator = initiator === "worker" || initiator === "sharedworker"
      if (!existingResource) {
        const hash = isSameHttpOrigin(url)
          ? await hashUrl(url, { isWorker: isWorkerInitiator })
          : null
        discoveredResources.set(url, {
          url,
          hash,
          ...(initiator ? { initiatorType: initiator } : {})
        })
      } else if (
        initiator &&
        (isWorkerInitiator || !existingResource.initiatorType)
      ) {
        existingResource.initiatorType = initiator
        if (isWorkerInitiator && isSameHttpOrigin(url) && existingResource.hash !== "sha384-SW_CONTROLLED_REJECTED") {
          existingResource.hash = await hashUrl(url, { isWorker: true })
        }
      }
    }

    const detectedServiceWorkers = new Set()
    const serviceWorkerControlled = Boolean(navigator?.serviceWorker?.controller)
    if (navigator?.serviceWorker?.controller?.scriptURL) {
      detectedServiceWorkers.add(navigator.serviceWorker.controller.scriptURL)
    } else if (serviceWorkerControlled) {
      detectedServiceWorkers.add("(active-service-worker)")
    }
    if (typeof navigator?.serviceWorker?.getRegistrations === "function") {
      try {
        const registrations = await navigator.serviceWorker.getRegistrations()
        for (const reg of registrations || []) {
          const urls = [
            reg?.active?.scriptURL,
            reg?.waiting?.scriptURL,
            reg?.installing?.scriptURL
          ].filter((u) => typeof u === "string" && u.trim() !== "")
          if (urls.length > 0) {
            for (const u of urls) detectedServiceWorkers.add(u)
          } else if (reg) {
            detectedServiceWorkers.add("(registered-service-worker)")
          }
        }
      } catch (_err) {
        // Ignore unavailable getRegistrations in restricted contexts.
      }
    }

    const resources = []
    for (const [url, resource] of discoveredResources.entries()) {
      const isWorkerResource =
        resource.initiatorType === "worker" || resource.initiatorType === "sharedworker"
      if (!taggedUrls.has(url) || isWorkerResource) {
        resources.push(resource)
      }
    }

    const hasSensitiveInputs = Boolean(
      (typeof document?.querySelector === "function" &&
        document.querySelector(SENSITIVE_INPUT_SELECTOR)) ||
        (typeof document?.querySelectorAll === "function" &&
          Array.from(document.querySelectorAll("input, textarea")).some((el) =>
            isCssMaskedTextInput(el)
          ))
    )

    const headParsing = document?.readyState === "loading" && !document?.body

    const payload = {
      tags,
      inline: [...discoveredInlineHashes],
      resources,
      hasSensitiveInputs
    }
    if (headParsing) {
      payload.headParsing = true
    }
    if (detectedServiceWorkers.size > 0) {
      payload.serviceWorkers = [...detectedServiceWorkers]
    }
    if (serviceWorkerControlled) {
      payload.serviceWorkerControlled = true
    }
    if (discoveredInlineHandlers.size > 0) {
      payload.inlineHandlers = [...discoveredInlineHandlers]
    }
    if (discoveredUnsafeUrls.size > 0) {
      payload.unsafeUrls = [...discoveredUnsafeUrls]
    }
    if (discoveredWasmMetaMalformed) {
      payload.wasmIntegrityMetaMalformed = true
    } else if (discoveredWasmMetaMap) {
      payload.wasmIntegrityMeta = discoveredWasmMetaMap
    }
    if (discoveredImportMapMalformed) {
      payload.importMapMalformed = true
    } else if (discoveredImportMapIntegrity) {
      payload.importMapIntegrity = discoveredImportMapIntegrity
      if (!discoveredModuleScriptBeforeImportMap && browserSupportsImportMapIntegrity()) {
        payload.importMapIntegrityEnforced = true
      }
    }

    const response = await message({ type: "code-verify:report", report: payload })
    if (response?.status === "failed" || response?.status === "invalid") {
      engageCodeIntegrityLockdown(response.problems || [])
    }
  }

  async function flushReport() {
    timer = null
    timerIsImmediate = false
    firstScheduledAt = null
    if (reportInFlight) {
      reportNeedsRerun = true
      return
    }
    reportInFlight = true
    try {
      await report()
    } finally {
      reportInFlight = false
      if (reportNeedsRerun && enabledState === true) {
        reportNeedsRerun = false
        schedule({ immediate: true })
      }
    }
  }

  function schedule({ immediate = false } = {}) {
    if (enabledState !== true) return
    if (timerIsImmediate) return

    const now = Date.now()
    if (!immediate && firstScheduledAt === null) {
      firstScheduledAt = now
    }
    const remaining = immediate
      ? 0
      : Math.max(0, MAX_SCHEDULE_WAIT_MS - (now - firstScheduledAt))
    const delay = immediate || remaining === 0 ? 0 : Math.min(DEBOUNCE_MS, remaining)

    clearTimeout(timer)
    if (delay === 0) {
      timerIsImmediate = true
      firstScheduledAt = null
    }
    timer = setTimeout(() => flushReport(), delay)
  }

  const observer = new MutationObserver((records) => {
    if (enabledState === false) return
    let changed = false
    const prevHandlers = discoveredInlineHandlers.size
    const prevUnsafeUrls = discoveredUnsafeUrls.size
    const prevInlineTexts = discoveredInlineTexts.size
    const prevWasmMalformed = discoveredWasmMetaMalformed
    const prevImportMapMalformed = discoveredImportMapMalformed

    const attrTargetsToInspect = new Set()

    for (const record of records) {
      if (record.type === "childList") {
        for (const node of record.addedNodes || []) {
          if (inspectNode(node)) changed = true
        }
        const targetName = String(record.target?.nodeName || "").toUpperCase()
        if (targetName === "SCRIPT") {
          if (inspectScriptNode(record.target)) changed = true
        } else if (targetName === "STYLE") {
          if (inspectStyleNode(record.target)) changed = true
        }
      } else if (record.type === "attributes" && record.target) {
        if (record.target === lockdownBannerEl) continue
        const attrName = String(record.attributeName || "").toLowerCase()
        if (attrName.startsWith("on")) {
          const hasAttr =
            typeof record.target.hasAttribute === "function"
              ? record.target.hasAttribute(record.attributeName)
              : true
          if (hasAttr) {
            const tag = String(record.target.nodeName || record.target.tagName || "element").toLowerCase()
            discoveredInlineHandlers.add(`${tag}[${attrName}]`)
            changed = true
          }
        } else if (isForbiddenPasswordPhxAttr(attrName)) {
          const hasAttr =
            typeof record.target.hasAttribute === "function"
              ? record.target.hasAttribute(record.attributeName)
              : true
          if (hasAttr) {
            const tag = String(record.target.nodeName || record.target.tagName || "element").toLowerCase()
            if (isSensitiveInputElement(record.target)) {
              discoveredInlineHandlers.add(`input[type=password][${attrName}]`)
              changed = true
            } else if (tag === "form" && formContainsPasswordInput(record.target)) {
              discoveredInlineHandlers.add(`form:password[${attrName}]`)
              changed = true
            } else if (elementContainsSensitiveInput(record.target)) {
              discoveredInlineHandlers.add(`${tag}:password[${attrName}]`)
              changed = true
            }
          }
        }
        if (isSecurityRelevantAttributeMutation(record.target, attrName)) {
          attrTargetsToInspect.add(record.target)
        }
      }
    }

    for (const target of attrTargetsToInspect) {
      if (inspectSingleNode(target)) changed = true
    }

    if (lockdownActive && (!lockdownBannerEl || lockdownBannerEl.isConnected === false)) {
      renderLockdownBanner()
    }

    let headJustCompletedWithoutWasmMeta = false
    if (!headCompletedNotified && document?.body) {
      headCompletedNotified = true
      if (!discoveredWasmMetaMap) {
        headJustCompletedWithoutWasmMeta = true
        changed = true
      }
    }

    const highSignal =
      discoveredInlineHandlers.size > prevHandlers ||
      discoveredUnsafeUrls.size > prevUnsafeUrls ||
      discoveredInlineTexts.size > prevInlineTexts ||
      (!prevWasmMalformed && discoveredWasmMetaMalformed) ||
      (!prevImportMapMalformed && discoveredImportMapMalformed) ||
      headJustCompletedWithoutWasmMeta

    if ((changed || highSignal) && enabledState === true) {
      schedule({ immediate: highSignal })
    }
  })

  if (typeof chrome !== "undefined" && chrome?.runtime?.onMessage?.addListener) {
    chrome.runtime.onMessage.addListener((msg) => {
      if (msg?.type === "code-verify:lockdown" && enabledState === true) {
        engageCodeIntegrityLockdown(Array.isArray(msg.problems) ? msg.problems : [])
      } else if (msg?.type === "code-verify:reverify" && enabledState === true) {
        let isTopFrame = true
        try {
          isTopFrame = window.self === window.top
        } catch (_err) {
          isTopFrame = false
        }
        if (isTopFrame) {
          schedule({ immediate: true })
        }
      }
    })
  }

  activeMutationObserver = observer
  // Attach PerformanceObserver and MutationObserver synchronously at document_start
  // BEFORE any page <script> can clear resource timings or self-remove!
  if (typeof PerformanceObserver === "function") {
    try {
      activePerformanceObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (entry?.name) observedPerfResources.push(entry)
        }
      })
      activePerformanceObserver.observe({ type: "resource", buffered: true })
    } catch (_err) {
      activePerformanceObserver = null
    }
  }
  const observeRoot = document?.documentElement || document
  if (observeRoot) {
    observer.observe(observeRoot, {
      subtree: true,
      childList: true,
      attributes: true
    })
  }
  scanCurrentDom()

  function handleAuthMissingCryptoHookSubmit(event) {
    if (enabledState !== true) return
    if (!event) return
    const routePath = currentRoutePathname()
    if (!isAuthRoutePathname(routePath)) {
      return
    }
    const form = event.target
    if (!form || !formContainsPasswordInput(form)) return
    const formAttrs = form.attributes ? Array.from(form.attributes) : []
    if (formHasExpectedAuthCryptoHook(form, formAttrs, routePath)) return

    event.preventDefault?.()
    event.stopImmediatePropagation?.()
    discoveredInlineHandlers.add("form:password[missing-crypto-hook]")
    engageCodeIntegrityLockdown([
      "Blocked password form submission missing required client-side cryptographic hook (possible plaintext downgrade)."
    ])
    schedule({ immediate: true })
  }

  function handleUnpreventedSensitiveSubmit(event) {
    if (enabledState !== true) return
    if (!event || event.defaultPrevented) return
    if (isAuthRoutePathname(currentRoutePathname())) return
    const form = event.target
    if (!form || !formContainsPasswordInput(form)) return

    event.preventDefault?.()
    event.stopImmediatePropagation?.()
    discoveredInlineHandlers.add("form:password[native-submit]")
    engageCodeIntegrityLockdown([
      "Blocked native HTML form submission containing a password or vault unlock field on a non-auth route."
    ])
    schedule({ immediate: true })
  }

  message({ type: "code-verify:enabled" }).then((response) => {
    if (!response.enabled) {
      enabledState = false
      observer.disconnect()
      activePerformanceObserver?.disconnect?.()
      observedPerfResources.length = 0
      discoveredTags.clear()
      discoveredInlineTexts.clear()
      discoveredInlineHashes.clear()
      discoveredResources.clear()
      discoveredInlineHandlers.clear()
      discoveredUnsafeUrls.clear()
      return
    }

    enabledState = true
    // Run the initial verification scan immediately (0ms); keep debounce only
    // for subsequent benign DOM mutations.
    schedule({ immediate: true })
    if (typeof document?.addEventListener === "function") {
      document.addEventListener("DOMContentLoaded", () => schedule({ immediate: true }), { once: true })
      document.addEventListener("submit", handleAuthMissingCryptoHookSubmit, true)
      document.addEventListener("submit", handleUnpreventedSensitiveSubmit, false)
    }
    if (typeof globalThis.addEventListener === "function") {
      globalThis.addEventListener("load", () => schedule({ immediate: true }), { once: true })
    }
  })
})()
