(function contentScript() {
  const DIRECT_FILL_MESSAGE = "fill_credentials"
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
    SESSION_CHANGED: "nerve:session-changed",
    GET_FILL_ITEMS: "nerve:get-fill-items",
    FILL_ITEM: "nerve:fill-item",
    FILL_FORM: "nerve:fill-form",
    GENERATE_PASSWORD: "nerve:generate-password",
    GET_PAGE_CAPTURE: "engram:get-page-capture"
  }

  const POPOVER_ACTION_DWELL_MS =
    typeof globalThis.__ELEKTRINE_NERVE_POPOVER_DWELL_MS === "number"
      ? globalThis.__ELEKTRINE_NERVE_POPOVER_DWELL_MS
      : 300

  const state = {
    activeField: null,
    activeContext: null,
    suggestionsContext: null,
    pendingBanner: null,
    lastFilled: null,
    stagedFillTimer: null,
    suggestedPassword: "",
    popoverOpenedAt: 0
  }

  const ui = {}
  let mutationObserver = null
  let mutationFlushScheduled = false

  const NERVE_MARK_PATH =
    "M15.872 0V38.784L55.168 21.248V0H71.168V31.616L31.744 49.152H71.168V65.152H0V0H15.872Z"
  const MARK_SVG = `<svg class="nerve-mark" viewBox="0 0 72 66" aria-hidden="true"><path d="${NERVE_MARK_PATH}" /></svg>`
  const ICON_PATHS = {
    lock:
      '<path d="M16.5 10.5V6.75a4.5 4.5 0 1 0-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 0 0 2.25-2.25v-6.75a2.25 2.25 0 0 0-2.25-2.25H6.75a2.25 2.25 0 0 0-2.25 2.25v6.75a2.25 2.25 0 0 0 2.25 2.25Z" />',
    close: '<path d="M6 18 18 6M6 6l12 12" />',
    search:
      '<path d="m21 21-5.197-5.197m0 0A7.5 7.5 0 1 0 5.196 5.196a7.5 7.5 0 0 0 10.607 10.607Z" />',
    unlink:
      '<path d="M13.181 8.68a4.503 4.503 0 0 1 1.903 6.405m-9.768-2.782L3.56 14.06a4.5 4.5 0 0 0 6.364 6.365l3.129-3.129m5.614-5.615 1.757-1.757a4.5 4.5 0 0 0-6.364-6.365l-4.5 4.5c-.258.26-.479.541-.661.84m1.903 6.405a4.495 4.495 0 0 1-1.242-.88 4.483 4.483 0 0 1-1.062-1.683m6.587 2.345 5.907 5.907m-5.907-5.907L8.898 8.898M2.991 2.99 8.898 8.9" />',
    key:
      '<path d="M15.75 5.25a3 3 0 0 1 3 3m3 0a6 6 0 0 1-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1 1 21.75 8.25Z" />',
    alert:
      '<path d="M12 9v3.75m9-.75a9 9 0 1 1-18 0 9 9 0 0 1 18 0Zm-9 3.75h.008v.008H12v-.008Z" />',
    warning:
      '<path d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126ZM12 15.75h.007v.008H12v-.008Z" />',
    check: '<path d="M9 12.75 11.25 15 15 9.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z" />',
    external:
      '<path d="M13.5 6H5.25A2.25 2.25 0 0 0 3 8.25v10.5A2.25 2.25 0 0 0 5.25 21h10.5A2.25 2.25 0 0 0 18 18.75V10.5m-10.5 6L21 3m0 0h-5.25M21 3v5.25" />',
    card:
      '<path d="M2.25 8.25h19.5M2.25 9h19.5m-16.5 5.25h6m-6 2.25h3m-3.75 3h15a2.25 2.25 0 0 0 2.25-2.25V6.75A2.25 2.25 0 0 0 19.5 4.5h-15a2.25 2.25 0 0 0-2.25 2.25v10.5A2.25 2.25 0 0 0 4.5 19.5Z" />',
    identity:
      '<path d="M15 9h3.75M15 12h3.75M15 15h3.75M4.5 19.5h15a2.25 2.25 0 0 0 2.25-2.25V6.75A2.25 2.25 0 0 0 19.5 4.5h-15a2.25 2.25 0 0 0-2.25 2.25v10.5A2.25 2.25 0 0 0 4.5 19.5Zm6-10.125a1.875 1.875 0 1 1-3.75 0 1.875 1.875 0 0 1 3.75 0Zm1.294 6.336a6.721 6.721 0 0 1-3.17.789 6.721 6.721 0 0 1-3.168-.789 3.376 3.376 0 0 1 6.338 0Z" />',
    refresh:
      '<path d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0 3.181 3.183a8.25 8.25 0 0 0 13.803-3.7M4.031 9.865a8.25 8.25 0 0 1 13.803-3.7l3.181 3.182m0-4.991v4.99" />'
  }
  const ITEM_KINDS = {
    card: { plural: "Cards", empty: "No saved cards", missing: "No card fields on this page.", filled: "Card filled from Nerve." },
    identity: {
      plural: "Addresses",
      empty: "No saved identities",
      missing: "No address fields on this page.",
      filled: "Address filled from Nerve."
    }
  }

  const { CSS_VAR_BY_THEME_KEY, resolveTheme } = nerveContent.inlineTheme
  const {
    hostLabel,
    successMessageForFill,
    stagedFillBlockedMessage,
    safeHost,
    hostsRelated,
    escapeHtml,
    escapeAttribute
  } = nerveContent.text
  const {
    fillCredentials,
    loginContextForField,
    findPasswordField,
    findUsernameField,
    validField,
    rankPasswordCandidates,
    looksLikePasswordChange,
    selectedText
  } = nerveContent.loginFields({ activeField: () => state.activeField })
  const {
    inlineButtonSize,
    inlineButtonPosition,
    applyInlineFieldStyle,
    viewportRect,
    clamp
  } = nerveContent.inlineLayout(ui)
  const {
    fillContextForField,
    fillItem,
    isVisible,
    newPasswordContext,
    passwordFieldRoles,
    setControlValue
  } = nerveContent.formFields()

  initialize()

  function initialize() {
    if (!isSupportedPage()) return

    ensureUi()
    applyInlineTheme(null)
    void refreshInlineTheme()
    window.matchMedia?.("(prefers-color-scheme: light)")?.addEventListener("change", () => {
      void refreshInlineTheme()
    })
    bindExtensionMessages()
    bindPageEvents()
    refreshLoginBindings()
    scheduleStagedFillCheck(0)
    maybeShowPendingSavePrompt()
  }

  function bindExtensionMessages() {
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (message?.type === MESSAGE_TYPES.SESSION_CHANGED) {
        Promise.resolve()
          .then(async () => {
            await handleSessionChanged(message.status)
            sendResponse({ ok: true })
          })
          .catch((error) => {
            sendResponse({ ok: false, error: error.message })
          })

        return true
      }

      if (message?.type === MESSAGE_TYPES.AUTOFILL) {
        handleAutofillRequest(message.entryId)
          .then(() => sendResponse({ ok: true }))
          .catch((error) => sendResponse({ ok: false, error: error.message }))

        return true
      }

      if (message?.type === MESSAGE_TYPES.FILL_FORM) {
        try {
          sendResponse({ ok: true, filled: fillItemIntoPage(message.item || {}) })
        } catch (error) {
          sendResponse({ ok: false, error: error.message })
        }
        return true
      }

      if (message?.type === MESSAGE_TYPES.GET_PAGE_CAPTURE) {
        sendResponse({
          ok: true,
          capture: pageCapturePayload()
        })
        return true
      }

      if (message?.type !== DIRECT_FILL_MESSAGE) {
        return false
      }

      Promise.resolve()
        .then(async () => {
          const payload = message.payload || {}
          if (
            typeof payload.expectedOrigin !== "string" ||
            payload.expectedOrigin !== location.origin
          ) {
            throw new Error("This login doesn't belong to the current site.")
          }
          const result = fillCredentials(payload, state.activeContext)

          const stagedResponse = await runtimeMessage(
            result.filled.password
              ? { type: MESSAGE_TYPES.CLEAR_STAGED_FILL }
              : payload.entryId
                ? {
                    type: MESSAGE_TYPES.STAGE_ENTRY_FILL,
                    payload: {
                      entryId: payload.entryId,
                      pageUrl: location.href,
                      website: location.origin
                    }
                  }
                : { type: MESSAGE_TYPES.CLEAR_STAGED_FILL }
          )

          if (!stagedResponse.ok) {
            throw new Error(stagedResponse.error)
          }

          if (result.filled.password) {
            rememberFilledCredentials(payload)
          }

          sendResponse({
            ok: true,
            result,
            staged: !result.filled.password && Boolean(payload.entryId)
          })
        })
        .catch((error) => {
          sendResponse({ ok: false, error: error.message })
        })

      return true
    })
  }

  function extractReadablePageText() {
    const root =
      document.querySelector?.("article, main, [role='main']") ||
      document.body ||
      document.documentElement
    if (!root) return ""

    const raw =
      typeof root.innerText === "string" && root.innerText.trim() !== ""
        ? root.innerText
        : root.textContent || ""

    const cleaned = String(raw)
      .replace(/\r\n/g, "\n")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim()

    if (cleaned.length >= 80 || root === document.body || !document.body) {
      return cleaned.slice(0, 200_000)
    }

    const fallbackRaw =
      typeof document.body.innerText === "string" && document.body.innerText.trim() !== ""
        ? document.body.innerText
        : document.body.textContent || ""
    return String(fallbackRaw)
      .replace(/\r\n/g, "\n")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim()
      .slice(0, 200_000)
  }

  function pageCapturePayload() {
    if (nerveContent.readabilityMd?.extractPageCapture) {
      const extracted = nerveContent.readabilityMd.extractPageCapture(document, location.href)
      const selection = extracted.selectionText || selectedText()
      return {
        ...extracted,
        url: location.href,
        title: extracted.title || document.title || location.hostname || "Captured page",
        selectionText: selection,
        pageText: selection ? "" : extracted.pageText || extractReadablePageText()
      }
    }
    const selection = selectedText()
    return {
      url: location.href,
      title: document.title || location.hostname || "Captured page",
      selectionText: selection,
      pageText: selection ? "" : extractReadablePageText()
    }
  }

  async function handleSessionChanged(status) {
    await refreshInlineTheme()

    if (status === "locked") {
      if (ui.popover.style.display === "block") {
        renderInlineState("locked")
      }

      if (state.pendingBanner) {
        await maybeShowPendingSavePrompt()
      }

      return
    }

    scheduleStagedFillCheck(0)
    await maybeShowPendingSavePrompt()

    if (ui.popover.style.display === "block" && state.suggestionsContext) {
      await renderSuggestions()
    }
  }

  function bindPageEvents() {
    document.addEventListener("focusin", handleFocusIn, true)
    document.addEventListener("focusout", handleFocusOut, true)
    document.addEventListener("click", handleDocumentClick, true)
    document.addEventListener("keydown", handleFieldKeydown, true)
    window.addEventListener("scroll", updateInlineUiPosition, true)
    window.addEventListener("resize", updateInlineUiPosition)
    window.visualViewport?.addEventListener("scroll", updateInlineUiPosition)
    window.visualViewport?.addEventListener("resize", updateInlineUiPosition)
    window.addEventListener("pageshow", () => {
      refreshLoginBindings()
      scheduleStagedFillCheck(150)
      maybeShowPendingSavePrompt()
    })

    installHistoryListeners()

    const scheduleMutationRefresh = () => {
      if (mutationFlushScheduled) return
      mutationFlushScheduled = true
      const flush = () => {
        mutationFlushScheduled = false
        refreshLoginBindings()
        updateInlineUiPosition()
        scheduleStagedFillCheck(180)
      }
      if (typeof window.requestAnimationFrame === "function") {
        window.requestAnimationFrame(flush)
      } else {
        window.setTimeout(flush, 32)
      }
    }

    mutationObserver = new MutationObserver((records) => {
      // Ignore pure text-only mutations or mutations inside our own shadow host.
      let relevant = false
      for (const record of records || []) {
        if (record.target === ui.host) continue
        if (record.addedNodes && record.addedNodes.length > 0) {
          for (const node of record.addedNodes) {
            if (node !== ui.host && node?.nodeType === 1) {
              relevant = true
              break
            }
          }
        } else if (record.removedNodes && record.removedNodes.length > 0 && state.activeField) {
          relevant = true
        }
        if (relevant) break
      }
      if (relevant) scheduleMutationRefresh()
    })

    mutationObserver.observe(document.documentElement, {
      childList: true,
      subtree: true
    })
  }

  function ensureUi() {
    if (ui.host) return

    ui.host = document.createElement("div")
    ui.host.id = "elektrine-nerve-inline-root"
    document.documentElement.appendChild(ui.host)

    ui.shadow = ui.host.attachShadow({ mode: "closed" })
    ui.shadow.innerHTML = `
      <style>${nerveContent.inlineStyles}</style>
      <button class="nerve-button" type="button" aria-label="Fill with Nerve" title="Fill with Nerve">
        <svg class="nerve-logo" viewBox="0 0 72 66" aria-hidden="true">
          <path d="${NERVE_MARK_PATH}" />
        </svg>
      </button>
      <div class="nerve-popover" role="dialog" aria-label="Nerve logins"></div>
      <div class="nerve-banner" role="dialog" aria-label="Nerve"></div>
    `

    ui.button = ui.shadow.querySelector(".nerve-button")
    ui.popover = ui.shadow.querySelector(".nerve-popover")
    ui.banner = ui.shadow.querySelector(".nerve-banner")

    enableManualPopover(ui.button)
    enableManualPopover(ui.popover)
    enableManualPopover(ui.banner)

    ui.button.addEventListener("click", handleInlineButtonClick)
    ui.shadow.addEventListener("click", handleShadowClick)
    ui.shadow.addEventListener("keydown", handleShadowKeydown)
  }

  function enableManualPopover(el) {
    if (!el || typeof el.showPopover !== "function" || typeof el.hidePopover !== "function") {
      return
    }
    try {
      el.setAttribute("popover", "manual")
    } catch (_error) {
      // Fall back gracefully when Top Layer popover is unsupported.
    }
  }

  function openTopLayer(el) {
    if (!el || typeof el.showPopover !== "function") return
    try {
      if (!el.matches?.(":popover-open")) {
        el.showPopover()
      }
    } catch (_error) {
      // Fall back gracefully when Top Layer popover is unavailable.
    }
  }

  function closeTopLayer(el) {
    if (!el || typeof el.hidePopover !== "function") return
    try {
      if (!el.matches || el.matches(":popover-open")) {
        el.hidePopover()
      }
    } catch (_error) {
      // Fall back gracefully when Top Layer popover is unavailable.
    }
  }

  function showPopover() {
    const wasHidden = ui.popover.style.display !== "block"
    ui.popover.style.display = "block"
    if (wasHidden) {
      state.popoverOpenedAt = Date.now()
    }
    openTopLayer(ui.popover)
  }

  function showBanner() {
    ui.banner.style.display = "block"
    openTopLayer(ui.banner)
  }

  async function refreshInlineTheme() {
    try {
      const response = await runtimeMessage({ type: MESSAGE_TYPES.GET_THEME })

      if (response.ok) {
        applyInlineTheme(response.theme || null, { monarchMode: Boolean(response.monarchMode) })
      }
    } catch (_error) {
      applyInlineTheme(null)
    }
  }

  function icon(name) {
    return `<svg class="nerve-icon" viewBox="0 0 24 24" aria-hidden="true">${ICON_PATHS[name] || ""}</svg>`
  }

  function avatarLetter(value) {
    const first = Array.from(String(value || "").trim())[0]
    return escapeHtml(first ? first.toUpperCase() : "?")
  }

  function onPrimaryColor(hex) {
    if (typeof hex !== "string" || !/^#[0-9a-f]{6}$/i.test(hex)) {
      return "#03131f"
    }

    const channel = (offset) => {
      const value = Number.parseInt(hex.slice(offset, offset + 2), 16) / 255
      return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
    }
    const luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)

    // Pick whichever text color has the higher WCAG contrast against the primary.
    const contrastWithWhite = 1.05 / (luminance + 0.05)
    const contrastWithDark = (luminance + 0.05) / 0.0569

    return contrastWithDark >= contrastWithWhite ? "#03131f" : "#ffffff"
  }

  function applyInlineTheme(theme, { monarchMode = false } = {}) {
    if (!ui.host) return

    const { scheme, values, monarch } = resolveTheme(theme, { monarchMode })

    for (const [themeKey, cssVar] of Object.entries(CSS_VAR_BY_THEME_KEY)) {
      ui.host.style.setProperty(cssVar, values[themeKey])
    }

    ui.host.style.setProperty("color-scheme", scheme)
    ui.host.style.setProperty("--surface", scheme === "light" ? "var(--bg)" : "var(--bg-elevated)")
    ui.host.style.setProperty("--input-bg", scheme === "light" ? "#ffffff" : "var(--bg)")
    ui.host.style.setProperty("--muted", `${values.color_base_content}b3`)
    ui.host.style.setProperty("--muted-strong", `${values.color_base_content}db`)
    ui.host.style.setProperty(
      "--primary-strong",
      `color-mix(in srgb, var(--primary) 78%, ${scheme === "light" ? "#000000" : "#ffffff"} 22%)`
    )
    ui.host.style.setProperty(
      "--on-primary",
      monarch && scheme === "dark" ? "#180205" : onPrimaryColor(values.color_primary)
    )
    ui.host.style.setProperty(
      "--shadow",
      scheme === "light"
        ? "0 12px 32px -6px rgba(15, 23, 42, 0.22)"
        : "0 12px 32px -6px rgba(0, 0, 0, 0.6)"
    )
  }

  function refreshLoginBindings() {
    Array.from(document.forms).forEach((form) => {
      if (form.dataset.elektrineNerveBound === "true") return
      if (!findPasswordField({ form })) return

      form.addEventListener("submit", handleFormSubmit, true)
      form.dataset.elektrineNerveBound = "true"
    })
  }

  function handleFocusIn(event) {
    const field = event.target

    if (!(field instanceof HTMLInputElement)) {
      return
    }

    const context = contextForField(field)

    if (!context) {
      hideInlineButton()
      return
    }

    state.activeField = field
    state.activeContext = context
    state.suggestionsContext = context
    showInlineButton(field)

    if (field.type === "password") {
      scheduleStagedFillCheck(0)
    }
  }

  function handleFocusOut(event) {
    if (event.target !== state.activeField) {
      return
    }

    window.setTimeout(() => {
      const active = document.activeElement

      if (active === ui.host) {
        return
      }

      if (!(active instanceof HTMLInputElement) || !contextForField(active)) {
        state.activeField = null
        state.activeContext = null
        state.suggestionsContext = null
        hideInlineButton()
      }
    }, 0)
  }

  function handleDocumentClick(event) {
    const target = event.target

    if (ui.host.contains(target)) {
      return
    }

    if (state.activeField && target === state.activeField) {
      return
    }

    hidePopover()
  }

  // ArrowDown opens the dropdown (or moves into it); Escape closes it.
  function handleFieldKeydown(event) {
    if (!event || event.isTrusted !== true) return
    if (event.target !== state.activeField || !state.suggestionsContext) return
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.isComposing) return

    const open = ui.popover.style.display === "block"

    if (event.key === "ArrowDown") {
      if (!isHostUiIntegrityOk(ui.button)) {
        hideInlineButton()
        return
      }
      event.preventDefault()
      event.stopPropagation()

      if (open) {
        focusPopover()
      } else {
        void renderSuggestions({ focus: true })
      }
    } else if (event.key === "Escape" && open) {
      event.preventDefault()
      event.stopPropagation()
      hidePopover()
    }
  }

  function focusPopover() {
    const target = ui.popover.querySelector(".nerve-item:not(:disabled)") || ui.popover.querySelector("button")
    target?.focus()
  }

  function closePopoverToField() {
    hidePopover()
    state.activeField?.focus()
  }

  // Sent by the keyboard shortcut and the context menu. With an entry id the
  // login is filled straight away, otherwise the dropdown opens on the field.
  async function handleAutofillRequest(entryId) {
    const field = autofillTargetField()
    const login = field ? loginContextForField(field) : null
    const context = login ? { ...login, mode: "login" } : null

    if (context) {
      if (document.activeElement !== field) field.focus()
      state.activeField = field
      state.activeContext = context
      state.suggestionsContext = context
      showInlineButton(field)
    }

    if (entryId) {
      try {
        await fillEntryById(entryId)
      } catch (error) {
        showBannerStatus(error.message, "error")
      }
      return
    }

    if (!context) {
      showBannerStatus("No login field was found on this page.", "warning")
      return
    }

    await renderSuggestions({ focus: true })
  }

  function autofillTargetField() {
    const active = document.activeElement

    if (active instanceof HTMLInputElement && loginContextForField(active)) {
      return active
    }

    if (state.activeField && document.contains(state.activeField) && loginContextForField(state.activeField)) {
      return state.activeField
    }

    return findPasswordField()
  }

  function isHostUiIntegrityOk(actionElement) {
    if (!ui.host || !document.contains(ui.host)) return false

    const hostStyle = window.getComputedStyle(ui.host)
    if (
      !hostStyle ||
      hostStyle.display === "none" ||
      hostStyle.visibility !== "visible" ||
      hostStyle.pointerEvents === "none" ||
      Number.parseFloat(hostStyle.opacity) < 0.95 ||
      (hostStyle.transform && hostStyle.transform !== "none") ||
      (hostStyle.filter && hostStyle.filter !== "none") ||
      (hostStyle.maskImage && hostStyle.maskImage !== "none") ||
      (hostStyle.webkitMaskImage && hostStyle.webkitMaskImage !== "none") ||
      (hostStyle.clip && hostStyle.clip !== "auto") ||
      (hostStyle.clipPath && hostStyle.clipPath !== "none")
    ) {
      return false
    }

    let parent = ui.host.parentElement
    while (parent) {
      const ps = window.getComputedStyle(parent)
      if (
        ps &&
        (ps.display === "none" ||
          ps.visibility === "hidden" ||
          Number.parseFloat(ps.opacity) < 0.95 ||
          (ps.filter && ps.filter !== "none") ||
          (ps.maskImage && ps.maskImage !== "none") ||
          (ps.webkitMaskImage && ps.webkitMaskImage !== "none") ||
          (ps.clip && ps.clip !== "auto") ||
          (ps.clipPath && ps.clipPath !== "none"))
      ) {
        return false
      }
      parent = parent.parentElement
    }

    if (actionElement && typeof actionElement.getBoundingClientRect === "function") {
      const rect = actionElement.getBoundingClientRect()
      if (rect.width < 8 || rect.height < 8) return false

      const cx = rect.left + rect.width / 2
      const cy = rect.top + rect.height / 2
      const viewW = window.innerWidth || document.documentElement?.clientWidth || 0
      const viewH = window.innerHeight || document.documentElement?.clientHeight || 0
      if (cx < 0 || cy < 0 || (viewW > 0 && cx > viewW) || (viewH > 0 && cy > viewH)) {
        return false
      }

      if (typeof document.elementsFromPoint === "function") {
        const hits = document.elementsFromPoint(cx, cy)
        if (!hits.length || hits[0] !== ui.host) {
          return false
        }
      }
    }

    return true
  }

  async function handleInlineButtonClick(event) {
    if (event && event.isTrusted !== true) {
      return
    }

    if (!isHostUiIntegrityOk(ui.button)) {
      hideInlineButton()
      return
    }

    if (!state.suggestionsContext) {
      return
    }

    if (ui.popover.style.display === "block") {
      hidePopover()
      return
    }

    await renderSuggestions()
  }

  // A focused field is one of: a login, a card or address form, or a new password.
  function contextForField(field) {
    const newPassword = newPasswordContext(field)
    if (newPassword) return { ...newPassword, mode: "new-password" }

    const fill = fillContextForField(field)
    if (fill) return fill

    const login = loginContextForField(field)
    return login ? { ...login, mode: "login" } : null
  }

  async function renderSuggestions(options = {}) {
    const mode = state.suggestionsContext?.mode

    if (mode === "card" || mode === "identity") return renderItemSuggestions(mode, options)
    if (mode === "new-password") return renderPasswordSuggestion(options)
    return renderLoginSuggestions(options)
  }

  function showPopoverLoading() {
    ui.popover.innerHTML = `
      ${renderPopoverHeader()}
      <div class="nerve-state" role="status">
        <span class="nerve-state-icon is-loading"><span class="nerve-spinner"></span></span>
        <p class="nerve-state-text">Searching your vault…</p>
      </div>
    `
    positionPopover()
    showPopover()
    ui.button.setAttribute("aria-expanded", "true")
  }

  async function renderLoginSuggestions({ focus = false } = {}) {
    const query =
      state.suggestionsContext.usernameField?.value?.trim() ||
      state.suggestionsContext.field?.value?.trim() ||
      ""

    showPopoverLoading()

    try {
      const response = await runtimeMessage({
        type: MESSAGE_TYPES.GET_SUGGESTIONS,
        pageUrl: location.href,
        query
      })

      if (!response.ok) {
        renderInlineState("error", response.error)
        return
      }

      if (response.status !== "ready") {
        renderInlineState(response.status)
        if (focus) focusPopover()
        return
      }

      if (!response.entries.length) {
        ui.popover.innerHTML = `
          ${renderPopoverHeader()}
          <div class="nerve-state">
            <span class="nerve-state-icon">${icon("search")}</span>
            <p class="nerve-state-title">No saved logins</p>
            <p class="nerve-state-text">Nothing in your vault matches ${escapeHtml(hostLabel())} yet.</p>
            <div class="nerve-state-actions">
              <button class="nerve-btn" data-action="open-manager" type="button">Open vault</button>
            </div>
          </div>
        `
        positionPopover()
        if (focus) focusPopover()
        return
      }

      ui.popover.innerHTML = `
        ${renderPopoverHeader()}
        <p class="nerve-section-label" id="nerve-list-label">Logins</p>
        <div class="nerve-list" role="group" aria-labelledby="nerve-list-label">
          ${response.entries.map(renderSuggestionItem).join("")}
        </div>
        <div class="nerve-foot">
          <button class="nerve-text-btn" data-action="open-manager" type="button">
            Open vault ${icon("external")}
          </button>
        </div>
      `
      positionPopover()
      if (focus) focusPopover()
    } catch (error) {
      renderInlineState("error", error.message)
      positionPopover()
    }
  }

  async function renderItemSuggestions(kind, { focus = false } = {}) {
    const info = ITEM_KINDS[kind]
    const noun = kind === "card" ? "cards" : "addresses"

    showPopoverLoading()

    try {
      const response = await runtimeMessage({ type: MESSAGE_TYPES.GET_FILL_ITEMS, kind })

      if (!response.ok) {
        renderInlineState("error", response.error, noun)
        return
      }

      if (response.status !== "ready") {
        renderInlineState(response.status, "", noun)
        if (focus) focusPopover()
        return
      }

      if (!response.items.length) {
        ui.popover.innerHTML = `
          ${renderPopoverHeader()}
          <div class="nerve-state">
            <span class="nerve-state-icon">${icon(kind)}</span>
            <p class="nerve-state-title">${escapeHtml(info.empty)}</p>
            <p class="nerve-state-text">Add one in your vault to fill ${noun} here.</p>
            <div class="nerve-state-actions">
              <button class="nerve-btn" data-action="open-manager" type="button">Open vault</button>
            </div>
          </div>
        `
        positionPopover()
        if (focus) focusPopover()
        return
      }

      ui.popover.innerHTML = `
        ${renderPopoverHeader()}
        <p class="nerve-section-label" id="nerve-list-label">${escapeHtml(info.plural)}</p>
        <div class="nerve-list" role="group" aria-labelledby="nerve-list-label">
          ${response.items.map((item) => renderFillItem(item, kind)).join("")}
        </div>
        <div class="nerve-foot">
          <button class="nerve-text-btn" data-action="open-manager" type="button">
            Open vault ${icon("external")}
          </button>
        </div>
      `
      positionPopover()
      if (focus) focusPopover()
    } catch (error) {
      renderInlineState("error", error.message, noun)
    }
  }

  function renderFillItem(item, kind) {
    const title = item.title || (kind === "card" ? "Card" : "Identity")
    const meta = item.folder || (kind === "card" ? "Card" : "Identity")

    return `
      <button
        class="nerve-item"
        data-action="fill-item"
        data-kind="${escapeAttribute(kind)}"
        data-entry-id="${escapeAttribute(item.id)}"
        type="button"
        aria-label="${escapeAttribute(`Fill ${title}`)}"
      >
        <span class="nerve-avatar" aria-hidden="true">${icon(kind)}</span>
        <span class="nerve-item-text">
          <span class="nerve-item-title">${escapeHtml(title)}</span>
          <span class="nerve-item-meta">${escapeHtml(meta)}</span>
        </span>
        <span class="nerve-item-fill" aria-hidden="true">Fill</span>
      </button>
    `
  }

  async function renderPasswordSuggestion({ focus = false, refocus = false } = {}) {
    const context = state.suggestionsContext
    let response

    try {
      response = await runtimeMessage({ type: MESSAGE_TYPES.GENERATE_PASSWORD })
    } catch (error) {
      response = { ok: false, error: error.message }
    }

    if (state.suggestionsContext !== context) return

    if (response.ok && !response.allowed) {
      // Elektrine's own account password unlocks the vault, so it is never suggested.
      const login = loginContextForField(context.field)
      if (!login) {
        hidePopover()
        return
      }

      state.activeContext = state.suggestionsContext = { ...login, mode: "login" }
      await renderLoginSuggestions({ focus })
      return
    }

    if (!response.ok) {
      renderInlineState("error", response.error)
      showPopover()
      return
    }

    state.suggestedPassword = response.password
    const fills = context.confirmFields.length ? "the new password and its confirmation" : "the new password"

    ui.popover.innerHTML = `
      ${renderPopoverHeader()}
      <p class="nerve-section-label" id="nerve-list-label">Suggested password</p>
      <div class="nerve-suggest" role="group" aria-labelledby="nerve-list-label">
        <button class="nerve-item" data-action="use-password" type="button" aria-label="Use suggested password">
          <span class="nerve-avatar" aria-hidden="true">${icon("key")}</span>
          <span class="nerve-item-text">
            <span class="nerve-item-title">Use this password</span>
            <span class="nerve-item-meta nerve-mono">${escapeHtml(response.password)}</span>
          </span>
        </button>
        <button
          class="nerve-icon-btn"
          data-action="regenerate-password"
          type="button"
          aria-label="Generate another password"
          title="Generate another"
        >${icon("refresh")}</button>
      </div>
      <p class="nerve-suggest-note">Fills ${fills}. Nerve offers to save it when you submit the form.</p>
    `
    showPopover()
    ui.button.setAttribute("aria-expanded", "true")
    positionPopover()

    if (refocus) ui.popover.querySelector('[data-action="regenerate-password"]')?.focus()
    else if (focus) focusPopover()
  }

  async function useSuggestedPassword() {
    const context = state.suggestionsContext
    const password = state.suggestedPassword

    if (context?.mode !== "new-password" || !password) return

    const targets = [...context.newFields, ...context.confirmFields].filter((field) => document.contains(field))
    targets.forEach((field) => setControlValue(field, password))
    hidePopover()
    state.suggestedPassword = ""

    // Recorded now so a form that never fires submit still gets the save prompt
    // once the page moves on; a real submit records it again with the username.
    const usernameField = targets[0] ? findUsernameField(targets[0]) : null
    await runtimeMessage({
      type: MESSAGE_TYPES.RECORD_SUBMISSION,
      payload: {
        submitUrl: location.href,
        website: location.origin,
        username: usernameField?.value?.trim() || "",
        password,
        pageTitle: document.title || hostLabel(),
        newPassword: true
      }
    }).catch(() => {})

    showBannerStatus("Strong password filled. Nerve will offer to save it when you submit.", "success")
  }

  async function handleFillItemAction(button) {
    const entryId = Number.parseInt(button.dataset.entryId || "", 10)
    const kind = button.dataset.kind

    if (Number.isNaN(entryId) || button.disabled || !ITEM_KINDS[kind]) {
      return
    }

    button.disabled = true

    try {
      const response = await runtimeMessage({ type: MESSAGE_TYPES.FILL_ITEM, entryId })

      if (!response.ok) {
        throw new Error(response.error)
      }

      hidePopover()
      showBannerStatus(ITEM_KINDS[kind].filled, "success")
    } catch (error) {
      renderInlineState("error", error.message, kind === "card" ? "cards" : "addresses")
    } finally {
      button.disabled = false
    }
  }

  // The background sends a decrypted card or identity here once the user
  // picked it, from the dropdown or the popup.
  function fillItemIntoPage(item) {
    const info = ITEM_KINDS[item.type]

    if (!info) {
      throw new Error("Nerve can only fill cards and identities into forms.")
    }

    const context = state.suggestionsContext
    const preferred = context?.mode === item.type && document.contains(context.field) ? context.field : null
    const count = fillItem(item.type, item.values || {}, preferred)

    if (!count) {
      throw new Error(info.missing)
    }

    return { count }
  }

  function renderPopoverHeader() {
    return `
      <header class="nerve-head">
        <span class="nerve-brand">${MARK_SVG}Nerve</span>
        <span class="nerve-host">${escapeHtml(hostLabel())}</span>
      </header>
    `
  }

  function renderInlineState(status, errorMessage = "", noun = "logins") {
    let iconName = "alert"
    let iconClass = ""
    let title = ""
    let message = ""
    let actions = ""

    if (status === "locked") {
      iconName = "lock"
      title = "Nerve is locked"
      message = `Unlock your vault to fill ${noun} on this page.`
      actions = '<button class="nerve-btn is-primary" data-action="open-manager" type="button">Unlock</button>'
    } else if (status === "disconnected") {
      iconName = "unlink"
      title = "Not connected"
      message = "Sign in to Elektrine in Nerve settings to use autofill."
      actions = '<button class="nerve-btn is-primary" data-action="open-options" type="button">Open settings</button>'
    } else if (status === "unconfigured") {
      iconName = "key"
      title = "Encryption not set up"
      message = `Set up account-password encryption in Elektrine before Nerve can fill ${noun}.`
      actions = '<button class="nerve-btn" data-action="open-options" type="button">Open settings</button>'
    } else {
      iconClass = " is-error"
      title = "Something went wrong"
      message = errorMessage || `Could not load ${noun} from your vault.`
    }

    ui.popover.innerHTML = `
      ${renderPopoverHeader()}
      <div class="nerve-state">
        <span class="nerve-state-icon${iconClass}">${icon(iconName)}</span>
        <p class="nerve-state-title">${escapeHtml(title)}</p>
        <p class="nerve-state-text">${escapeHtml(message)}</p>
        ${actions ? `<div class="nerve-state-actions">${actions}</div>` : ""}
      </div>
    `
    positionPopover()
  }

  function renderSuggestionItem(entry) {
    const title = entry.title || entry.website || "Untitled login"
    const meta = entry.login_username || entry.website || ""

    return `
      <button
        class="nerve-item"
        data-action="fill-entry"
        data-entry-id="${escapeAttribute(entry.id)}"
        type="button"
        aria-label="${escapeAttribute(meta ? `Fill ${title}, ${meta}` : `Fill ${title}`)}"
      >
        <span class="nerve-avatar" aria-hidden="true">${avatarLetter(title)}</span>
        <span class="nerve-item-text">
          <span class="nerve-item-title">${escapeHtml(title)}</span>
          ${meta ? `<span class="nerve-item-meta">${escapeHtml(meta)}</span>` : ""}
        </span>
        <span class="nerve-item-fill" aria-hidden="true">Fill</span>
      </button>
    `
  }

  async function handleShadowClick(event) {
    if (!event || event.isTrusted !== true) {
      return
    }

    const target = event.target?.closest?.("[data-action]")

    if (!target) return

    await executeShadowAction(target)
  }

  async function executeShadowAction(target) {
    if (!target) return

    const action = target.dataset.action

    if (action === "fill-entry" || action === "fill-item" || action === "use-password") {
      if (state.popoverOpenedAt > 0 && Date.now() - state.popoverOpenedAt < POPOVER_ACTION_DWELL_MS) {
        return
      }
      if (!isHostUiIntegrityOk(target)) {
        hidePopover()
        return
      }
    }

    if (action === "fill-entry") {
      await handleFillEntryAction(target)
      return
    }

    if (action === "fill-item") {
      if (!state.activeField || !isVisible(state.activeField)) {
        hidePopover()
        return
      }
      await handleFillItemAction(target)
      return
    }

    if (action === "use-password") {
      await useSuggestedPassword()
      return
    }

    if (action === "regenerate-password") {
      await renderPasswordSuggestion({ refocus: true })
      return
    }

    if (action === "open-options") {
      await runtimeMessage({ type: MESSAGE_TYPES.OPEN_OPTIONS })
      return
    }

    if (action === "open-manager") {
      await runtimeMessage({ type: MESSAGE_TYPES.OPEN_MANAGER })
      return
    }

    if (action === "dismiss-save") {
      await dismissPendingSavePrompt()
      return
    }

    if (action === "close-banner") {
      hideBanner()
      return
    }

    if (action === "never-save") {
      await neverSaveForSite()
      return
    }

    if (action === "save-pending") {
      await handleSavePendingAction()
    }
  }

  async function handleShadowKeydown(event) {
    if (!event || event.isTrusted !== true) {
      return
    }

    if (ui.popover.contains(event.target)) {
      handlePopoverKeydown(event)
    }
  }

  function handlePopoverKeydown(event) {
    if (!event || event.isTrusted !== true) return
    if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing) return

    if (event.key === "Escape") {
      event.preventDefault()
      event.stopPropagation()
      closePopoverToField()
      return
    }

    const row = event.target.closest?.(".nerve-item")
    if (!row) return

    if (event.key === "Enter") {
      event.preventDefault()
      event.stopPropagation()
      void executeShadowAction(row)
      return
    }

    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return

    event.preventDefault()
    event.stopPropagation()

    const rows = Array.from(ui.popover.querySelectorAll(".nerve-item"))
    const index = rows.indexOf(row) + (event.key === "ArrowDown" ? 1 : -1)

    if (index < 0) {
      state.activeField?.focus()
    } else {
      rows[Math.min(index, rows.length - 1)].focus()
    }
  }

  async function handleFillEntryAction(button) {
    const entryId = Number.parseInt(button.dataset.entryId || "", 10)

    if (Number.isNaN(entryId) || button.disabled) {
      return
    }

    button.disabled = true

    try {
      await fillEntryById(entryId)
    } catch (error) {
      renderInlineState("error", error.message)
    } finally {
      button.disabled = false
    }
  }

  async function fillEntryById(entryId) {
    const response = await runtimeMessage({
      type: MESSAGE_TYPES.FILL_ENTRY,
      entryId,
      pageUrl: location.href
    })

    if (!response.ok) {
      throw new Error(response.error)
    }

    const context = state.suggestionsContext
    const shouldStage = shouldStageSelectedEntry(context)

    const stagedResponse = await runtimeMessage(
      shouldStage
        ? {
            type: MESSAGE_TYPES.STAGE_ENTRY_FILL,
            payload: {
              entryId,
              pageUrl: location.href,
              website: location.origin
            }
          }
        : {
            type: MESSAGE_TYPES.CLEAR_STAGED_FILL
          }
    )

    if (!stagedResponse.ok) {
      throw new Error(stagedResponse.error)
    }

    const result = fillCredentials(response.credentials, context)

    if (result.filled.password) {
      rememberFilledCredentials(response.credentials)
    }

    hidePopover()
    showBannerStatus(successMessageForFill(result, shouldStage), "success")
  }

  async function handleFormSubmit(event) {
    const form = event.target

    if (!(form instanceof HTMLFormElement)) {
      return
    }

    const submission = captureSubmission(form)

    if (!submission) {
      return
    }

    const response = await runtimeMessage({
      type: MESSAGE_TYPES.RECORD_SUBMISSION,
      payload: submission
    })

    if (response.ok && response.recorded) {
      schedulePendingSaveCheck()
    }
  }

  function captureSubmission(form) {
    const passwordFields = Array.from(form.querySelectorAll('input[type="password"]')).filter(validField)

    if (!passwordFields.length) {
      return null
    }

    // Sign-up and change-password forms save the new password once it matches its confirmation.
    const roles = passwordFieldRoles(form)
    let passwordField

    if (roles.newPassword) {
      passwordField = roles.find((entry) => entry.role === "new")?.element
      const confirmField = roles.find((entry) => entry.role === "confirm")?.element

      if (!passwordField || (confirmField && confirmField.value !== passwordField.value)) {
        return null
      }
    } else if (looksLikePasswordChange(passwordFields)) {
      return null
    } else {
      passwordField = rankPasswordCandidates(passwordFields)[0]
    }

    const password = passwordField?.value || ""

    if (!password) {
      return null
    }

    const usernameField = findUsernameField(passwordField)

    const submission = {
      submitUrl: location.href,
      website: location.origin,
      username: usernameField?.value?.trim() || "",
      password,
      pageTitle: document.title || hostLabel(),
      newPassword: roles.newPassword
    }

    if (shouldSuppressSavePrompt(submission)) {
      submission.skipSave = true
    }

    return submission
  }

  async function maybeCompleteStagedFill() {
    const passwordField = findPasswordField()

    if (!passwordField) {
      return
    }

    const response = await runtimeMessage({
      type: MESSAGE_TYPES.RESOLVE_STAGED_FILL,
      page: {
        url: location.href,
        hasVisiblePasswordField: true
      }
    })

    if (!response.ok) {
      return
    }

    if (response.status === "none" || response.status === "waiting") {
      return
    }

    if (response.status !== "ready") {
      showBannerStatus(stagedFillBlockedMessage(response.status), "warning")
      return
    }

    const context = loginContextForField(passwordField) || {
      field: passwordField,
      form: passwordField.form || document,
      passwordField,
      usernameField: findUsernameField(passwordField)
    }

    const result = fillCredentials(response.credentials, context)

    if (result.filled.password) {
      rememberFilledCredentials(response.credentials)
      showBannerStatus(successMessageForFill(result, false), "success")
    }
  }

  async function maybeShowPendingSavePrompt() {
    const response = await runtimeMessage({
      type: MESSAGE_TYPES.RESOLVE_PENDING_SAVE,
      page: {
        url: location.href,
        hasVisiblePasswordField: Boolean(findPasswordField())
      }
    })

    if (!response.ok || response.status !== "prompt") {
      hideBanner()
      return
    }

    state.pendingBanner = response.pending
    renderPendingBanner(response.nerveStatus, response.pending)
  }

  function renderBannerHeader(title, { closable = true } = {}) {
    return `
      <div class="nerve-card-head">
        ${MARK_SVG}
        <p class="nerve-card-title">${escapeHtml(title)}</p>
        ${
          closable
            ? `<button class="nerve-close" data-action="dismiss-save" type="button" aria-label="Close">${icon("close")}</button>`
            : ""
        }
      </div>
    `
  }

  function renderBannerSite(website, detail) {
    const host = safeHost(website) || website || hostLabel()
    const displayHost = String(host).replace(/^www\./, "")

    return `
      <div class="nerve-site">
        <span class="nerve-avatar" aria-hidden="true">${avatarLetter(displayHost)}</span>
        <span class="nerve-site-text">
          <span class="nerve-site-host">${escapeHtml(displayHost)}</span>
          ${detail ? `<span class="nerve-site-user">${escapeHtml(detail)}</span>` : ""}
        </span>
      </div>
    `
  }

  function renderBannerNotice(title, message, actions) {
    return `
      ${renderBannerHeader(title)}
      <div class="nerve-card-body">
        <p class="nerve-card-text">${escapeHtml(message)}</p>
      </div>
      <div class="nerve-card-actions">${actions}</div>
    `
  }

  function renderPendingBanner(nerveStatus, pending) {
    if (nerveStatus === "ready") {
      const isUpdate = pending.mode === "update"

      ui.banner.innerHTML = `
        ${renderBannerHeader(isUpdate ? "Update password?" : "Save login?")}
        <div class="nerve-card-body">
          ${renderBannerSite(pending.website, pending.username || "No username")}
          <div class="nerve-fields">
            <div class="nerve-field">
              <label for="elektrine-save-title">Title</label>
              <input id="elektrine-save-title" value="${escapeAttribute(pending.title)}" />
            </div>
            <div class="nerve-field">
              <label for="elektrine-save-username">Username</label>
              <input id="elektrine-save-username" value="${escapeAttribute(pending.username || "")}" />
            </div>
          </div>
        </div>
        <div class="nerve-card-actions">
          <button class="nerve-text-btn nerve-never" data-action="never-save" type="button">Never for this site</button>
          <button class="nerve-btn" data-action="dismiss-save" type="button">Not now</button>
          <button class="nerve-btn is-primary" data-action="save-pending" type="button">
            ${isUpdate ? "Update" : "Save"}
          </button>
        </div>
      `
    } else if (nerveStatus === "locked") {
      renderLockedPendingBanner()
    } else if (nerveStatus === "encryption_disabled") {
      ui.banner.innerHTML = renderBannerNotice(
        "Turn on account encryption",
        "Nerve cannot unlock or save logins while account encryption is off. Enable it in Elektrine account settings, then retry.",
        '<button class="nerve-btn" data-action="dismiss-save" type="button">Not now</button>'
      )
    } else if (nerveStatus === "disconnected") {
      ui.banner.innerHTML = renderBannerNotice(
        "Connect to save this login",
        "Sign in to Elektrine in Nerve settings, then come back and retry.",
        `
          <button class="nerve-btn" data-action="dismiss-save" type="button">Not now</button>
          <button class="nerve-btn is-primary" data-action="open-options" type="button">Open settings</button>
        `
      )
    } else {
      ui.banner.innerHTML = renderBannerNotice(
        "Set up encryption first",
        "Set up account-password encryption in Elektrine before saving logins from pages.",
        '<button class="nerve-btn" data-action="dismiss-save" type="button">Not now</button>'
      )
    }

    showBanner()
  }

  function renderLockedPendingBanner(errorMessage = "") {
    const pending = state.pendingBanner

    ui.banner.innerHTML = `
      ${renderBannerHeader("Unlock Nerve to save login")}
      <div class="nerve-card-body">
        ${pending ? renderBannerSite(pending.website, pending.username || "") : ""}
        <p class="nerve-card-note">
          Open the Elektrine Nerve extension icon in your browser toolbar to unlock your vault and save this login.
        </p>
        ${
          errorMessage
            ? `<p class="nerve-card-error" role="alert">${icon("alert")}<span>${escapeHtml(errorMessage)}</span></p>`
            : ""
        }
      </div>
      <div class="nerve-card-actions">
        <button class="nerve-btn" data-action="dismiss-save" type="button">Not now</button>
        <button class="nerve-btn is-primary" data-action="open-manager" type="button">Open Nerve</button>
      </div>
    `
    showBanner()
  }

  async function handleSavePendingAction() {
    const titleInput = ui.shadow.querySelector("#elektrine-save-title")
    const usernameInput = ui.shadow.querySelector("#elektrine-save-username")

    const response = await runtimeMessage({
      type: MESSAGE_TYPES.SAVE_PENDING,
      payload: {
        entryId: state.pendingBanner?.entryId,
        title: titleInput?.value?.trim() || state.pendingBanner?.title || "",
        username: usernameInput?.value?.trim() || state.pendingBanner?.username || "",
        website: state.pendingBanner?.website || ""
      }
    })

    if (!response.ok) {
      showBannerStatus(response.error || "Could not save login.", "error")
      return
    }

    showBannerStatus(
      response.mode === "update" ? "Password updated in your vault." : "Login saved to your vault.",
      "success"
    )
    window.setTimeout(hideBanner, 1200)
  }

  async function neverSaveForSite() {
    const response = await runtimeMessage({ type: MESSAGE_TYPES.NEVER_SAVE_SITE })

    if (!response.ok) {
      showBannerStatus(response.error || "Could not update Nerve settings.", "error")
      return
    }

    hideBanner()
  }

  async function dismissPendingSavePrompt() {
    await runtimeMessage({ type: MESSAGE_TYPES.DISMISS_PENDING_SAVE })
    hideBanner()
  }

  function showBannerStatus(message, tone = "info") {
    const iconName = tone === "success" ? "check" : tone === "error" ? "alert" : tone === "warning" ? "warning" : null

    ui.banner.innerHTML = `
      <div class="nerve-toast is-${escapeAttribute(tone)}" role="status">
        <span class="nerve-toast-icon">${iconName ? icon(iconName) : MARK_SVG}</span>
        <span class="nerve-toast-text">
          <span class="nerve-toast-title">Nerve</span>
          <span class="nerve-toast-message">${escapeHtml(message)}</span>
        </span>
        <button class="nerve-close" data-action="close-banner" type="button" aria-label="Close">${icon("close")}</button>
      </div>
    `
    showBanner()
  }

  function hideBanner() {
    state.pendingBanner = null
    closeTopLayer(ui.banner)
    ui.banner.style.display = "none"
    ui.banner.innerHTML = ""
  }

  function showInlineButton(field) {
    const rect = field.getBoundingClientRect()
    const viewport = viewportRect()

    if (
      rect.bottom <= viewport.top ||
      rect.top >= viewport.bottom ||
      rect.right <= viewport.left ||
      rect.left >= viewport.right
    ) {
      hideInlineButton()
      return
    }

    const size = inlineButtonSize(rect)
    const position = inlineButtonPosition(field, rect, size, viewport)

    applyInlineFieldStyle(field, size)

    ui.button.style.display = "inline-flex"
    ui.button.style.top = `${position.top}px`
    ui.button.style.left = `${position.left}px`
    openTopLayer(ui.button)
  }

  function hideInlineButton() {
    closeTopLayer(ui.button)
    ui.button.style.display = "none"
    hidePopover()
  }

  function positionPopover() {
    const rect = state.activeField?.getBoundingClientRect()

    if (!rect) return

    const viewport = viewportRect()
    const popoverWidth = clamp(rect.width, 280, Math.min(360, viewport.width - 16))
    const popoverHeight = ui.popover.offsetHeight || 220
    const belowTop = rect.bottom + 6
    const aboveTop = rect.top - popoverHeight - 6
    const top =
      belowTop + popoverHeight <= viewport.bottom - 8 || aboveTop < viewport.top + 8
        ? Math.min(belowTop, viewport.bottom - popoverHeight - 8)
        : aboveTop
    const left = clamp(rect.left, viewport.left + 8, viewport.right - popoverWidth - 8)

    ui.popover.style.setProperty("--popover-width", `${popoverWidth}px`)
    ui.popover.style.top = `${Math.max(top, viewport.top + 8)}px`
    ui.popover.style.left = `${left}px`
  }

  function hidePopover() {
    closeTopLayer(ui.popover)
    ui.popover.style.display = "none"
    state.popoverOpenedAt = 0
    ui.button.setAttribute("aria-expanded", "false")
    ui.popover.innerHTML = ""
  }

  function updateInlineUiPosition() {
    if (state.activeField && document.contains(state.activeField)) {
      showInlineButton(state.activeField)
      if (ui.popover.style.display === "block") {
        positionPopover()
      }
    } else {
      hideInlineButton()
    }
  }

  function shouldStageSelectedEntry(context) {
    return Boolean(context?.usernameField && !findPasswordField(context))
  }

  function rememberFilledCredentials(payload) {
    state.lastFilled = {
      host: location.hostname,
      username: (payload.username || "").trim().toLowerCase(),
      password: payload.password || "",
      filledAt: Date.now()
    }
  }

  function shouldSuppressSavePrompt(submission) {
    const lastFilled = state.lastFilled

    if (!lastFilled?.password) {
      return false
    }

    if (Date.now() - lastFilled.filledAt > 2 * 60 * 1000) {
      return false
    }

    if (submission.password !== lastFilled.password) {
      return false
    }

    const submissionHost = safeHost(submission.submitUrl)

    if (submissionHost && lastFilled.host && !hostsRelated(submissionHost, lastFilled.host)) {
      return false
    }

    const submittedUsername = (submission.username || "").trim().toLowerCase()

    if (lastFilled.username && submittedUsername && lastFilled.username !== submittedUsername) {
      return false
    }

    return true
  }

  function installHistoryListeners() {
    const pushState = history.pushState
    const replaceState = history.replaceState

    history.pushState = function patchedPushState(...args) {
      const result = pushState.apply(this, args)
      window.dispatchEvent(new Event("elektrine-location-change"))
      return result
    }

    history.replaceState = function patchedReplaceState(...args) {
      const result = replaceState.apply(this, args)
      window.dispatchEvent(new Event("elektrine-location-change"))
      return result
    }

    window.addEventListener("popstate", () => {
      window.dispatchEvent(new Event("elektrine-location-change"))
    })

    window.addEventListener("elektrine-location-change", () => {
      scheduleStagedFillCheck(150)
      schedulePendingSaveCheck()
    })
  }

  function scheduleStagedFillCheck(delayMs = 120) {
    window.clearTimeout(state.stagedFillTimer)
    state.stagedFillTimer = window.setTimeout(() => {
      maybeCompleteStagedFill().catch(() => {})
    }, delayMs)
  }

  function schedulePendingSaveCheck() {
    window.setTimeout(() => {
      maybeShowPendingSavePrompt()
    }, 1200)

    window.setTimeout(() => {
      maybeShowPendingSavePrompt()
    }, 3200)
  }

  function runtimeMessage(message) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message))
          return
        }

        resolve(response || { ok: false, error: "No response from extension." })
      })
    })
  }

  function isSupportedPage() {
    return (
      location.protocol === "https:" ||
      (location.protocol === "http:" &&
        (["localhost", "127.0.0.1", "::1", "[::1]"].includes(location.hostname) ||
          location.hostname.toLowerCase().endsWith(".onion")))
    )
  }

})()
