globalThis.nerveContent = globalThis.nerveContent || {}

globalThis.nerveContent.loginFields = function loginFields({ activeField }) {
  function selectedText() {
    const active = document.activeElement

    if (active && selectionCapableField(active)) {
      const start = Number.isInteger(active.selectionStart) ? active.selectionStart : 0
      const end = Number.isInteger(active.selectionEnd) ? active.selectionEnd : 0
      const value = typeof active.value === "string" ? active.value : ""

      if (end > start) {
        return value.slice(start, end).trim()
      }
    }

    return String(window.getSelection?.().toString() || "").trim()
  }

  function selectionCapableField(element) {
    return element instanceof HTMLTextAreaElement ||
      (element instanceof HTMLInputElement && textInputType(element.type))
  }

  function textInputType(type) {
    return ["", "email", "search", "tel", "text", "url"].includes(String(type || "").toLowerCase())
  }

  function fillCredentials(payload, preferredContext) {
    const password = payload.password || ""
    const username = payload.username || ""
    const passwordField = findPasswordField(preferredContext) || findPasswordField()

    if (!passwordField) {
      const usernameField = findFillableUsernameField(preferredContext)

      if (!usernameField) {
        throw new Error("No visible login field was found on this page.")
      }

      if (username) {
        setFieldValue(usernameField, username)
      }

      usernameField.focus()
      usernameField.scrollIntoView({ block: "center", behavior: "smooth" })

      return {
        filled: {
          username: Boolean(username),
          password: false
        }
      }
    }

    if (!password) {
      throw new Error("The selected entry does not include a password.")
    }

    const usernameField = username ? findUsernameField(passwordField) || findFillableUsernameField(preferredContext) : null

    if (usernameField) {
      setFieldValue(usernameField, username)
    }

    setFieldValue(passwordField, password)
    passwordField.focus()
    passwordField.scrollIntoView({ block: "center", behavior: "smooth" })

    return {
      filled: {
        username: Boolean(usernameField),
        password: true
      }
    }
  }

  function loginContextForField(field) {
    if (!validField(field)) {
      return null
    }

    const form = field.form || document
    const passwordField =
      field.type === "password" ? field : findPasswordField({ form })

    if (!passwordField) {
      const usernameField = isUsernameLikeField(field) ? field : null

      if (!usernameField) {
        return null
      }

      return {
        field,
        form,
        passwordField: null,
        usernameField
      }
    }

    return {
      field,
      form,
      passwordField,
      usernameField: findUsernameField(passwordField)
    }
  }

  function findPasswordField(preferredContext = null) {
    if (preferredContext?.passwordField && validField(preferredContext.passwordField)) {
      return preferredContext.passwordField
    }

    const containers = uniqueContainers(preferredContext?.form)

    for (const container of containers) {
      const candidates = visibleFields(container, 'input[type="password"]')
      const preferred = rankPasswordCandidates(candidates)[0]

      if (preferred) {
        return preferred
      }
    }

    return null
  }

  function findFillableUsernameField(preferredContext = null) {
    if (preferredContext?.usernameField && validField(preferredContext.usernameField)) {
      return preferredContext.usernameField
    }

    if (isUsernameLikeField(preferredContext?.field)) {
      return preferredContext.field
    }

    const containers = uniqueContainers(preferredContext?.form)

    for (const container of containers) {
      const candidate = rankUsernameCandidates(container, preferredContext?.passwordField)[0]?.field

      if (candidate) {
        return candidate
      }
    }

    return null
  }

  function findUsernameField(passwordField) {
    const container = passwordField.form || document
    return rankUsernameCandidates(container, passwordField)[0]?.field || null
  }

  function rankUsernameCandidates(container, passwordField = null) {
    const candidates = visibleFields(
      container,
      'input:not([type="hidden"]):not([type="password"])'
    ).filter(isUsernameLikeField)
    const orderedFields = Array.from(container.querySelectorAll("input"))
    const passwordIndex = passwordField ? orderedFields.indexOf(passwordField) : -1

    return candidates
      .map((field) => ({
        field,
        score: usernameFieldScore(field, orderedFields.indexOf(field), passwordIndex)
      }))
      .sort((left, right) => right.score - left.score)
  }

  function uniqueContainers(preferredForm) {
    const containers = []
    const activeForm = activeField()?.form

    if (preferredForm) containers.push(preferredForm)
    if (activeForm && !containers.includes(activeForm)) containers.push(activeForm)

    Array.from(document.forms).forEach((form) => {
      if (!containers.includes(form)) {
        containers.push(form)
      }
    })

    containers.push(document)
    return containers
  }

  function visibleFields(root, selector) {
    return Array.from(root.querySelectorAll(selector)).filter(validField)
  }

  function validField(field) {
    if (!(field instanceof HTMLInputElement)) return false
    if (field.disabled || field.readOnly) return false
    return isVisible(field)
  }

  function rankPasswordCandidates(candidates) {
    return candidates.sort((left, right) => passwordFieldScore(right) - passwordFieldScore(left))
  }

  function passwordFieldScore(field) {
    const autocomplete = (field.autocomplete || "").toLowerCase()
    const key = `${field.name} ${field.id} ${field.placeholder}`.toLowerCase()
    let score = 0

    if (autocomplete === "current-password") score += 40
    if (autocomplete === "new-password") score -= 30
    if (/confirm|repeat|new/.test(key)) score -= 20
    if (/pass|login|signin/.test(key)) score += 12

    return score
  }

  function usernameFieldScore(field, fieldIndex, passwordIndex) {
    const autocomplete = (field.autocomplete || "").toLowerCase()
    const key = loginFieldKey(field)
    const type = normalizedFieldType(field)
    let score = 0

    if (autocomplete === "username") score += 40
    if (autocomplete === "email") score += 28
    if (type === "email") score += 18
    if (/user|login|email|identifier|account/.test(key)) score += 20
    if (looksLikeLoginField(field)) score += 12

    if (fieldIndex >= 0 && passwordIndex >= 0) {
      const distance = Math.abs(passwordIndex - fieldIndex)
      score += Math.max(18 - distance, 0)

      if (fieldIndex < passwordIndex) {
        score += 14
      }
    }

    return score
  }

  function looksLikePasswordChange(passwordFields) {
    if (passwordFields.length < 2) return false

    return passwordFields.some((field) => {
      const key = `${field.name} ${field.id} ${field.placeholder}`.toLowerCase()
      return /new|confirm|repeat|current/.test(key)
    })
  }

  function isZeroAlphaColor(raw) {
    if (typeof raw !== "string") return false
    const value = raw.trim().toLowerCase()
    if (!value) return false
    if (value === "transparent") return true
    const rgbaMatch = /^rgba?\(\s*[^,)]+,\s*[^,)]+,\s*[^,)]+,\s*([0-9.]+%?)\s*\)$/.exec(value)
    if (rgbaMatch) {
      return Number.parseFloat(rgbaMatch[1]) === 0
    }
    const slashMatch = /\/\s*([0-9.]+%?)\s*\)$/.exec(value)
    if (slashMatch) {
      return Number.parseFloat(slashMatch[1]) === 0
    }
    if (/^#[0-9a-f]{4}$/.test(value) && value[4] === "0") return true
    if (/^#[0-9a-f]{8}$/.test(value) && value.slice(7, 9) === "00") return true
    return false
  }

  function hasVisualHidingStyle(style) {
    if (!style) return true
    return (
      style.visibility === "hidden" ||
      style.visibility === "collapse" ||
      style.display === "none" ||
      Number.parseFloat(style.opacity) < 0.5 ||
      (style.clipPath && style.clipPath !== "none") ||
      (style.clip && style.clip !== "auto") ||
      (style.filter && style.filter !== "none") ||
      (style.maskImage && style.maskImage !== "none") ||
      (style.webkitMaskImage && style.webkitMaskImage !== "none")
    )
  }

  function paintsOpaqueCover(el) {
    if (!el || typeof window?.getComputedStyle !== "function") return false
    const st = window.getComputedStyle(el)
    if (!st) return false
    const bg = typeof st.backgroundColor === "string" ? st.backgroundColor.trim().toLowerCase() : ""
    if (bg && !isZeroAlphaColor(bg)) return true
    const bgImg = typeof st.backgroundImage === "string" ? st.backgroundImage.trim().toLowerCase() : ""
    if (bgImg && bgImg !== "none") return true
    return false
  }

  function isVisible(element) {
    if (!element || element.hidden || element.inert) return false
    if (typeof element.closest === "function" && element.closest("[inert], [hidden]")) return false

    const style = window.getComputedStyle(element)
    if (
      hasVisualHidingStyle(style) ||
      isZeroAlphaColor(style.color) ||
      (typeof style.fontSize === "string" &&
        style.fontSize.trim() !== "" &&
        Number.parseFloat(style.fontSize) <= 0)
    ) {
      return false
    }

    const rect = element.getBoundingClientRect()
    const width = Number(rect?.width ?? 0)
    const height = Number(rect?.height ?? 0)
    const left = Number(rect?.left ?? 0)
    const top = Number(rect?.top ?? 0)
    const right = Number(rect?.right ?? left + width)
    const bottom = Number(rect?.bottom ?? top + height)

    if (width < 8 || height < 8) return false
    if (right <= 0 || bottom <= 0) return false

    const viewW = Number(window.innerWidth || document.documentElement?.clientWidth || 0)
    const viewH = Number(window.innerHeight || document.documentElement?.clientHeight || 0)
    if ((viewW > 0 && left >= viewW) || (viewH > 0 && top >= viewH)) return false

    let visLeft = Math.max(left, 0)
    let visTop = Math.max(top, 0)
    let visRight = viewW > 0 ? Math.min(right, viewW) : right
    let visBottom = viewH > 0 ? Math.min(bottom, viewH) : bottom

    if (visRight - visLeft < 8 || visBottom - visTop < 8) return false

    let parent = element.parentElement
    while (parent && parent !== document.documentElement) {
      if (parent.inert || parent.hidden) return false
      const parentStyle = window.getComputedStyle(parent)
      if (parentStyle && hasVisualHidingStyle(parentStyle)) {
        return false
      }
      if (
        parentStyle &&
        (parentStyle.overflow === "hidden" ||
          parentStyle.overflow === "clip" ||
          parentStyle.overflowX === "hidden" ||
          parentStyle.overflowX === "clip" ||
          parentStyle.overflowY === "hidden" ||
          parentStyle.overflowY === "clip") &&
        typeof parent.getBoundingClientRect === "function"
      ) {
        const pRect = parent.getBoundingClientRect()
        const pLeft = Number(pRect?.left ?? 0)
        const pTop = Number(pRect?.top ?? 0)
        const pRight = Number(pRect?.right ?? pLeft + Number(pRect?.width ?? 0))
        const pBottom = Number(pRect?.bottom ?? pTop + Number(pRect?.height ?? 0))
        visLeft = Math.max(visLeft, pLeft)
        visTop = Math.max(visTop, pTop)
        visRight = Math.min(visRight, pRight)
        visBottom = Math.min(visBottom, pBottom)
        if (visRight - visLeft < 8 || visBottom - visTop < 8) return false
      }
      parent = parent.parentElement
    }

    if (typeof document?.elementsFromPoint === "function") {
      const cx = (visLeft + visRight) / 2
      const cy = (visTop + visBottom) / 2
      const stack = document.elementsFromPoint(cx, cy)
      if (Array.isArray(stack)) {
        const pageStack = stack.filter((el) => el && el.id !== "elektrine-nerve-inline-root")
        if (pageStack.length > 0) {
          const topEl = pageStack[0]
          const elementContainsTop = typeof element.contains === "function" && element.contains(topEl)
          const isLabelForElement =
            element.labels &&
            Array.from(element.labels).some((lbl) => {
              const matchesTop =
                lbl === topEl || (typeof lbl.contains === "function" && lbl.contains(topEl))
              if (!matchesTop) return false
              const labelWrapsInput = typeof lbl.contains === "function" && lbl.contains(element)
              if (paintsOpaqueCover(topEl)) return false
              if (!labelWrapsInput && topEl !== lbl && paintsOpaqueCover(lbl)) return false
              return labelWrapsInput || !paintsOpaqueCover(lbl)
            })
          if (topEl !== element && !elementContainsTop && !isLabelForElement) {
            return false
          }
        }
      }
    }

    return true
  }

  function setFieldValue(element, value) {
    const prototype = Object.getPrototypeOf(element)
    const descriptor = Object.getOwnPropertyDescriptor(prototype, "value")

    if (descriptor?.set) {
      descriptor.set.call(element, value)
    } else {
      element.value = value
    }

    element.dispatchEvent(new Event("input", { bubbles: true }))
    element.dispatchEvent(new Event("change", { bubbles: true }))
  }

  function normalizedFieldType(field) {
    if (!(field instanceof HTMLInputElement)) {
      return ""
    }

    return (field.getAttribute("type") || "text").toLowerCase()
  }

  function loginFieldKey(field) {
    return `${field.name} ${field.id} ${field.placeholder} ${field.getAttribute("aria-label") || ""}`.toLowerCase()
  }

  function looksLikeLoginField(field) {
    if (!(field instanceof HTMLInputElement)) {
      return false
    }

    const nearbyText = [
      field.form?.getAttribute("action"),
      field.form?.id,
      field.form?.className,
      field.closest("[data-testid]")?.getAttribute("data-testid"),
      field.closest("[aria-label]")?.getAttribute("aria-label")
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()

    return /(login|signin|sign-in|auth|account|session|continue|next)/.test(nearbyText)
  }

  function isUsernameLikeField(field) {
    if (!validField(field)) {
      return false
    }

    const autocomplete = (field.autocomplete || "").toLowerCase()
    const type = normalizedFieldType(field)
    const key = loginFieldKey(field)

    if (!["text", "email", "search", "tel", "url"].includes(type)) {
      return false
    }

    if (autocomplete === "username" || autocomplete === "email") {
      return true
    }

    return /user|login|email|identifier|account|phone|handle/.test(key) || looksLikeLoginField(field)
  }

  return {
    fillCredentials,
    loginContextForField,
    findPasswordField,
    findUsernameField,
    validField,
    rankPasswordCandidates,
    looksLikePasswordChange,
    selectedText
  }
}
