globalThis.nerveContent = globalThis.nerveContent || {}

// Finds card, address and new-password fields on the page and writes values
// into them. The rules themselves are in form_fill.js.
globalThis.nerveContent.formFields = function formFields() {
  const { classifyField, fieldMode, valueForField, optionIndex, passwordRoles } = nerveContent.formFill
  const CONTROL_SELECTOR = "input, select, textarea"
  // Fill the country first: some forms swap the state list when it changes.
  const FILL_ORDER = ["country", "country-name"]

  function usableControl(element) {
    if (
      !(element instanceof HTMLInputElement) &&
      !(element instanceof HTMLSelectElement) &&
      !(element instanceof HTMLTextAreaElement)
    ) {
      return false
    }

    if (element.disabled || element.readOnly) return false
    return isVisible(element)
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

  function labelText(element) {
    const parts = []

    for (const label of Array.from(element.labels || [])) parts.push(label.textContent)

    const labelledBy = element.getAttribute("aria-labelledby")
    if (labelledBy) {
      for (const id of labelledBy.split(/\s+/)) parts.push(document.getElementById(id)?.textContent)
    }

    if (!parts.length) {
      const previous = element.previousElementSibling
      if (previous && ["LABEL", "SPAN", "DIV", "P"].includes(previous.tagName) && !previous.querySelector(CONTROL_SELECTOR)) {
        parts.push(previous.textContent)
      }
    }

    return parts.filter(Boolean).join(" ").replace(/\s+/g, " ").trim().slice(0, 120)
  }

  function describe(element) {
    return {
      tag: element.tagName.toLowerCase(),
      type: element instanceof HTMLInputElement ? (element.getAttribute("type") || "text").toLowerCase() : "",
      autocomplete: element.getAttribute("autocomplete") || "",
      name: element.getAttribute("name") || "",
      id: element.id || "",
      placeholder: element.getAttribute("placeholder") || "",
      ariaLabel: element.getAttribute("aria-label") || "",
      label: labelText(element)
    }
  }

  function sectionRoot(field) {
    return field.form || field.closest("fieldset, [role='form'], section") || document
  }

  // Every recognised card or address field in a form, in page order.
  function classifySection(root) {
    const controls = Array.from(root.querySelectorAll(CONTROL_SELECTOR)).filter(usableControl)
    const described = controls.map((element) => ({ element, field: describe(element) }))
    const cardSection = described.some(({ field }) => classifyField(field)?.token === "cc-number")

    return described
      .map(({ element, field }) => ({ element, field, ...(classifyField(field, { cardSection }) || {}) }))
      .filter((entry) => entry.kind)
  }

  // { mode: "card" | "identity", field, form } for a focused field, or null.
  function fillContextForField(field) {
    if (!usableControl(field) || field instanceof HTMLSelectElement) return null

    const root = sectionRoot(field)
    const fields = classifySection(root)
    const own = fields.find((entry) => entry.element === field)

    if (!own) return null

    const mode = fieldMode({
      classification: own,
      hasPassword: Boolean(root.querySelector('input[type="password"]')),
      cardCount: fields.filter((entry) => entry.kind === "card").length,
      identityCount: fields.filter((entry) => entry.kind === "identity").length
    })

    return mode ? { mode, field, form: root === document ? null : root } : null
  }

  // Fills the card or address fields around `preferredField`, or else the
  // form on the page with the most of them. Returns how many were filled.
  function fillItem(kind, values, preferredField = null) {
    const root = preferredField && document.contains(preferredField) ? sectionRoot(preferredField) : bestSection(kind)
    if (!root) return 0

    const fields = classifySection(root)
      .filter((entry) => entry.kind === kind)
      .sort((left, right) => FILL_ORDER.includes(right.token) - FILL_ORDER.includes(left.token))
    const section = { hasLine2: fields.some((entry) => entry.token === "address-line2") }
    const locale = document.documentElement.lang || navigator.language || "en"
    let count = 0

    for (const entry of fields) {
      if (entry.element instanceof HTMLSelectElement) {
        const options = Array.from(entry.element.options).map((option) => ({ value: option.value, text: option.text }))
        const index = optionIndex(kind, entry.token, values, options, { locale })

        if (index >= 0) {
          setControlValue(entry.element, entry.element.options[index].value)
          count += 1
        }
        continue
      }

      const value = valueForField(kind, entry.token, values, {
        tag: entry.field.tag,
        maxLength: entry.element.maxLength,
        placeholder: entry.field.placeholder
      }, section)

      if (value) {
        setControlValue(entry.element, value)
        count += 1
      }
    }

    return count
  }

  function bestSection(kind) {
    const roots = [...Array.from(document.forms), document]
    let best = null
    let bestCount = 0

    for (const root of roots) {
      const count = classifySection(root).filter((entry) => entry.kind === kind).length
      if (count > bestCount) {
        best = root
        bestCount = count
      }
    }

    return best
  }

  function setControlValue(element, value) {
    const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), "value")

    if (descriptor?.set) {
      descriptor.set.call(element, value)
    } else {
      element.value = value
    }

    element.dispatchEvent(new Event("input", { bubbles: true }))
    element.dispatchEvent(new Event("change", { bubbles: true }))
  }

  function formText(form) {
    if (!form) return { attributes: "", buttons: "" }

    const buttons = Array.from(form.querySelectorAll('button, input[type="submit"], [role="button"]'))
      .map((button) => button.value || button.textContent || button.getAttribute("aria-label") || "")
      .join(" ")
      .slice(0, 200)
    const heading = form.querySelector("h1, h2, h3, legend")?.textContent || ""

    return {
      attributes: [form.getAttribute("action"), form.id, form.getAttribute("name"), form.className, heading]
        .filter((part) => typeof part === "string")
        .join(" "),
      buttons
    }
  }

  // { field, form, newFields, confirmFields, currentField } when `field` is a
  // new or confirm password box, else null.
  function newPasswordContext(field) {
    if (!(field instanceof HTMLInputElement) || field.type !== "password" || !usableControl(field)) return null

    const roles = passwordFieldRoles(field.form || document)
    const own = roles.find((entry) => entry.element === field)

    if (!roles.newPassword || !own || !["new", "confirm"].includes(own.role)) return null

    return {
      field,
      form: field.form || null,
      newFields: roles.filter((entry) => entry.role === "new").map((entry) => entry.element),
      confirmFields: roles.filter((entry) => entry.role === "confirm").map((entry) => entry.element),
      currentField: roles.find((entry) => entry.role === "current")?.element || null
    }
  }

  function passwordFieldRoles(root) {
    const passwords = Array.from(root.querySelectorAll('input[type="password"]')).filter(usableControl)
    const result = passwordRoles(
      passwords.map((element) => ({
        autocomplete: element.getAttribute("autocomplete") || "",
        key: [element.name, element.id, element.getAttribute("placeholder"), element.getAttribute("aria-label"), labelText(element)]
          .filter(Boolean)
          .join(" ")
      })),
      formText(root instanceof HTMLFormElement ? root : null)
    )
    const entries = passwords.map((element, index) => ({ element, role: result.roles[index] }))
    entries.newPassword = result.newPassword
    return entries
  }

  return {
    fillContextForField,
    fillItem,
    isVisible,
    newPasswordContext,
    passwordFieldRoles,
    setControlValue
  }
}
