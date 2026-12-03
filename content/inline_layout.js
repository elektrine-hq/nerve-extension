globalThis.nerveContent = globalThis.nerveContent || {}

globalThis.nerveContent.inlineLayout = function inlineLayout(ui) {
  function inlineButtonSize(rect) {
    return Math.round(clamp(rect.height - 8, 22, 30))
  }

  function inlineButtonPosition(field, rect, size, viewport) {
    const inset = Math.max(4, Math.min(8, Math.round(rect.height * 0.18)))
    const centerTop = clamp(
      rect.top + (rect.height - size) / 2,
      viewport.top + 6,
      viewport.bottom - size - 6
    )
    const insideLeft = rect.right - size - inset
    const outsideRight = rect.right + 6
    const outsideLeft = rect.left - size - 6
    const canFitInside = rect.width >= size + inset * 2 + 48
    const canFitRight = outsideRight + size <= viewport.right - 6
    const canFitLeft = outsideLeft >= viewport.left + 6

    if (
      canFitInside &&
      insideLeft >= viewport.left + 6 &&
      insideLeft + size <= viewport.right - 6 &&
      !inlineButtonWouldCoverControl(field, insideLeft, centerTop, size)
    ) {
      return {
        top: centerTop,
        left: insideLeft
      }
    }

    if (canFitRight) {
      return {
        top: centerTop,
        left: outsideRight
      }
    }

    if (canFitLeft) {
      return {
        top: centerTop,
        left: outsideLeft
      }
    }

    return {
      top: centerTop,
      left: clamp(insideLeft, viewport.left + 6, viewport.right - size - 6)
    }
  }

  function inlineButtonWouldCoverControl(field, left, top, size) {
    const x = left + size / 2
    const y = top + size / 2
    const elements = document.elementsFromPoint(x, y)

    return elements.some((element) => {
      if (element === field || field.contains(element)) {
        return false
      }

      if (element === ui.host || ui.host.contains(element)) {
        return false
      }

      return isInteractiveElement(element)
    })
  }

  function isInteractiveElement(element) {
    if (!(element instanceof Element)) {
      return false
    }

    return Boolean(
      element.closest(
        'button, a, input, select, textarea, [role="button"], [role="switch"], [tabindex]:not([tabindex="-1"])'
      )
    )
  }

  function applyInlineFieldStyle(field, size) {
    const style = window.getComputedStyle(field)
    const fieldBg = usableCssColor(style.backgroundColor) ? style.backgroundColor : "var(--field)"
    const fieldFg = usableCssColor(style.color) ? style.color : "var(--muted-strong)"
    const fieldBorder = usableCssColor(style.borderTopColor) ? style.borderTopColor : "var(--line)"
    const radius = normalizeFieldRadius(style.borderTopRightRadius, size)

    ui.button.style.setProperty("--inline-size", `${size}px`)
    ui.button.style.setProperty("--inline-radius", radius)
    // The button takes the field's own background so it reads as part of it.
    ui.button.style.setProperty("--inline-bg", fieldBg)
    ui.button.style.setProperty(
      "--inline-border",
      `color-mix(in srgb, ${fieldBorder} 72%, var(--primary) 28%)`
    )
    ui.button.style.setProperty("--inline-fg", fieldFg)
    ui.button.style.setProperty("--inline-shadow", "0 1px 5px rgba(0, 0, 0, 0.16)")
  }

  function normalizeFieldRadius(value, size) {
    const radius = Number.parseFloat(value)

    if (!Number.isFinite(radius)) {
      return `${Math.round(size * 0.32)}px`
    }

    return `${Math.max(6, Math.min(radius, Math.round(size * 0.45)))}px`
  }

  function usableCssColor(value) {
    if (!value || value === "transparent") {
      return false
    }

    const rgba = value.match(/^rgba?\(([^)]+)\)$/i)

    if (!rgba) {
      return true
    }

    const parts = rgba[1].split(",").map((part) => part.trim())
    const alpha = parts.length >= 4 ? Number.parseFloat(parts[3]) : 1

    return Number.isNaN(alpha) || alpha > 0.08
  }

  function viewportRect() {
    const viewport = window.visualViewport

    if (!viewport) {
      return {
        top: 0,
        right: window.innerWidth,
        bottom: window.innerHeight,
        left: 0,
        width: window.innerWidth,
        height: window.innerHeight
      }
    }

    return {
      top: viewport.offsetTop,
      right: viewport.offsetLeft + viewport.width,
      bottom: viewport.offsetTop + viewport.height,
      left: viewport.offsetLeft,
      width: viewport.width,
      height: viewport.height
    }
  }

  function clamp(value, min, max) {
    if (max < min) {
      return min
    }

    return Math.min(Math.max(value, min), max)
  }

  return {
    inlineButtonSize,
    inlineButtonPosition,
    applyInlineFieldStyle,
    viewportRect,
    clamp
  }
}
