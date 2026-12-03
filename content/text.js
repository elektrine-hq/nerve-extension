globalThis.nerveContent = globalThis.nerveContent || {}

globalThis.nerveContent.text = (function text() {
  function hostLabel() {
    return location.hostname.replace(/^www\./, "")
  }

  function successMessageForFill(result, staged) {
    if (staged) {
      return result.filled.username
        ? "Username filled. Elektrine will fill the password on the next step."
        : "Elektrine will fill the password on the next step."
    }

    return result.filled.username ? "Filled from Elektrine." : "Password filled from Elektrine."
  }

  function stagedFillBlockedMessage(status) {
    if (status === "locked") {
      return "Unlock Nerve from the toolbar button to finish filling this sign-in."
    }

    if (status === "disconnected") {
      return "Sign in to Elektrine in extension settings to finish filling this sign-in."
    }

    if (status === "unconfigured") {
      return "Set up account-password encryption in Elektrine before using staged autofill."
    }

    return "Elektrine could not finish this staged autofill."
  }

  function safeHost(value) {
    try {
      return new URL(value).hostname
    } catch (_error) {
      return ""
    }
  }

  function hostsRelated(left, right) {
    return left === right
  }

  function escapeHtml(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;")
  }

  function escapeAttribute(value) {
    return escapeHtml(value)
  }

  return {
    hostLabel,
    successMessageForFill,
    stagedFillBlockedMessage,
    safeHost,
    hostsRelated,
    escapeHtml,
    escapeAttribute
  }
})()
