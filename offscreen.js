import { clearClipboard } from "./lib/clipboard_clear.js"

// Chrome only: the background service worker can be suspended, so the clipboard
// timer lives here instead.
let clearTimer = null

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.target !== "offscreen") return false

  const extensionOrigin = chrome.runtime.getURL("")
  if (
    sender?.id !== chrome.runtime.id ||
    typeof sender?.url !== "string" ||
    !sender.url.startsWith(extensionOrigin)
  ) {
    return false
  }

  if (message.type === "offscreen:clipboard-clear") {
    scheduleClear(Number(message.delayMs) || 0)
    sendResponse({ ok: true })
  } else if (message.type === "offscreen:clipboard-cancel") {
    clearTimeout(clearTimer)
    clearTimer = null
    sendResponse({ ok: true })
  } else if (message.type === "offscreen:clipboard-pending") {
    sendResponse({ ok: true, pending: Boolean(clearTimer) })
  }

  return false
})

function scheduleClear(delayMs) {
  clearTimeout(clearTimer)
  clearTimer = setTimeout(async () => {
    clearTimer = null

    try {
      await clearClipboard(document)
    } catch (error) {
      console.warn("Nerve could not clear the clipboard:", error.message)
    }

    chrome.runtime.sendMessage({ type: "offscreen:clipboard-cleared" }, () => {
      void chrome.runtime.lastError
    })
  }, Math.max(0, delayMs))
}
