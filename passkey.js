import { getSettings } from "./lib/storage.js"
import { applyTheme } from "./lib/theme.js"
import { runtimeMessage } from "./lib/runtime.js"

// The window the background opens when a site asks for a passkey. It runs
// as an extension page, so the site cannot read or click it.
const MESSAGE_TYPES = {
  PROMPT: "passkey:prompt",
  PROMPT_UNLOCK: "passkey:prompt-unlock",
  PROMPT_RESOLVE: "passkey:prompt-resolve",
  PROMPT_PING: "passkey:prompt-ping"
}
// A Chrome service worker stops after 30 idle seconds and would take the
// waiting request with it, so the open window keeps it busy.
const PING_INTERVAL_MS = 20_000

const request = new URLSearchParams(window.location.search).get("request") || ""
const refs = {}
let details = null
let busy = false

document.addEventListener("DOMContentLoaded", init)

async function init() {
  for (const id of [
    "title",
    "summary",
    "feedback",
    "unlockForm",
    "passphrase",
    "unlockButton",
    "choices",
    "saveButton",
    "fallbackButton",
    "cancelButton"
  ]) {
    refs[id] = document.getElementById(id)
  }

  refs.unlockForm.addEventListener("submit", unlock)
  refs.saveButton.addEventListener("click", () => resolve({ action: "save", entryId: selectedEntryId() }))
  refs.fallbackButton.addEventListener("click", () => resolve({ action: "fallback" }))
  refs.cancelButton.addEventListener("click", () => resolve({ action: "cancel" }))

  applyTheme(await getSettings())

  try {
    render(await runtimeMessage({ type: MESSAGE_TYPES.PROMPT, request }))
  } catch (error) {
    ended(error.message)
    return
  }

  const ping = setInterval(async () => {
    try {
      const { open } = await runtimeMessage({ type: MESSAGE_TYPES.PROMPT_PING, request })
      if (open) return
    } catch (_error) {
      // Treated as ended below.
    }

    clearInterval(ping)
    ended("The site stopped waiting for this passkey.")
  }, PING_INTERVAL_MS)
}

function render(next) {
  details = next
  setFeedback("")
  refs.choices.replaceChildren()
  refs.unlockForm.classList.toggle("hidden", details.status !== "locked")
  refs.saveButton.classList.add("hidden")

  const site = details.rpId

  if (details.status === "locked") {
    refs.title.textContent = details.kind === "create" ? "Save a passkey" : "Sign in with a passkey"
    refs.summary.textContent = `Unlock Elektrine to ${details.kind === "create" ? "save a passkey for" : "sign in to"} ${site}.`
    refs.passphrase.focus()
    return
  }

  if (details.status !== "ready") {
    refs.title.textContent = "Elektrine is not ready"
    refs.summary.textContent = "Connect the extension and set up encrypted data in Elektrine first."
    return
  }

  if (details.kind === "create") renderCreate(site)
  else renderGet(site)
}

function renderCreate(site) {
  refs.title.textContent = `Save a passkey for ${site}?`
  refs.summary.textContent = details.userName
    ? `${details.userName} on ${details.origin}`
    : details.origin

  refs.choices.append(radioChoice("new", "New entry", site, true))

  for (const entry of details.entries || []) {
    refs.choices.append(radioChoice(String(entry.id), `Add to ${entry.title}`, entry.login_username || "", false))
  }

  refs.saveButton.classList.remove("hidden")
  refs.saveButton.focus()
}

function renderGet(site) {
  const candidates = details.candidates || []

  refs.title.textContent = `Sign in to ${site}`

  if (!candidates.length) {
    refs.summary.textContent = `No passkey for ${site} is saved in Elektrine.`
    return
  }

  refs.summary.textContent = "Choose a passkey."

  for (const candidate of candidates) {
    const button = document.createElement("button")
    button.type = "button"
    button.className = "passkey-choice"
    button.append(textBlock(candidate.userName || candidate.title, candidate.userName ? candidate.title : ""))
    button.addEventListener("click", () =>
      resolve({ action: "use", entryId: candidate.entryId, credentialId: candidate.credentialId })
    )
    refs.choices.append(button)
  }

  refs.choices.querySelector("button")?.focus()
}

function radioChoice(value, title, meta, checked) {
  const label = document.createElement("label")
  label.className = "passkey-choice"

  const input = document.createElement("input")
  input.type = "radio"
  input.name = "entry"
  input.value = value
  input.checked = checked

  label.append(input, textBlock(title, meta))
  return label
}

function textBlock(title, meta) {
  const block = document.createElement("div")
  const strong = document.createElement("strong")
  strong.textContent = title
  block.append(strong)

  if (meta) {
    const span = document.createElement("span")
    span.textContent = meta
    block.append(span)
  }

  return block
}

function selectedEntryId() {
  const value = refs.choices.querySelector("input[name=entry]:checked")?.value
  return value && value !== "new" ? Number.parseInt(value, 10) : null
}

async function unlock(event) {
  event.preventDefault()
  if (busy) return

  const passphrase = refs.passphrase.value

  if (!passphrase) {
    setFeedback("Enter your account password.", "error")
    return
  }

  busy = true
  refs.unlockButton.disabled = true

  try {
    const next = await runtimeMessage({ type: MESSAGE_TYPES.PROMPT_UNLOCK, request, passphrase })
    refs.passphrase.value = ""
    render(next)
  } catch (error) {
    setFeedback(error.message, "error")
  } finally {
    busy = false
    refs.unlockButton.disabled = false
  }
}

async function resolve(choice) {
  if (busy) return
  busy = true
  setButtonsDisabled(true)

  try {
    await runtimeMessage({ type: MESSAGE_TYPES.PROMPT_RESOLVE, request, choice })
    window.close()
  } catch (error) {
    setFeedback(error.message, "error")
    busy = false
    setButtonsDisabled(false)
  }
}

function setButtonsDisabled(disabled) {
  for (const button of document.querySelectorAll("button")) button.disabled = disabled
}

function ended(message) {
  refs.title.textContent = "Request ended"
  refs.summary.textContent = message
  refs.choices.replaceChildren()
  refs.unlockForm.classList.add("hidden")
  refs.saveButton.classList.add("hidden")
  refs.fallbackButton.classList.add("hidden")

  const close = refs.cancelButton.cloneNode(true)
  close.textContent = "Close"
  close.disabled = false
  close.addEventListener("click", () => window.close())
  refs.cancelButton.replaceWith(close)
}

function setFeedback(message, type = "info") {
  refs.feedback.textContent = message
  refs.feedback.className = message ? `feedback launcher-feedback ${type}` : "feedback hidden launcher-feedback"
}
