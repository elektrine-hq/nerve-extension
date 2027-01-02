// Import from other password managers and export, on the settings page: a file
// picker can't run in the toolbar popup, which closes when the dialog opens.
import { exportBackup, listAllEntries } from "./lib/api.js"
import { base64ToBytes, resolveFeatureKey } from "./lib/crypto.js"
import { parseImport, toCsv } from "./lib/import.js"
import { runtimeMessage } from "./lib/runtime.js"
import { getSettings } from "./lib/storage.js"
import { normalizeUserId, openMetadata, openSecrets, resolveUserId, saveItem } from "./lib/vault.js"

const refs = {}
let pending = []
let csvArmed = false

document.addEventListener("DOMContentLoaded", () => {
  for (const id of ["importFile", "importSummary", "importButton", "exportBackupButton", "exportCsvButton", "statusMessage"]) {
    refs[id] = document.querySelector(`#${id}`)
  }

  refs.importFile.addEventListener("change", handleFile)
  refs.importButton.addEventListener("click", handleImport)
  refs.exportBackupButton.addEventListener("click", handleBackup)
  refs.exportCsvButton.addEventListener("click", handleCsv)

  if (location.hash === "#data") document.querySelector("#data").scrollIntoView()
})

async function handleFile() {
  pending = []
  refs.importButton.disabled = true
  const file = refs.importFile.files[0]
  if (!file) return

  try {
    pending = parseImport(await file.text(), file.name)
    const counts = pending.reduce((all, item) => ({ ...all, [item.metadata.type]: (all[item.metadata.type] || 0) + 1 }), {})
    refs.importSummary.textContent = `Found ${Object.entries(counts).map(([type, count]) => `${count} ${type}${count === 1 ? "" : "s"}`).join(", ")}.`
    refs.importSummary.classList.remove("hidden")
    refs.importButton.textContent = `Import ${pending.length} item${pending.length === 1 ? "" : "s"}`
    refs.importButton.disabled = !pending.length
  } catch (error) {
    status(error.message, "error")
  }
}

async function handleImport() {
  const { settings, key } = await session()
  if (!key) return

  refs.importButton.disabled = true
  let done = 0
  const failed = []

  for (const item of pending) {
    try {
      await saveItem(settings, key, item)
    } catch (error) {
      failed.push(`${item.metadata.title}: ${error.message}`)
    }
    done += 1
    refs.importButton.textContent = `Importing ${done} of ${pending.length}…`
  }

  pending = []
  refs.importFile.value = ""
  refs.importButton.textContent = "Import"
  refs.importSummary.classList.add("hidden")
  status(
    failed.length
      ? `Imported ${done - failed.length} of ${done}. Not imported: ${failed.slice(0, 5).join("; ")}${failed.length > 5 ? "…" : ""}`
      : `Imported ${done} item${done === 1 ? "" : "s"}.`,
    failed.length ? "error" : "success"
  )
}

async function handleBackup() {
  try {
    const settings = await getSettings()
    const response = await exportBackup(settings)
    const backup =
      response?.backup && typeof response.backup === "object" ? response.backup : response
    download(`nerve-backup-${today()}.json`, JSON.stringify(backup, null, 2), "application/json")
    status("Encrypted backup downloaded.", "success")
  } catch (error) {
    status(error.message, "error")
  }
}

// Bitwarden's CSV columns, so the file imports into most password managers.
async function handleCsv() {
  if (!csvArmed) {
    csvArmed = true
    refs.exportCsvButton.textContent = "Download unencrypted CSV?"
    setTimeout(() => {
      csvArmed = false
      refs.exportCsvButton.textContent = "Unencrypted CSV"
    }, 5000)
    return
  }

  const { settings, key } = await session()
  if (!key) return

  try {
    refs.exportCsvButton.disabled = true
    const data = await listAllEntries(settings, { secrets: true })
    const userId = normalizeUserId(data.user_id) || (await resolveUserId(settings))
    const rows = [["folder", "favorite", "type", "name", "notes", "login_uri", "login_username", "login_password", "login_totp"]]

    for (const raw of data.entries || []) {
      const entry = await openMetadata(raw, key, userId)
      if (entry.type !== "login" && entry.type !== "note") continue
      const { password, notes, extras } = await openSecrets(entry, key, userId)
      const uris = [entry.website, ...entry.uris.map((item) => item.uri)].filter(Boolean).join(",")
      rows.push([entry.folder, entry.favorite ? 1 : "", entry.type === "note" ? "note" : "login", entry.title, notes, uris, entry.login_username, password, extras.totp || ""])
    }

    download(`nerve-export-${today()}.csv`, toCsv(rows), "text/csv")
    status(`Exported ${rows.length - 1} items. Cards and identities are only in the encrypted backup.`, "success")
  } catch (error) {
    status(error.message, "error")
  } finally {
    refs.exportCsvButton.disabled = false
    refs.exportCsvButton.textContent = "Unencrypted CSV"
    csvArmed = false
  }
}

async function session() {
  const settings = await getSettings()
  const reply = await runtimeMessage({ type: "nerve:get-vault-key" }).catch(() => ({}))

  if (!reply.mdk) {
    status("Unlock Nerve from the toolbar button first, then try again.", "error")
    return { settings, key: null }
  }

  const mdkBytes = base64ToBytes(reply.mdk)
  const keyScope = reply.keyScope === "nerve" ? "nerve" : "mdk"
  try {
    return { settings, key: await resolveFeatureKey(mdkBytes, "nerve", keyScope) }
  } finally {
    mdkBytes.fill(0)
  }
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const link = Object.assign(document.createElement("a"), { href: url, download: name })
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function today() {
  return new Date().toISOString().slice(0, 10)
}

function status(message, type) {
  refs.statusMessage.textContent = message
  refs.statusMessage.className = `feedback ${type}`
  refs.statusMessage.scrollIntoView({ block: "nearest" })
}
