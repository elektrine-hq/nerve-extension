import { normalizeWebsite } from "./item.js"

// Turn other password managers' exports into Nerve items:
// { metadata, password, notes, extras }. Bitwarden JSON (unencrypted) and
// CSV from Bitwarden, Chrome/Brave/Edge, Firefox, 1Password, and LastPass.

export function parseImport(text, filename = "") {
  const trimmed = String(text || "").replace(/^﻿/, "").trim()
  if (!trimmed) throw new Error("The file is empty.")

  if (/\.json$/i.test(filename) || trimmed.startsWith("{")) {
    return parseBitwardenJson(trimmed)
  }

  return parseCsvExport(trimmed)
}

function parseBitwardenJson(text) {
  let data

  try {
    data = JSON.parse(text)
  } catch (_error) {
    throw new Error("This JSON file couldn't be read.")
  }

  if (data.encrypted) {
    throw new Error("This is an encrypted Bitwarden export. Export it again as unencrypted JSON.")
  }

  const folders = new Map((data.folders || []).map((folder) => [folder.id, folder.name]))

  return (data.items || []).map((item) => {
    const login = item.login || {}
    const [first, ...rest] = (login.uris || []).map((entry) => normalizeWebsite(entry.uri)).filter(Boolean)
    const base = {
      title: item.name || first || "Imported item",
      login_username: login.username || "",
      website: first || "",
      folder: folders.get(item.folderId) || "",
      favorite: Boolean(item.favorite)
    }

    if (rest.length) base.uris = rest.map((uri) => ({ uri, match: "host" }))

    switch (item.type) {
      case 2:
        return { metadata: { ...base, type: "note" }, password: "", notes: item.notes || "", extras: {} }
      case 3:
        return {
          metadata: { ...base, type: "card" },
          password: "",
          notes: item.notes || "",
          extras: { card: pick(item.card, ["cardholderName:cardholder", "brand", "number", "expMonth:exp_month", "expYear:exp_year", "code"]) }
        }
      case 4:
        return {
          metadata: { ...base, type: "identity" },
          password: "",
          notes: item.notes || "",
          extras: {
            identity: pick(item.identity, [
              "title", "firstName:first_name", "middleName:middle_name", "lastName:last_name", "email", "phone",
              "company", "address1", "address2", "city", "state", "postalCode:postal_code", "country", "username"
            ])
          }
        }
      default:
        return {
          metadata: { ...base, type: "login" },
          password: login.password || "",
          notes: item.notes || "",
          extras: login.totp ? { totp: login.totp } : {}
        }
    }
  })
}

const COLUMNS = {
  title: ["name", "title", "account"],
  url: ["login_uri", "url", "website", "login url", "urls"],
  username: ["login_username", "username", "login", "user", "email", "login name"],
  password: ["login_password", "password"],
  notes: ["notes", "note", "extra", "comments"],
  totp: ["login_totp", "totp", "otpauth", "one-time password", "otp"],
  folder: ["folder", "grouping", "group"],
  favorite: ["favorite", "fav"],
  type: ["type"]
}

function parseCsvExport(text) {
  const [header, ...rows] = parseCsv(text)
  if (!header || !rows.length) throw new Error("No rows found in this CSV file.")

  const names = header.map((name) => name.trim().toLowerCase())
  const index = Object.fromEntries(
    Object.entries(COLUMNS).map(([key, aliases]) => [key, aliases.map((alias) => names.indexOf(alias)).find((i) => i >= 0)])
  )

  if (index.password === undefined && index.notes === undefined) {
    throw new Error("This CSV has no password column. Check it's a password manager export.")
  }

  const cell = (row, key) => (index[key] === undefined ? "" : (row[index[key]] || "").trim())

  return rows
    .filter((row) => row.some((value) => value.trim()))
    .map((row) => {
      // LastPass marks secure notes with the URL http://sn.
      const lastPassNote = cell(row, "url") === "http://sn"
      const urls = lastPassNote ? [] : cell(row, "url").split(/[\s,]+/).map(normalizeWebsite).filter(Boolean)
      const type = cell(row, "type").toLowerCase()
      const isNote =
        lastPassNote || type === "note" || (!cell(row, "password") && !cell(row, "username") && cell(row, "notes"))
      const metadata = {
        title: cell(row, "title") || hostOf(urls[0]) || "Imported login",
        login_username: cell(row, "username"),
        website: urls[0] || "",
        type: isNote ? "note" : "login",
        folder: cell(row, "folder"),
        favorite: ["1", "true", "yes"].includes(cell(row, "favorite").toLowerCase())
      }

      if (urls.length > 1) metadata.uris = urls.slice(1).map((uri) => ({ uri, match: "host" }))

      return {
        metadata,
        password: cell(row, "password"),
        notes: cell(row, "notes"),
        extras: cell(row, "totp") ? { totp: cell(row, "totp") } : {}
      }
    })
}

// RFC 4180: quoted fields may hold commas, newlines, and doubled quotes.
export function parseCsv(text) {
  const rows = []
  let row = []
  let field = ""
  let quoted = false

  for (let i = 0; i < text.length; i += 1) {
    const char = text[i]

    if (quoted) {
      if (char === '"' && text[i + 1] === '"') {
        field += '"'
        i += 1
      } else if (char === '"') {
        quoted = false
      } else {
        field += char
      }
    } else if (char === '"') {
      quoted = true
    } else if (char === ",") {
      row.push(field)
      field = ""
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[i + 1] === "\n") i += 1
      row.push(field)
      rows.push(row)
      row = []
      field = ""
    } else {
      field += char
    }
  }

  if (field || row.length) {
    row.push(field)
    rows.push(row)
  }

  return rows
}

export function toCsv(rows) {
  return rows
    .map((row) => row.map((value) => {
      const text = String(value ?? "")
      return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text
    }).join(","))
    .join("\n")
}

function pick(source, fields) {
  const out = {}

  for (const field of fields) {
    const [from, to = from] = field.split(":")
    if (source?.[from]) out[to] = String(source[from])
  }

  return out
}

function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "")
  } catch (_error) {
    return ""
  }
}
