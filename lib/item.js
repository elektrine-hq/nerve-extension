// The Nerve item model, shared by the extension and the web vault:
// types, fields, labels, and how a save merges into what is stored.
// Nothing here touches storage, the network, or the DOM.

export const ITEM_TYPES = ["login", "card", "identity", "note"]

export const TYPE_INFO = {
  login: { label: "Login", plural: "Logins" },
  card: { label: "Card", plural: "Cards" },
  identity: { label: "Identity", plural: "Identities" },
  note: { label: "Secure note", plural: "Notes" }
}

export const MATCH_MODES = [
  { value: "host", label: "Exact host" },
  { value: "subdomains", label: "Subdomains too" },
  { value: "prefix", label: "URL prefix" },
  { value: "exact", label: "Exact URL" },
  { value: "never", label: "Never fill" }
]

export const CARD_FIELDS = [
  ["cardholder", "Cardholder name"],
  ["brand", "Brand"],
  ["number", "Number"],
  ["exp_month", "Month"],
  ["exp_year", "Year"],
  ["code", "Security code"]
]

export const IDENTITY_FIELDS = [
  ["title", "Title"],
  ["first_name", "First name"],
  ["middle_name", "Middle name"],
  ["last_name", "Last name"],
  ["username", "Username"],
  ["company", "Company"],
  ["email", "Email"],
  ["phone", "Phone"],
  ["address1", "Address"],
  ["address2", "Address line 2"],
  ["city", "City"],
  ["state", "State or province"],
  ["postal_code", "Postal code"],
  ["country", "Country"]
]

export const HISTORY_LIMIT = 10

// Decrypted metadata as the UI reads it, with every optional key defaulted.
export function describeItem(meta = {}) {
  return {
    title: meta.title || "",
    login_username: meta.login_username || "",
    website: meta.website || "",
    type: ITEM_TYPES.includes(meta.type) ? meta.type : "login",
    match: meta.match || "host",
    uris: Array.isArray(meta.uris) ? meta.uris.filter((item) => item && item.uri) : [],
    folder: meta.folder || "",
    favorite: Boolean(meta.favorite),
    has_passkey: Boolean(meta.has_passkey)
  }
}

// "example.com" becomes "https://example.com", as browsers do with a bare
// host; a URI without a scheme would never match a page.
export function normalizeWebsite(value) {
  const text = String(value || "").trim()
  if (!text) return ""
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return text
  // Local servers rarely have TLS.
  if (/^localhost(?::\d+)?(?:[/?#].*)?$/i.test(text)) return `http://${text}`
  return /^[\w.-]+\.[a-z]{2,}(?::\d+)?(?:[/?#].*)?$/i.test(text) ? `https://${text}` : text
}

// Metadata for a form's fields. Keys the form owns but left blank come back
// undefined, so they replace an old value and then drop out of the JSON.
export function metadataFromForm(form) {
  const login = form.type === "login"
  const uris = login
    ? (form.uris || [])
        .map((item) => ({ uri: normalizeWebsite(item.uri), match: item.match || "host" }))
        .filter((item) => item.uri)
    : []

  return {
    title: String(form.title || "").trim(),
    login_username: login ? String(form.login_username || "").trim() : "",
    website: login ? normalizeWebsite(form.website) : "",
    type: form.type || "login",
    match: login && form.match && form.match !== "host" ? form.match : undefined,
    uris: uris.length ? uris : undefined,
    folder: String(form.folder || "").trim() || undefined,
    favorite: form.favorite ? true : undefined
  }
}

export function extrasFromForm(form) {
  return {
    totp: form.type === "login" ? String(form.totp || "").trim() : "",
    card: form.type === "card" ? trimValues(form.card) : {},
    identity: form.type === "identity" ? trimValues(form.identity) : {}
  }
}

// What a save stores, given what was opened (`previous`, or null for a new
// item): metadata merged over the old object so unknown keys survive, extras
// with blanks dropped, and a changed password moved into the history.
// `extras` is undefined when nothing needs writing, so the stored value stays.
export function mergeForSave(previous, { metadata, password = "", extras = {} }) {
  const merged = { ...(previous?.meta || {}), ...metadata }
  const nextExtras = { ...(previous?.extras || {}), ...extras }

  for (const [name, value] of Object.entries(nextExtras)) {
    const empty =
      value === "" ||
      value == null ||
      (typeof value === "object" && !Array.isArray(value) && !Object.values(value).some(Boolean))
    if (empty) delete nextExtras[name]
  }

  if (previous?.password && previous.password !== password) {
    nextExtras.history = [
      { password: previous.password, changed_at: new Date().toISOString() },
      ...(previous.extras?.history || [])
    ].slice(0, HISTORY_LIMIT)
  }

  const hadExtras = Boolean(previous && Object.keys(previous.extras || {}).length)

  return {
    metadata: JSON.parse(JSON.stringify(merged)),
    extras: Object.keys(nextExtras).length || hadExtras ? nextExtras : undefined
  }
}

// A form for an opened item, or a blank one of a type.
export function formFromItem(item, type = "login") {
  if (!item) {
    return {
      type,
      title: "",
      login_username: "",
      password: "",
      totp: "",
      website: "",
      match: "host",
      uris: [],
      notes: "",
      folder: "",
      favorite: false,
      card: {},
      identity: {}
    }
  }

  const described = describeItem(item.meta)

  return {
    type: described.type,
    title: described.title,
    login_username: described.login_username,
    password: item.password || "",
    totp: item.extras?.totp || "",
    website: described.website,
    match: described.match,
    uris: described.uris.map((uri) => ({ uri: uri.uri, match: uri.match || "host" })),
    notes: item.notes || "",
    folder: described.folder,
    favorite: described.favorite,
    card: { ...(item.extras?.card || {}) },
    identity: { ...(item.extras?.identity || {}) }
  }
}

export function searchText(item) {
  return [item.title, item.login_username, item.website, item.folder, ...(item.uris || []).map((uri) => uri.uri)]
    .filter(Boolean)
    .join(" ")
    .toLowerCase()
}

export function itemSubtitle(item) {
  if (item.type === "card") return "Card"
  if (item.type === "identity") return "Identity"
  if (item.type === "note") return "Secure note"
  return item.login_username || hostOf(item.website) || "No username"
}

export function folders(items) {
  return [...new Set(items.map((item) => item.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b))
}

function trimValues(object = {}) {
  return Object.fromEntries(Object.entries(object).map(([key, value]) => [key, String(value || "").trim()]))
}

function hostOf(value) {
  try {
    const url = new URL(value)
    return ["http:", "https:"].includes(url.protocol) ? url.hostname : ""
  } catch (_error) {
    return ""
  }
}
