// Password health: strength, reuse, and (on request) known breaches.

const COMMON = new Set(
  (
    "password 123456 12345678 123456789 1234567890 qwerty qwertyuiop abc123 111111 123123 " +
    "letmein welcome monkey dragon football baseball iloveyou admin login princess sunshine " +
    "master shadow superman trustno1 passw0rd password1 zaq12wsx 1q2w3e4r qazwsx 000000 654321"
  ).split(" ")
)

// Rough entropy in bits, discounted for the patterns crackers try first.
export function passwordStrength(password) {
  const value = String(password || "")
  if (!value) return { score: 0, label: "Empty", bits: 0 }

  const lower = value.toLowerCase()
  if (COMMON.has(lower) || COMMON.has(lower.replace(/[^a-z0-9]/g, ""))) {
    return { score: 0, label: "Very weak", bits: 0 }
  }

  let pool = 0
  if (/[a-z]/.test(value)) pool += 26
  if (/[A-Z]/.test(value)) pool += 26
  if (/\d/.test(value)) pool += 10
  if (/[^a-zA-Z0-9]/.test(value)) pool += 33

  // A repeated character adds about a bit, not a full character's worth.
  const unique = new Set(value).size
  let bits = unique * Math.log2(Math.max(pool, 1)) + (value.length - unique)

  // Runs like "abcd" or "4321" carry little entropy either.

  let runs = 0
  for (let index = 2; index < value.length; index += 1) {
    const a = value.charCodeAt(index - 2)
    const b = value.charCodeAt(index - 1)
    const c = value.charCodeAt(index)
    if (b - a === c - b && Math.abs(c - b) === 1) runs += 1
  }
  bits -= runs * 3

  // Words as separated by passphrase generators count as words, not letters.
  const parts = value.split(/[-_ .]/).filter(Boolean)
  if (parts.length >= 3 && parts.every((part) => /^[a-z]+\d?$/i.test(part))) {
    bits = Math.max(bits, parts.length * 12.9)
  }

  // A word with a number or year on the end ("Summer2024!") is the first thing tried.
  if (/^[A-Za-z][a-z]+\d{1,4}[!.?#$@]?$/.test(value)) bits = Math.min(bits, 26)

  bits = Math.max(0, Math.round(bits))

  if (bits < 28) return { score: 1, label: "Weak", bits }
  if (bits < 40) return { score: 2, label: "Fair", bits }
  if (bits < 64) return { score: 3, label: "Good", bits }
  return { score: 4, label: "Strong", bits }
}

// Groups of entry ids that share a password.
export function reusedGroups(items) {
  const byPassword = new Map()

  for (const { id, password } of items) {
    if (!password) continue
    const ids = byPassword.get(password) || []
    ids.push(id)
    byPassword.set(password, ids)
  }

  return [...byPassword.values()].filter((ids) => ids.length > 1)
}

const DEFAULT_RANGE_BASE_URL = "https://api.pwnedpasswords.com/range"
const WEB_PROXY_RANGE_BASE_URL = "/api/nerve/pwned-range"

function isWebAppContext() {
  return (
    typeof window !== "undefined" &&
    !globalThis.chrome?.runtime?.id &&
    !globalThis.browser?.runtime?.id &&
    !/^(?:chrome|moz|safari-web)-extension:$/i.test(globalThis.location?.protocol || "")
  )
}

function resolveRangeBaseUrl(rangeBaseUrl) {
  const raw =
    typeof rangeBaseUrl === "string" && rangeBaseUrl.trim() !== ""
      ? rangeBaseUrl.trim()
      : isWebAppContext()
        ? WEB_PROXY_RANGE_BASE_URL
        : DEFAULT_RANGE_BASE_URL
  return raw.replace(/\/+$/, "")
}

// Have I Been Pwned range API (k-anonymity): only the first five hex digits of
// each password's SHA-1 leave this browser. Returns how often it was seen.
export async function breachCount(password, { rangeBaseUrl, timeoutMs = 15_000 } = {}) {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-1", new TextEncoder().encode(String(password ?? "")))
  )
  const hash = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase()
  const prefix = hash.slice(0, 5)
  const suffix = hash.slice(5)
  const baseUrl = resolveRangeBaseUrl(rangeBaseUrl)
  const effectiveTimeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : 15_000
  const controller = typeof AbortController === "function" ? new AbortController() : null
  let timer = null
  if (controller) {
    timer = setTimeout(() => {
      controller.abort(new Error("breach-check-timeout"))
    }, effectiveTimeout)
    timer?.unref?.()
  }

  let bodyText
  try {
    const response = await fetch(`${baseUrl}/${prefix}`, {
      headers: { "Add-Padding": "true" },
      ...(controller ? { signal: controller.signal } : {})
    })

    if (!response.ok) throw new Error("The breach check service didn't answer.")
    bodyText = await response.text()
  } finally {
    if (timer !== null) clearTimeout(timer)
  }

  for (const line of bodyText.split("\n")) {
    const [candidate, count] = line.trim().split(":")
    if (candidate && candidate.toUpperCase() === suffix) return Number.parseInt(count, 10) || 0
  }

  return 0
}
