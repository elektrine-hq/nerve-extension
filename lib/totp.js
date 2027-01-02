// RFC 6238 time-based one-time codes from an otpauth:// URI or a bare base32
// secret, as authenticator apps produce them.
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
const ALGORITHMS = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" }

export function parseTotp(value) {
  const text = String(value || "").trim()
  if (!text) return null

  let secret = text
  let digits = 6
  let period = 30
  let algorithm = "SHA1"
  let issuer = ""
  let account = ""

  if (/^otpauth:\/\//i.test(text)) {
    let url

    try {
      url = new URL(text)
    } catch (_error) {
      return null
    }

    if (url.hostname.toLowerCase() !== "totp") return null

    const rawLabel = url.pathname.replace(/^\//, "")
    let label = rawLabel
    try {
      label = decodeURIComponent(rawLabel)
    } catch (_error) {
      label = rawLabel
    }
    ;[issuer, account] = label.includes(":") ? label.split(/:(.*)/s) : ["", label]
    secret = url.searchParams.get("secret") || ""
    issuer = url.searchParams.get("issuer") || issuer
    digits = Number.parseInt(url.searchParams.get("digits") || "6", 10)
    period = Number.parseInt(url.searchParams.get("period") || "30", 10)
    algorithm = (url.searchParams.get("algorithm") || "SHA1").toUpperCase()
  }

  const key = base32Decode(secret)

  if (!key || !key.length || !ALGORITHMS[algorithm] || ![6, 7, 8].includes(digits) || !(period > 0)) {
    return null
  }

  return { key, digits, period, algorithm, issuer: issuer.trim(), account: account.trim() }
}

export function isValidTotp(value) {
  return Boolean(parseTotp(value))
}

export async function totpCode(value, now = Date.now()) {
  const params = typeof value === "string" ? parseTotp(value) : value
  if (!params) return null

  const counter = Math.floor(now / 1000 / params.period)
  const message = new Uint8Array(8)
  let rest = counter

  for (let index = 7; index >= 0; index -= 1) {
    message[index] = rest & 0xff
    rest = Math.floor(rest / 256)
  }

  const key = await crypto.subtle.importKey(
    "raw",
    params.key,
    { name: "HMAC", hash: ALGORITHMS[params.algorithm] },
    false,
    ["sign"]
  )
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message))
  const offset = hmac[hmac.length - 1] & 0x0f
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    (hmac[offset + 1] << 16) |
    (hmac[offset + 2] << 8) |
    hmac[offset + 3]
  const code = String(binary % 10 ** params.digits).padStart(params.digits, "0")
  const elapsed = (now / 1000) % params.period

  return { code, remaining: Math.ceil(params.period - elapsed), period: params.period }
}

function base32Decode(value) {
  const clean = String(value).toUpperCase().replace(/[\s=-]/g, "")
  if (!clean || /[^A-Z2-7]/.test(clean)) return null

  const bytes = []
  let bits = 0
  let buffer = 0

  for (const char of clean) {
    buffer = (buffer << 5) | BASE32.indexOf(char)
    bits += 5

    if (bits >= 8) {
      bits -= 8
      bytes.push((buffer >> bits) & 0xff)
    }
  }

  return new Uint8Array(bytes)
}
