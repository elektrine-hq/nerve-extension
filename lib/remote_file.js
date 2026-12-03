export const ENGRAM_CAPTURE_MAX_FILE_BYTES = 25 * 1024 * 1024
export const REMOTE_FILE_FETCH_TIMEOUT_MS = 30_000
const MAX_REDIRECT_HOPS = 5

export async function verifyRemoteFileSize(targetUrl, options = {}) {
  if (!allowedRemoteFileUrl(targetUrl)) {
    throw new Error("Only public https:// files can be saved to Engram.")
  }

  try {
    const response = await fetchRemoteFile(targetUrl, {
      ...options,
      method: "HEAD",
      timeoutMs: options.timeoutMs ?? Math.min(REMOTE_FILE_FETCH_TIMEOUT_MS, 10_000)
    })

    try {
      if (response.ok) {
        assertContentLengthWithinLimit(response.headers.get("content-length"))
      }
    } finally {
      response.__elektrineClearTimeout?.()
    }
  } catch (error) {
    if (/too large|public https/i.test(String(error?.message || ""))) {
      throw error
    }
  }
}

export async function fetchRemoteFile(initialUrl, options = {}) {
  const { timeoutMs = REMOTE_FILE_FETCH_TIMEOUT_MS, signal: externalSignal, ...fetchOptions } =
    options
  const deadline = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Date.now() + timeoutMs : null
  let currentUrl = initialUrl

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
    if (!allowedRemoteFileUrl(currentUrl)) {
      throw new Error("Only public https:// files can be saved to Engram.")
    }

    const controller = new AbortController()
    let timeoutId = null
    let timedOut = false
    const onExternalAbort = () => controller.abort(externalSignal.reason)

    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort(externalSignal.reason)
      } else {
        externalSignal.addEventListener("abort", onExternalAbort, { once: true })
      }
    }

    const clearTimer = () => {
      if (timeoutId !== null) {
        clearTimeout(timeoutId)
        timeoutId = null
      }
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort)
      }
    }

    if (deadline !== null) {
      const remaining = deadline - Date.now()
      if (remaining <= 0) {
        clearTimer()
        throw new Error("Timed out downloading remote file.")
      }
      timeoutId = setTimeout(() => {
        timedOut = true
        controller.abort(new Error("Timed out downloading remote file."))
      }, remaining)
      timeoutId?.unref?.()
    }

    let response
    try {
      response = await fetch(currentUrl, {
        ...fetchOptions,
        credentials: "omit",
        redirect: "manual",
        signal: controller.signal
      })
    } catch (error) {
      clearTimer()
      if (timedOut) {
        throw new Error("Timed out downloading remote file.")
      }
      throw error
    }

    if (response.status >= 300 && response.status < 400) {
      clearTimer()
      const location = response.headers?.get?.("location")
      if (!location || hop === MAX_REDIRECT_HOPS) {
        throw new Error("Remote file redirected too many times or to an invalid URL.")
      }
      currentUrl = new URL(location, currentUrl).toString()
      continue
    }

    if (response.url && !allowedRemoteFileUrl(response.url)) {
      clearTimer()
      throw new Error("Remote file redirected to a disallowed address.")
    }

    if (String(fetchOptions.method || "GET").toUpperCase() === "HEAD") {
      clearTimer()
    } else if (response && typeof response === "object") {
      Object.defineProperty(response, "__elektrineClearTimeout", {
        value: clearTimer,
        enumerable: false,
        configurable: true
      })
      Object.defineProperty(response, "__elektrineTimedOut", {
        get: () => timedOut,
        enumerable: false,
        configurable: true
      })
    }

    return response
  }

  throw new Error("Remote file redirected too many times.")
}

export async function readResponseBytesWithinLimit(
  response,
  maxBytes = ENGRAM_CAPTURE_MAX_FILE_BYTES
) {
  try {
    assertContentLengthWithinLimit(response.headers?.get?.("content-length"), maxBytes)

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader()
      const chunks = []
      let totalBytes = 0

      try {
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          if (!value || value.byteLength === 0) continue

          const chunk = value instanceof Uint8Array ? value : new Uint8Array(value)
          totalBytes += chunk.byteLength

          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {})
            for (const c of chunks) c.fill(0)
            chunk.fill(0)
            throw new Error("That file is too large to save to Engram.")
          }

          chunks.push(chunk)
        }
      } catch (error) {
        if (response.__elektrineTimedOut) {
          throw new Error("Timed out downloading remote file.")
        }
        throw error
      } finally {
        reader.releaseLock?.()
      }

      const combined = new Uint8Array(totalBytes)
      let offset = 0
      for (const chunk of chunks) {
        combined.set(chunk, offset)
        offset += chunk.byteLength
        chunk.fill(0)
      }
      return combined
    }

    const bytes = new Uint8Array(await response.arrayBuffer())
    if (bytes.byteLength > maxBytes) {
      bytes.fill(0)
      throw new Error("That file is too large to save to Engram.")
    }
    return bytes
  } finally {
    response.__elektrineClearTimeout?.()
  }
}

export function assertContentLengthWithinLimit(
  value,
  maxBytes = ENGRAM_CAPTURE_MAX_FILE_BYTES
) {
  const size = Number.parseInt(value || "", 10)

  if (Number.isFinite(size) && size > maxBytes) {
    throw new Error("That file is too large to save to Engram.")
  }
}

export function allowedRemoteFileUrl(value) {
  let url
  try {
    url = new URL(value)
  } catch (_error) {
    return false
  }

  if (url.protocol !== "https:") return false
  if (url.username || url.password) return false

  const rawHost = url.hostname.toLowerCase().replace(/\.$/, "")
  if (!rawHost) return false

  if (
    rawHost === "localhost" ||
    rawHost.endsWith(".localhost") ||
    rawHost.endsWith(".local") ||
    rawHost.endsWith(".internal") ||
    rawHost.endsWith(".arpa")
  ) {
    return false
  }

  if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
    return isPublicIpv6(rawHost.slice(1, -1))
  }

  if (isIpv4Literal(rawHost)) {
    return isPublicIpv4(rawHost)
  }

  // Reject single-label intranet hostnames and malformed numeric hosts
  if (!rawHost.includes(".") || /^\d+$/.test(rawHost)) {
    return false
  }

  return true
}

function isIpv4Literal(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
}

function parseIpv4Octets(host) {
  if (!isIpv4Literal(host)) return null
  const parts = host.split(".").map((part) => Number.parseInt(part, 10))
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return parts
}

function isPublicIpv4Octets([a, b, c, _d]) {
  if (a === 0) return false // 0.0.0.0/8 ("this" network)
  if (a === 10) return false // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return false // 100.64.0.0/10 (CGNAT RFC6598)
  if (a === 127) return false // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return false // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return false // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && c === 0) return false // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 2) return false // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return false // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return false // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return false // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return false // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return false // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
  return true
}

function isPublicIpv4(host) {
  const octets = parseIpv4Octets(host)
  return Boolean(octets) && isPublicIpv4Octets(octets)
}

function parseIpv6Groups(addr) {
  // Zone identifiers (%eth0) are local-only
  if (addr.includes("%")) return null

  let working = addr.toLowerCase()
  let tailGroups = []

  // Handle trailing dotted-quad IPv4 (e.g. ::ffff:127.0.0.1)
  const lastColon = working.lastIndexOf(":")
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const octets = parseIpv4Octets(working.slice(lastColon + 1))
    if (!octets) return null
    tailGroups = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]]
    working = working.slice(0, lastColon)
  }

  const targetGroups = 8 - tailGroups.length
  const parts = working.split("::")
  if (parts.length > 2) return null

  const parseSide = (str) => {
    if (!str) return []
    const items = str.split(":")
    const nums = []
    for (const item of items) {
      if (!/^[0-9a-f]{1,4}$/.test(item)) return null
      nums.push(Number.parseInt(item, 16))
    }
    return nums
  }

  if (parts.length === 1) {
    const full = parseSide(parts[0])
    if (!full || full.length !== targetGroups) return null
    return [...full, ...tailGroups]
  }

  const left = parseSide(parts[0])
  const right = parseSide(parts[1])
  if (!left || !right || left.length + right.length >= targetGroups) return null
  const zeroPad = new Array(targetGroups - left.length - right.length).fill(0)
  return [...left, ...zeroPad, ...right, ...tailGroups]
}

function extractEmbeddedIpv4Octets(groups) {
  const highWord = groups[6]
  const lowWord = groups[7]
  return [(highWord >> 8) & 0xff, highWord & 0xff, (lowWord >> 8) & 0xff, lowWord & 0xff]
}

function isPublicIpv6(addr) {
  const groups = parseIpv6Groups(addr)
  if (!groups || groups.length !== 8) return false

  const allZeroPrefix6 = groups.slice(0, 6).every((g) => g === 0)
  // Unspecified ::/128 and loopback ::1/128
  if (allZeroPrefix6 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
    return false
  }

  // IPv4-compatible ::/96 and IPv4-mapped ::ffff:0:0/96 and ::ffff:0:0:0/96
  if (
    (allZeroPrefix6 && (groups[6] !== 0 || groups[7] > 1)) ||
    (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) ||
    (groups.slice(0, 4).every((g) => g === 0) && groups[4] === 0xffff && groups[5] === 0)
  ) {
    return isPublicIpv4Octets(extractEmbeddedIpv4Octets(groups))
  }

  // NAT64 well-known prefix 64:ff9b::/96 and 64:ff9b:1::/48
  if (groups[0] === 0x0064 && groups[1] === 0xff9b) {
    return isPublicIpv4Octets(extractEmbeddedIpv4Octets(groups))
  }

  // 6to4 2002::/16 embeds IPv4 in groups[1..2]
  if (groups[0] === 0x2002) {
    const octets = [
      (groups[1] >> 8) & 0xff,
      groups[1] & 0xff,
      (groups[2] >> 8) & 0xff,
      groups[2] & 0xff
    ]
    return isPublicIpv4Octets(octets)
  }

  // Documentation 2001:db8::/32 and Teredo/special 2001:0000::/23
  if (groups[0] === 0x2001 && (groups[1] === 0x0db8 || (groups[1] & 0xfe00) === 0x0000)) {
    return false
  }

  // Unique Local Address (ULA) fc00::/7
  if ((groups[0] & 0xfe00) === 0xfc00) return false
  // Link-local fe80::/10
  if ((groups[0] & 0xffc0) === 0xfe80) return false
  // Deprecated site-local fec0::/10
  if ((groups[0] & 0xffc0) === 0xfec0) return false
  // Multicast ff00::/8
  if ((groups[0] & 0xff00) === 0xff00) return false

  return true
}

export function normalizedContentType(value) {
  return String(value || "").split(";")[0].trim().toLowerCase()
}

export function downloadFilename(url, response, contentType) {
  const disposition = response.headers.get("content-disposition") || ""
  const dispositionName = filenameFromContentDisposition(disposition)
  const urlName = filenameFromUrl(url)
  const filename = sanitizeDownloadFilename(dispositionName || urlName || "engram-file")

  if (/\.[a-z0-9]{1,8}$/i.test(filename)) {
    return filename
  }

  return `${filename}${extensionForContentType(contentType)}`
}

function filenameFromContentDisposition(disposition) {
  const encoded = disposition.match(/filename\*=UTF-8''([^;]+)/i)

  if (encoded) {
    try {
      return decodeURIComponent(encoded[1].replace(/^"|"$/g, ""))
    } catch (_error) {
      return encoded[1].replace(/^"|"$/g, "")
    }
  }

  const plain = disposition.match(/filename="?([^";]+)"?/i)
  return plain ? plain[1] : ""
}

function filenameFromUrl(value) {
  try {
    const pathname = new URL(value).pathname
    return decodeURIComponent(pathname.split("/").filter(Boolean).pop() || "")
  } catch (_error) {
    return ""
  }
}

function sanitizeDownloadFilename(value) {
  return String(value || "engram-file")
    .split(/[\\/]/)
    .pop()
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .trim()
    .slice(0, 120) || "engram-file"
}

function extensionForContentType(contentType) {
  switch (contentType) {
    case "image/jpeg":
    case "image/jpg":
      return ".jpg"
    case "image/png":
      return ".png"
    case "image/gif":
      return ".gif"
    case "image/webp":
      return ".webp"
    case "image/heic":
      return ".heic"
    case "image/heif":
      return ".heif"
    case "image/avif":
      return ".avif"
    case "application/pdf":
      return ".pdf"
    case "application/json":
      return ".json"
    case "application/markdown":
    case "text/markdown":
      return ".md"
    case "text/plain":
      return ".txt"
    default:
      return ".bin"
  }
}
