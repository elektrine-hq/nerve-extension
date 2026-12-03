import PUBLIC_SUFFIX_LIST from "./vendor/publicsuffix/list.js"
import { safeHost } from "./url.js"

let publicSuffixes

function isPublicSuffix(domain) {
  const clean = String(domain || "").toLowerCase().replace(/\.$/, "")
  if (!clean) return true
  publicSuffixes ||= new Set(PUBLIC_SUFFIX_LIST.split(" "))

  if (publicSuffixes.has(clean)) return true
  if (publicSuffixes.has(`!${clean}`)) return false

  const dot = clean.indexOf(".")
  return dot > 0 && publicSuffixes.has(`*.${clean.slice(dot + 1)}`)
}

export function shouldPromptForPendingSave(pending, page) {
  if (!page?.url) {
    return false
  }

  const currentHost = safeHost(page.url)
  const submitHost = safeHost(pending.submitUrl)

  if (currentHost && submitHost && !hostsRelated(currentHost, submitHost)) {
    return false
  }

  if (!page.hasVisiblePasswordField) {
    return true
  }

  return page.url !== pending.submitUrl && !looksLikeLoginUrl(page.url)
}

export function findExistingEntry(entries, pending) {
  const pendingHost = safeHost(pending?.website || pending?.submitUrl)
  if (!pendingHost) return null

  const username = (pending.username || "").trim().toLowerCase()

  const ranked = entries
    .filter(entryFillable)
    .map((entry) => {
      const candidateHosts = entryUris(entry)
        .map((item) => safeHost(item.uri))
        .filter(Boolean)
      const websiteHost = safeHost(entry.website)
      if (websiteHost && !candidateHosts.includes(websiteHost)) {
        candidateHosts.unshift(websiteHost)
      }

      // Mandatory prerequisite: never match an unrelated host solely by username or title.
      if (!candidateHosts.some((entryHost) => hostsRelated(pendingHost, entryHost))) {
        return { entry, score: 0 }
      }

      let score = 50

      if (username && (entry.login_username || "").trim().toLowerCase() === username) {
        score += 40
      }

      if ((entry.title || "").trim().toLowerCase() === defaultTitle(pending).toLowerCase()) {
        score += 10
      }

      return { entry, score }
    })
    .filter(({ score }) => score > 0)
    .sort((left, right) => right.score - left.score)

  return ranked[0]?.entry || null
}

export function rankEntries(entries, pageUrl, query) {
  const queryText = (query || "").trim().toLowerCase()

  return entries
    .map((entry) => {
      const match = bestUriMatch(entry, pageUrl)
      if (!queryText && !match) {
        return { entry, score: -1 }
      }

      let score = 0

      if (match === "exact" || match === "host") {
        score += 40
      } else if (match) {
        score += 24
      }

      const haystack = [entry.title, entry.login_username, entry.website]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()

      if (queryText) {
        if (haystack.includes(queryText)) {
          score += 20
        } else {
          score -= 100
        }
      }

      return { entry, score }
    })
    .filter(({ score }) => score >= 0)
    .sort((left, right) => {
      if (left.score !== right.score) {
        return right.score - left.score
      }

      return String(left.entry.title || "").localeCompare(String(right.entry.title || ""))
    })
}

export function entryAllowedForPage(entry, pageUrl) {
  return entryFillable(entry) && Boolean(bestUriMatch(entry, pageUrl))
}

// Cards, identities and notes are never offered as page logins.
export function entryFillable(entry) {
  return Boolean(entry) && (!entry.type || entry.type === "login")
}

export const URI_MATCH_MODES = ["host", "subdomains", "prefix", "exact", "never"]

// The entry's website (mode from metadata.match) plus each of its extra uris.
// Absent modes default to "host"; a mode this client does not know never matches.
export function entryUris(entry) {
  const candidates = [{ uri: entry?.website, match: entry?.match }]

  if (Array.isArray(entry?.uris)) {
    candidates.push(...entry.uris)
  }

  return candidates
    .filter((candidate) => typeof candidate?.uri === "string" && candidate.uri.trim())
    .map((candidate) => ({
      uri: candidate.uri.trim(),
      match: candidate.match ? (URI_MATCH_MODES.includes(candidate.match) ? candidate.match : "never") : "host"
    }))
}

const MATCH_RANK = { exact: 4, host: 3, subdomain: 2, prefix: 1 }

// Returns the strongest way any of the entry's uris matches the page
// ("exact", "host", "subdomain" or "prefix"), or null.
export function bestUriMatch(entry, pageUrl) {
  const page = webUrl(pageUrl)
  if (!page || !entry) return null

  let best = null

  for (const candidate of entryUris(entry)) {
    const kind = uriMatch(page, candidate)

    if (kind && (!best || MATCH_RANK[kind] > MATCH_RANK[best])) {
      best = kind
    }
  }

  return best
}

function uriMatch(page, { uri, match }) {
  const target = webUrl(uri)
  if (!target || match === "never") return null

  switch (match) {
    case "exact":
      return withoutHash(page) === withoutHash(target) ? "exact" : null

    case "prefix": {
      if (page.origin !== target.origin) return null
      const pageStr = withoutHash(page)
      const targetStr = withoutHash(target)
      if (!pageStr.startsWith(targetStr)) return null
      if (targetStr.endsWith("/")) return "prefix"
      const nextChar = pageStr[targetStr.length]
      if (target.search) {
        return nextChar === undefined || nextChar === "&" ? "prefix" : null
      }
      return nextChar === undefined || nextChar === "/" || nextChar === "?" ? "prefix" : null
    }

    case "subdomains": {
      if (target.protocol === "https:" && page.protocol !== "https:") return null
      const pagePort = page.port || (page.protocol === "https:" ? "443" : "80")
      const targetPort = target.port || (target.protocol === "https:" ? "443" : "80")
      if (pagePort !== targetPort) return null
      if (page.hostname === target.hostname) {
        return "host"
      }
      return subdomainBase(target.hostname) && page.hostname.endsWith(`.${target.hostname}`)
        ? "subdomain"
        : null
    }

    default:
      if (target.protocol === "https:" && page.protocol !== "https:") return null
      if (page.port !== target.port) return null
      return hostsRelated(page.hostname, target.hostname) ? "host" : null
  }
}

// Public suffixes (github.io, co.uk, vercel.app, bare TLDs) and IP literals
// must never match across sibling subdomains/tenants.
export function subdomainBase(hostname) {
  const clean = String(hostname || "").toLowerCase().replace(/\.$/, "")
  if (!clean) return false
  if (clean === "localhost") return true
  if (
    !clean.includes(".") ||
    clean.startsWith("[") ||
    clean.includes(":") ||
    /^[\d.]+$/.test(clean)
  ) {
    return false
  }
  return !isPublicSuffix(clean)
}

function webUrl(value) {
  try {
    const url = new URL(value)
    return ["http:", "https:"].includes(url.protocol) && url.hostname ? url : null
  } catch (_error) {
    return null
  }
}

function withoutHash(url) {
  return url.href.split("#")[0]
}

export function defaultTitle(pending) {
  const host = safeHost(pending.website || pending.submitUrl)

  if (host) {
    return host.replace(/^www\./, "")
  }

  return "Saved Login"
}

export function hostsRelated(left, right) {
  return Boolean(left) && left === right
}

function looksLikeLoginUrl(url) {
  try {
    const value = new URL(url)
    const path = `${value.pathname} ${value.search}`.toLowerCase()
    return /(login|signin|sign-in|auth|password|session)/.test(path)
  } catch (_error) {
    return false
  }
}
