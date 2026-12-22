// Full Public Suffix List (PSL) resolver implementing the longest-match rule
// with wildcard (`*.`) and exception (`!`) rules over lib/vendor/publicsuffix/list.js.

import PUBLIC_SUFFIX_LIST from "./vendor/publicsuffix/list.js"

let parsedRules = null

function getRules() {
  if (parsedRules) return parsedRules
  const exact = new Set()
  const wildcards = new Set()
  const exceptions = new Set()

  for (const raw of PUBLIC_SUFFIX_LIST.split(" ")) {
    if (!raw) continue
    if (raw.startsWith("!")) {
      exceptions.add(raw.slice(1))
    } else if (raw.startsWith("*.")) {
      wildcards.add(raw.slice(2))
    } else {
      exact.add(raw)
    }
  }

  parsedRules = { exact, wildcards, exceptions }
  return parsedRules
}

function isIpLiteral(host) {
  return (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    /^[\d.]+$/.test(host) ||
    host.includes(":") ||
    host.startsWith("[")
  )
}

function normalizeHostLabels(domain) {
  const normalized = String(domain || "").trim().toLowerCase().replace(/\.+$/, "")
  if (!normalized || normalized.startsWith(".") || isIpLiteral(normalized)) return null
  const labels = normalized.split(".")
  if (labels.some((label) => !label)) return null
  return { normalized, labels }
}

// Computes the prevailing public suffix label count for `labels` per publicsuffix.org rules:
// 1. Exception rules (`!rule`) always take precedence and strip their leftmost label.
// 2. Otherwise the matching exact or wildcard (`*.parent`) rule with the most labels wins.
// 3. If no rule matches, the implicit `*` rule matches the rightmost label (length 1).
function prevailingPublicSuffixLength(labels) {
  const { exact, wildcards, exceptions } = getRules()
  let bestExceptionLen = 0
  let bestMatchLen = 0

  for (let i = 0; i < labels.length; i += 1) {
    const suffix = labels.slice(i).join(".")
    const len = labels.length - i

    if (exceptions.has(suffix)) {
      if (len > bestExceptionLen) bestExceptionLen = len
    }
    if (exact.has(suffix)) {
      if (len > bestMatchLen) bestMatchLen = len
    }
    if (i + 1 < labels.length) {
      const parent = labels.slice(i + 1).join(".")
      if (wildcards.has(parent) && len > bestMatchLen) {
        bestMatchLen = len
      }
    }
  }

  if (bestExceptionLen > 0) {
    return bestExceptionLen - 1
  }
  if (bestMatchLen > 0) {
    return bestMatchLen
  }
  return 1
}

export function publicSuffix(domain) {
  const parsed = normalizeHostLabels(domain)
  if (!parsed) return null
  const suffixLen = prevailingPublicSuffixLength(parsed.labels)
  if (suffixLen <= 0 || suffixLen > parsed.labels.length) return null
  return parsed.labels.slice(parsed.labels.length - suffixLen).join(".")
}

export function isPublicSuffix(domain) {
  const parsed = normalizeHostLabels(domain)
  if (!parsed) return false
  const suffixLen = prevailingPublicSuffixLength(parsed.labels)
  return suffixLen >= parsed.labels.length
}

// Returns the registrable domain (eTLD+1) for `domain`, or null if `domain`
// is itself a public suffix, single-label host, IP literal, or invalid.
export function registrableDomain(domain) {
  const parsed = normalizeHostLabels(domain)
  if (!parsed) return null
  const suffixLen = prevailingPublicSuffixLength(parsed.labels)
  if (parsed.labels.length <= suffixLen) return null
  return parsed.labels.slice(parsed.labels.length - (suffixLen + 1)).join(".")
}
