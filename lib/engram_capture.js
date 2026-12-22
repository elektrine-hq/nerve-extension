import { webHost } from "./url.js"
import { deriveEngramKey, sealEngramClip } from "./vault.js"
import { base64ToBytes } from "./crypto.js"

export function engramSourceAttrs(capture, vaultKeyOrMdk = null) {
  if (vaultKeyOrMdk) {
    return prepareEncryptedEngramSource(capture, vaultKeyOrMdk)
  }

  const hasArticleMd = normalizeSelection(capture.articleMarkdown) !== ""
  const mode =
    capture.mode ||
    (normalizeSelection(capture.selectionText)
      ? "selection"
      : hasArticleMd
        ? "article"
        : "bookmark")
  const selectedText = normalizeSelection(capture.selectionMarkdown || capture.selectionText)
  const articleMarkdown = normalizeSelection(capture.articleMarkdown || (mode === "article" ? capture.pageText : ""))
  const capturedAt = new Date().toISOString()
  const url = capture.url || ""
  const pageTitle = (capture.title || webHost(url) || "Captured page").trim()
  const extraTags = Array.isArray(capture.tags)
    ? capture.tags.map((t) => String(t).replace(/^#+/, "").trim()).filter(Boolean)
    : typeof capture.tags === "string"
      ? capture.tags.split(/[,\s]+/).map((t) => t.replace(/^#+/, "").trim()).filter(Boolean)
      : []
  const tags = Array.from(new Set(["capture", "browser-extension", ...extraTags]))
  const projectId = capture.project_id || capture.projectId || null

  const headerLines = [`# ${pageTitle}`, ""]
  if (url) headerLines.push(`> Source: ${url}`)
  if (capture.byline) headerLines.push(`> Author: ${capture.byline}`)
  if (capture.siteName) headerLines.push(`> Site: ${capture.siteName}`)
  const mdHeader = headerLines.join("\n")

  if (mode === "selection" && selectedText) {
    return {
      source_type: "text",
      title: capture.customTitle ? pageTitle : `Selection from ${pageTitle}`,
      url,
      content: capture.selectionMarkdown ? `${mdHeader}\n\n${selectedText}` : selectedText,
      content_format: capture.selectionMarkdown ? "markdown" : "text",
      tags,
      ...(projectId ? { project_id: projectId } : {}),
      metadata: {
        capture_type: "selection",
        captured_at: capturedAt,
        page_title: pageTitle,
        source: "nerve-extension"
      }
    }
  }

  if (mode === "article" && articleMarkdown) {
    return {
      source_type: "markdown",
      title: pageTitle,
      url,
      content: `${mdHeader}\n\n${articleMarkdown}`,
      content_format: "markdown",
      tags,
      ...(projectId ? { project_id: projectId } : {}),
      metadata: {
        capture_type: "article",
        captured_at: capturedAt,
        page_title: pageTitle,
        byline: capture.byline || null,
        site_name: capture.siteName || null,
        source: "nerve-extension"
      }
    }
  }

  return {
    source_type: "url",
    title: pageTitle,
    url,
    tags,
    ...(projectId ? { project_id: projectId } : {}),
    metadata: {
      capture_type: "page",
      captured_at: capturedAt,
      source: "nerve-extension"
    }
  }
}

/**
 * Encrypts captured clip into Envelope v3 padded payload under HKDF("engram") subkey
 * with `{ purpose: "elektrine-engram-source" }` AAD matching `engram_vault.js`,
 * plus `encrypted_title` so the real title renders immediately in Engram's sidebar.
 * Throws if no valid vault key is provided rather than silently falling back to plaintext.
 */
export async function prepareEncryptedEngramSource(capture, vaultKeyOrMdk, options = {}) {
  const plainAttrs = engramSourceAttrs(capture)
  let engramKey = null

  if (vaultKeyOrMdk && typeof vaultKeyOrMdk.algorithm === "object") {
    engramKey = vaultKeyOrMdk
  } else if (typeof vaultKeyOrMdk === "string" && vaultKeyOrMdk.trim() !== "") {
    const mdkBytes = base64ToBytes(vaultKeyOrMdk)
    try {
      engramKey = await deriveEngramKey(mdkBytes)
    } finally {
      mdkBytes.fill(0)
    }
  } else if (vaultKeyOrMdk instanceof Uint8Array && vaultKeyOrMdk.byteLength > 0) {
    engramKey = await deriveEngramKey(vaultKeyOrMdk)
  }

  if (!engramKey) {
    throw new Error("Unlock Nerve before capturing to Engram.")
  }

  const extractedPageText = normalizeSelection(
    capture?.articleMarkdown ?? capture?.pageText ?? capture?.content ?? capture?.body ?? ""
  ).slice(0, 200_000)
  const bodyContent = plainAttrs.content || extractedPageText || plainAttrs.url || ""
  const format =
    plainAttrs.content_format ||
    (capture?.articleMarkdown || capture?.selectionMarkdown ? "markdown" : "text")
  const payload = {
    v: 1,
    title: plainAttrs.title,
    body: bodyContent,
    url: plainAttrs.url,
    source_type: plainAttrs.source_type,
    content_format: format,
    tags: plainAttrs.tags,
    metadata: plainAttrs.metadata,
    content: bodyContent,
    outgoing_links: []
  }

  const rid =
    options.rid != null && String(options.rid).trim() !== ""
      ? String(options.rid).trim()
      : crypto.randomUUID()
  const baseSealOpts = {
    ...(options.userId ? { userId: options.userId } : {}),
    rid
  }
  const [envelope, titleEnvelope] = await Promise.all([
    sealEngramClip(engramKey, payload, { ...baseSealOpts, field: "content" }),
    sealEngramClip(
      engramKey,
      { v: 1, title: plainAttrs.title.slice(0, 255), body: "" },
      { ...baseSealOpts, field: "title" }
    )
  ])

  return {
    rid,
    source_type: plainAttrs.source_type || "markdown",
    content_format: format,
    title: "Encrypted note",
    url: null,
    content: null,
    tags: [],
    metadata: {},
    ...(plainAttrs.project_id ? { project_id: plainAttrs.project_id } : {}),
    encrypted: true,
    encrypted_content: envelope,
    encrypted_title: titleEnvelope,
    status: "stored"
  }
}

export function engramErrorMessage(error) {
  const message = error?.message || "Could not capture to Engram."

  if (/scope|forbidden|unauthorized|write:engram|403|401/i.test(message)) {
    return "Sign in to Nerve again so it can capture to Engram."
  }

  return message
}

function normalizeSelection(value) {
  return String(value || "").replace(/\s+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim()
}
