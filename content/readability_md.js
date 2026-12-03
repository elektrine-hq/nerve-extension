globalThis.nerveContent = globalThis.nerveContent || {}

globalThis.nerveContent.readabilityMd = (function readabilityMd() {
  const SKIP_TAGS = new Set([
    "SCRIPT",
    "STYLE",
    "NOSCRIPT",
    "IFRAME",
    "OBJECT",
    "EMBED",
    "SVG",
    "CANVAS",
    "TEMPLATE",
    "FORM",
    "NAV",
    "FOOTER",
    "ASIDE",
    "HEADER",
    "BUTTON",
    "INPUT",
    "SELECT",
    "TEXTAREA"
  ])

  const BOILERPLATE_RE =
    /\b(nav|navbar|sidebar|footer|header|menu|cookie|consent|banner|advert|promo|social|share|comment|related|newsletter|subscribe|modal|popup|breadcrumb)\b/i

  function safeAbsoluteUrl(raw, baseUrl) {
    if (!raw || typeof raw !== "string") return null
    const trimmed = raw.trim()
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("javascript:") || trimmed.startsWith("data:")) {
      return null
    }
    try {
      const resolved = new URL(trimmed, baseUrl)
      if (resolved.protocol === "http:" || resolved.protocol === "https:") {
        return resolved.href
      }
      return null
    } catch (_err) {
      return null
    }
  }

  function isSkippedElement(el) {
    if (!el || el.nodeType !== 1) return false
    if (SKIP_TAGS.has(el.tagName)) return true
    if (el.getAttribute?.("aria-hidden") === "true") return true
    if (el.getAttribute?.("role") === "navigation") return true
    if (el.hidden) return true
    const tag = el.tagName
    if (tag !== "ARTICLE" && tag !== "MAIN" && tag !== "BODY") {
      const hint = `${el.className || ""} ${el.id || ""}`
      if (hint && BOILERPLATE_RE.test(hint) && (el.textContent || "").trim().length < 600) {
        return true
      }
    }
    return false
  }

  function collapseInline(text) {
    return String(text || "").replace(/\s+/g, " ")
  }

  function nodeToMarkdown(node, baseUrl, listDepth = 0) {
    if (!node) return ""
    if (node.nodeType === 3) {
      return collapseInline(node.nodeValue || "")
    }
    if (node.nodeType !== 1) return ""
    if (isSkippedElement(node)) return ""

    const tag = node.tagName
    const childrenMd = () =>
      Array.from(node.childNodes || [])
        .map((c) => nodeToMarkdown(c, baseUrl, listDepth))
        .join("")

    if (/^H[1-6]$/.test(tag)) {
      const level = Number(tag[1])
      const text = childrenMd().trim()
      return text ? `\n\n${"#".repeat(level)} ${text}\n\n` : ""
    }

    if (tag === "BR") return "  \n"
    if (tag === "HR") return "\n\n---\n\n"

    if (tag === "PRE") {
      const codeEl = node.querySelector?.("code") || node
      const langMatch = String(codeEl.className || "").match(/language-([a-z0-9_+-]+)/i)
      const lang = langMatch ? langMatch[1] : ""
      const code = String(codeEl.textContent || "").replace(/\r\n/g, "\n").replace(/\n+$/, "")
      return code ? `\n\n\`\`\`${lang}\n${code}\n\`\`\`\n\n` : ""
    }

    if (tag === "CODE") {
      const text = String(node.textContent || "").replace(/`/g, "\\`").trim()
      return text ? `\`${text}\`` : ""
    }

    if (tag === "STRONG" || tag === "B") {
      const text = childrenMd().trim()
      return text ? `**${text}**` : ""
    }

    if (tag === "EM" || tag === "I") {
      const text = childrenMd().trim()
      return text ? `*${text}*` : ""
    }

    if (tag === "DEL" || tag === "S") {
      const text = childrenMd().trim()
      return text ? `~~${text}~~` : ""
    }

    if (tag === "A") {
      const href = safeAbsoluteUrl(node.getAttribute?.("href"), baseUrl)
      const label = childrenMd().trim()
      if (!label) return ""
      if (!href) return label
      return `[${label.replace(/\[/g, "\\[").replace(/\]/g, "\\]")}](${href})`
    }

    if (tag === "IMG") {
      const src = safeAbsoluteUrl(node.getAttribute?.("src"), baseUrl)
      if (!src) return ""
      const alt = String(node.getAttribute?.("alt") || "").replace(/[\[\]]/g, "").trim()
      return `![${alt}](${src})`
    }

    if (tag === "BLOCKQUOTE") {
      const inner = childrenMd().trim()
      if (!inner) return ""
      const quoted = inner
        .split("\n")
        .map((line) => `> ${line}`)
        .join("\n")
      return `\n\n${quoted}\n\n`
    }

    if (tag === "UL" || tag === "OL") {
      const ordered = tag === "OL"
      const items = Array.from(node.children || []).filter((c) => c.tagName === "LI")
      const lines = items
        .map((li, idx) => {
          const indent = "  ".repeat(listDepth)
          const bullet = ordered ? `${idx + 1}. ` : "- "
          const body = Array.from(li.childNodes || [])
            .map((c) => nodeToMarkdown(c, baseUrl, listDepth + 1))
            .join("")
            .trim()
            .replace(/\n{2,}/g, "\n" + indent + "  ")
          return body ? `${indent}${bullet}${body}` : ""
        })
        .filter(Boolean)
      return lines.length > 0 ? `\n\n${lines.join("\n")}\n\n` : ""
    }

    if (tag === "P" || tag === "SECTION" || tag === "ARTICLE" || tag === "MAIN" || tag === "DIV" || tag === "FIGURE" || tag === "FIGCAPTION") {
      const inner = childrenMd().trim()
      return inner ? `\n\n${inner}\n\n` : ""
    }

    return childrenMd()
  }

  function cleanMarkdown(md) {
    return String(md || "")
      .replace(/\r\n/g, "\n")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim()
      .slice(0, 200_000)
  }

  function scoreElement(el) {
    if (!el || isSkippedElement(el)) return -1
    const paragraphs = el.querySelectorAll ? Array.from(el.querySelectorAll("p")) : []
    let score = 0
    for (const p of paragraphs) {
      const len = (p.textContent || "").trim().length
      if (len >= 40) score += Math.min(len, 600)
    }
    if (el.tagName === "ARTICLE") score += 400
    if (el.tagName === "MAIN" || el.getAttribute?.("role") === "main") score += 250
    return score
  }

  function selectArticleRoot(doc) {
    const candidates = []
    const preferred = doc.querySelectorAll?.("article, main, [role='main'], section, div") || []
    for (const el of preferred) {
      const score = scoreElement(el)
      if (score > 120) candidates.push({ el, score })
    }
    candidates.sort((a, b) => b.score - a.score)
    return candidates[0]?.el || doc.body || doc.documentElement
  }

  function metaContent(doc, selector) {
    const el = doc.querySelector?.(selector)
    const val = el?.getAttribute?.("content") || el?.textContent || ""
    return String(val).trim()
  }

  function extractSelectionMarkdown(doc, baseUrl) {
    const sel = doc.defaultView?.getSelection?.() || (typeof window !== "undefined" ? window.getSelection?.() : null)
    if (!sel || sel.rangeCount === 0 || sel.isCollapsed) return { text: "", markdown: "" }
    const text = String(sel.toString() || "").trim()
    if (!text) return { text: "", markdown: "" }
    try {
      const container = doc.createElement("div")
      for (let i = 0; i < sel.rangeCount; i += 1) {
        container.appendChild(sel.getRangeAt(i).cloneContents())
      }
      const md = cleanMarkdown(nodeToMarkdown(container, baseUrl))
      return { text, markdown: md || text }
    } catch (_err) {
      return { text, markdown: text }
    }
  }

  function extractPageCapture(doc, pageUrl) {
    const url = pageUrl || doc.location?.href || ""
    const ogTitle = metaContent(doc, 'meta[property="og:title"]')
    const title = (ogTitle || doc.title || "").trim() || "Captured page"
    const byline =
      metaContent(doc, 'meta[name="author"]') ||
      metaContent(doc, '[rel="author"]') ||
      ""
    const siteName = metaContent(doc, 'meta[property="og:site_name"]') || ""
    const selection = extractSelectionMarkdown(doc, url)
    const root = selectArticleRoot(doc)
    const articleMarkdown = root ? cleanMarkdown(nodeToMarkdown(root, url)) : ""
    const fallbackText = root
      ? cleanMarkdown(root.innerText || root.textContent || "")
      : ""

    return {
      url,
      title,
      byline,
      siteName,
      selectionText: selection.text,
      selectionMarkdown: selection.markdown,
      articleMarkdown: articleMarkdown || fallbackText,
      pageText: fallbackText
    }
  }

  return {
    extractPageCapture,
    nodeToMarkdown,
    cleanMarkdown,
    safeAbsoluteUrl
  }
})()
