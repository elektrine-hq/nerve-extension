import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"
import { prepareEncryptedEngramSource } from "../lib/engram_capture.js"
import { deriveEngramKey } from "../lib/vault.js"
import { decryptValue } from "../lib/crypto.js"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const scriptSrc = fs.readFileSync(path.join(__dirname, "readability_md.js"), "utf8")

function loadReadability() {
  const sandbox = { URL, globalThis: {} }
  sandbox.globalThis = sandbox
  vm.runInNewContext(scriptSrc, sandbox)
  return sandbox.nerveContent.readabilityMd
}

function el(tag, attrs = {}, children = []) {
  const normalized = children.map((c) =>
    typeof c === "string" ? { nodeType: 3, nodeValue: c } : c
  )
  const node = {
    nodeType: 1,
    tagName: tag.toUpperCase(),
    className: attrs.class || "",
    id: attrs.id || "",
    hidden: Boolean(attrs.hidden),
    childNodes: normalized,
    children: normalized.filter((c) => c.nodeType === 1),
    getAttribute: (name) => attrs[name] ?? null,
    get textContent() {
      return normalized.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("")
    },
    querySelector: (sel) => {
      if (sel === "code") return normalized.find((c) => c.tagName === "CODE") || null
      return null
    }
  }
  return node
}

test("readability_md strips boilerplate and converts article DOM to safe Markdown", () => {
  const r = loadReadability()
  const article = el("article", {}, [
    el("nav", {}, ["Menu link"]),
    el("script", {}, ["alert(1)"]),
    el("h1", {}, ["Zero-Knowledge Notes"]),
    el("p", {}, [
      "Read ",
      el("a", { href: "/docs/crypto" }, ["the guide"]),
      " and ignore ",
      el("a", { href: "javascript:alert(1)" }, ["evil link"]),
      "."
    ]),
    el("ul", {}, [
      el("li", {}, ["Item ", el("strong", {}, ["one"])]),
      el("li", {}, ["Item ", el("em", {}, ["two"])])
    ]),
    el("pre", {}, [el("code", { class: "language-rust" }, ["fn main() {}"])]),
    el("footer", {}, ["Copyright footer"])
  ])

  const md = r.cleanMarkdown(r.nodeToMarkdown(article, "https://elektrine.com/blog/post"))
  assert.ok(md.includes("# Zero-Knowledge Notes"))
  assert.ok(md.includes("[the guide](https://elektrine.com/docs/crypto)"))
  assert.ok(!md.includes("javascript:"))
  assert.ok(!md.includes("alert(1)"))
  assert.ok(!md.includes("Menu link"))
  assert.ok(!md.includes("Copyright footer"))
  assert.ok(md.includes("- Item **one**"))
  assert.ok(md.includes("- Item *two*"))
  assert.ok(md.includes("```rust\nfn main() {}\n```"))
})

test("prepareEncryptedEngramSource seals articleMarkdown with both encrypted_content and encrypted_title", async () => {
  const mdk = new Uint8Array(32).fill(0x2a)
  const engramKey = await deriveEngramKey(mdk)
  const result = await prepareEncryptedEngramSource(
    {
      mode: "article",
      url: "https://elektrine.com/blog/post",
      title: "Zero-Knowledge Notes",
      byline: "Alice",
      articleMarkdown: "A clean markdown paragraph.",
      tags: "research, crypto",
      project_id: 42
    },
    engramKey
  )

  assert.equal(result.encrypted, true)
  assert.equal(result.title, "Encrypted note")
  assert.equal(result.project_id, 42)
  assert.ok(result.encrypted_content?.ciphertext)
  assert.ok(result.encrypted_title?.ciphertext)

  const decContent = JSON.parse(
    await decryptValue(result.encrypted_content, engramKey, {
      purpose: "elektrine-engram-source"
    })
  )
  assert.equal(decContent.title, "Zero-Knowledge Notes")
  assert.ok(decContent.body.includes("> Source: https://elektrine.com/blog/post"))
  assert.ok(decContent.body.includes("> Author: Alice"))
  assert.ok(decContent.body.includes("A clean markdown paragraph."))
  assert.ok(decContent.tags.includes("research"))
  assert.ok(decContent.tags.includes("crypto"))

  const decTitle = JSON.parse(
    await decryptValue(result.encrypted_title, engramKey, {
      purpose: "elektrine-engram-source"
    })
  )
  assert.equal(decTitle.title, "Zero-Knowledge Notes")
})
