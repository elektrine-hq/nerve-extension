import assert from "node:assert/strict"
import test from "node:test"
import { engramSourceAttrs, prepareEncryptedEngramSource } from "./engram_capture.js"
import { decryptValue } from "./crypto.js"
import {
  deriveEngramKey,
  deriveSomaKey,
  ENGRAM_SOURCE_AAD,
  encryptEngramFileUpload,
  SOMA_META_AAD
} from "./vault.js"

test("engramSourceAttrs formats plaintext selection and page captures when called directly", () => {
  const selection = engramSourceAttrs({
    title: "Page Title",
    url: "https://example.com/doc",
    selectionText: "Important quote"
  })

  assert.equal(selection.source_type, "text")
  assert.equal(selection.title, "Selection from Page Title")
  assert.equal(selection.content, "Important quote")
  assert.equal(selection.url, "https://example.com/doc")

  const page = engramSourceAttrs({
    title: "Page Title",
    url: "https://example.com/doc",
    selectionText: ""
  })

  assert.equal(page.source_type, "url")
  assert.equal(page.title, "Page Title")
  assert.equal(page.content, undefined)
})

test("prepareEncryptedEngramSource seals captured article with elektrine-engram-source AAD matching engram_vault.js", async () => {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const capture = {
    title: "Zero-Knowledge Proofs in Practice",
    url: "https://research.org/zk-practice.html",
    selectionText: "# ZK Practice\n\nDiscussion on recursive SNARKs and [[Lattice Crypto]]."
  }

  const encryptedSource = await prepareEncryptedEngramSource(capture, mdk)

  assert.equal(encryptedSource.encrypted, true)
  assert.equal(encryptedSource.title, "Encrypted note")
  assert.equal(encryptedSource.url, null)
  assert.equal(encryptedSource.content, null)
  assert.deepEqual(encryptedSource.tags, [])
  assert.deepEqual(encryptedSource.metadata, {})
  assert.equal(encryptedSource.encrypted_content.version, 3)
  assert.equal(encryptedSource.encrypted_content.algorithm, "AES-GCM")
  assert.equal(encryptedSource.encrypted_content.label, "engram")
  assert.equal(typeof encryptedSource.encrypted_content.ciphertext, "string")

  // Decrypt using exact web engram_vault.js AAD ({ purpose: "elektrine-engram-source" })
  const engramKey = await deriveEngramKey(mdk)
  const decryptedJson = await decryptValue(
    encryptedSource.encrypted_content,
    engramKey,
    ENGRAM_SOURCE_AAD
  )
  const recovered = JSON.parse(decryptedJson)

  assert.equal(recovered.v, 1)
  assert.equal(recovered.title, "Selection from Zero-Knowledge Proofs in Practice")
  assert.equal(recovered.url, "https://research.org/zk-practice.html")
  assert.equal(recovered.body.includes("Discussion on recursive SNARKs and [[Lattice Crypto]]."), true)
  assert.equal(recovered.content.includes("Discussion on recursive SNARKs and [[Lattice Crypto]]."), true)
})

test("prepareEncryptedEngramSource seals extracted readable pageText when capturing a page without selected text", async () => {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const encryptedPage = await prepareEncryptedEngramSource(
    {
      title: "Monarch Threat Model",
      url: "https://docs.example/monarch",
      selectionText: "",
      pageText: "Readable body paragraphs extracted from the page DOM."
    },
    mdk
  )

  const engramKey = await deriveEngramKey(mdk)
  const recovered = JSON.parse(
    await decryptValue(encryptedPage.encrypted_content, engramKey, ENGRAM_SOURCE_AAD)
  )

  assert.equal(recovered.title, "Monarch Threat Model")
  assert.equal(recovered.url, "https://docs.example/monarch")
  assert.equal(recovered.body, "Readable body paragraphs extracted from the page DOM.")
  assert.equal(recovered.content, "Readable body paragraphs extracted from the page DOM.")
})

test("prepareEncryptedEngramSource refuses missing vault key and never falls back to plaintext", async () => {
  const capture = {
    title: "Secret Internal Wiki",
    url: "https://internal.example/secret",
    selectionText: "Confidential roadmap"
  }

  await assert.rejects(
    prepareEncryptedEngramSource(capture, null),
    /Unlock Nerve before capturing to Engram/
  )
  await assert.rejects(
    prepareEncryptedEngramSource(capture, ""),
    /Unlock Nerve before capturing to Engram/
  )
})

test("encryptEngramFileUpload produces a zero-knowledge EKENGR01 + EKSOMA01 container", async () => {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const fileBytes = new TextEncoder().encode("# Private Research Notes\nTop secret body")

  const { bytes, transportName, payload } = await encryptEngramFileUpload(mdk, fileBytes, {
    filename: "research.md",
    contentType: "text/markdown",
    url: "https://research.example/research.md",
    tags: ["capture", "browser-extension"]
  })

  assert.match(transportName, /^enc-[0-9a-f-]+\.bin$/)
  assert.equal(new TextDecoder().decode(bytes.slice(0, 8)), "EKENGR01")

  // Ensure plaintext filename and content do not appear in raw upload bytes
  const rawAscii = new TextDecoder().decode(bytes)
  assert.equal(rawAscii.includes("research.md"), false)
  assert.equal(rawAscii.includes("Top secret body"), false)

  const headerLen = new DataView(bytes.buffer, bytes.byteOffset + 8, 4).getUint32(0, false)
  const headerObj = JSON.parse(new TextDecoder().decode(bytes.slice(12, 12 + headerLen)))
  assert.deepEqual(headerObj.payload, payload)

  const somaBlob = bytes.slice(12 + headerLen)
  assert.equal(new TextDecoder().decode(somaBlob.slice(0, 8)), "EKSOMA01")
  const somaMetaLen = new DataView(somaBlob.buffer, somaBlob.byteOffset + 8, 4).getUint32(0, false)
  const somaMeta = JSON.parse(new TextDecoder().decode(somaBlob.slice(12, 12 + somaMetaLen)))

  const somaKey = await deriveSomaKey(mdk)
  const openedSomaMeta = JSON.parse(await decryptValue(somaMeta, somaKey, SOMA_META_AAD))
  assert.equal(openedSomaMeta.filename, "research.md")
  assert.equal(openedSomaMeta.content_type, "text/markdown")

  const engramKey = await deriveEngramKey(mdk)
  const openedNote = JSON.parse(await decryptValue(payload, engramKey, ENGRAM_SOURCE_AAD))
  assert.equal(openedNote.title, "research.md")
  assert.equal(openedNote.url, "https://research.example/research.md")
})

test("prepareEncryptedEngramSource binds client-generated rid and distinct field AADs for content vs title", async () => {
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const engramKey = await deriveEngramKey(mdk)
  const source = await prepareEncryptedEngramSource(
    {
      title: "Separate AAD Title",
      url: "https://example.org/note",
      selectionText: "Body secret content"
    },
    mdk,
    { userId: 777 }
  )

  assert.equal(typeof source.rid, "string")
  assert.ok(source.rid.length >= 16)
  assert.equal(source.encrypted_content.aad_bound, true)
  assert.equal(source.encrypted_title.aad_bound, true)
  assert.equal(source.encrypted_content.rid, source.rid)
  assert.equal(source.encrypted_title.rid, source.rid)

  const contentAad = { field: "content", purpose: "engram", rid: source.rid, uid: 777, v: 3 }
  const titleAad = { field: "title", purpose: "engram", rid: source.rid, uid: 777, v: 3 }

  const openedContent = JSON.parse(await decryptValue(source.encrypted_content, engramKey, contentAad))
  const openedTitle = JSON.parse(await decryptValue(source.encrypted_title, engramKey, titleAad))
  assert.equal(openedContent.body, "Body secret content")
  assert.equal(openedTitle.title, "Selection from Separate AAD Title")

  // Cross-field and wrong-rid decryption MUST fail
  await assert.rejects(decryptValue(source.encrypted_title, engramKey, contentAad))
  await assert.rejects(decryptValue(source.encrypted_content, engramKey, titleAad))
  await assert.rejects(
    decryptValue(source.encrypted_content, engramKey, { ...contentAad, rid: "different-rid" })
  )
})
