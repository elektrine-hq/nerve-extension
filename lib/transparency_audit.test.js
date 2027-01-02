import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import nodeCrypto from "node:crypto"
import { execFileSync } from "node:child_process"
import { fileURLToPath } from "node:url"

import { expectedReportData, parseSignedCanaryValidity, runNerveTransparencyAudit } from "./transparency_audit.js"
import { bytesToBase64 } from "./crypto.js"
import { keygen as mlDsaKeygen, sign as mlDsaSign } from "./ml_dsa65.js"
import { ed25519 } from "./vendor/noble-curves/ed25519.js"
import {
  CONTINUITY_MANIFEST_VERSION,
  canonicalContinuityPayload
} from "./continuity.js"
import {
  FRONTEND_MANIFEST_KT_ADDRESS,
  KIND_MANIFEST,
  canonicalManifestJson
} from "./code_verify.js"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, "../../..")

function readRepoBytes(relPath) {
  return new Uint8Array(fs.readFileSync(path.join(repoRoot, relPath)))
}

function mockResp(body, status = 200) {
  const bytes = body instanceof Uint8Array ? body : new TextEncoder().encode(String(body))
  return {
    ok: status >= 200 && status < 300,
    status,
    async arrayBuffer() {
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
    }
  }
}

test("runNerveTransparencyAudit verifies real bundled ML-DSA-65 canary key, signing ledger, UKI pins, and rejects tampering", async () => {
  const canaryPq = readRepoBytes("apps/elektrine_web/priv/canary/canary-public-key.mldsa65.pem")
  const keys = readRepoBytes("apps/elektrine/priv/security/signing_keys.json")
  const keysAsc = readRepoBytes("apps/elektrine/priv/security/signing_keys.json.asc")
  const keysPq = readRepoBytes("apps/elektrine/priv/security/signing_keys.json.mldsa65.sig")
  const pins = readRepoBytes("apps/elektrine/priv/security/uki_measurements.json")
  const pinsAsc = readRepoBytes("apps/elektrine/priv/security/uki_measurements.json.asc")
  const pinsPq = readRepoBytes("apps/elektrine/priv/security/uki_measurements.json.mldsa65.sig")

  const makeFetch = (overrides = {}) => async (url) => {
    const p = new URL(url).pathname + new URL(url).search
    if (p in overrides) return overrides[p]
    const map = {
      "/canary-key.mldsa65.pem": mockResp(canaryPq),
      "/api/transparency/keys": mockResp(keys),
      "/api/transparency/keys.asc": mockResp(keysAsc),
      "/api/transparency/keys.mldsa65.sig": mockResp(keysPq),
      "/api/attestations/uki-pins": mockResp(pins),
      "/api/attestations/uki-pins.asc": mockResp(pinsAsc),
      "/api/attestations/uki-pins.mldsa65.sig": mockResp(pinsPq),
      "/api/attestations/log?limit=25&include_reports=1": mockResp(JSON.stringify({ entries: [] })),
      "/health/monarch": mockResp(JSON.stringify({ status: "unsealed", quorum_met: true, unsealed_nodes: 3, total_nodes: 3, sev_snp_nodes: 3 })),
      "/elektrined/SHA256SUMS": mockResp("not found", 404)
    }
    return map[p] || mockResp("not found", 404)
  }

  const res = await runNerveTransparencyAudit("https://elektrine.com", { fetchImpl: makeFetch() })
  const byId = new Map(res.checks.map((c) => [c.id, c]))
  assert.equal(byId.get("canary-pq-key").status, "pass")
  assert.equal(byId.get("signing-keys").status, "pass")
  assert.equal(byId.get("uki-pins").status, "pass")
  assert.equal(byId.get("monarch").status, "pass")

  // Tamper UKI signature -> must fail closed
  const badSig = new Uint8Array(pinsPq)
  badSig[0] ^= 0xff
  const badRes = await runNerveTransparencyAudit("https://elektrine.com", {
    fetchImpl: makeFetch({ "/api/attestations/uki-pins.mldsa65.sig": mockResp(badSig) })
  })
  const badById = new Map(badRes.checks.map((c) => [c.id, c]))
  assert.equal(badById.get("uki-pins").status, "fail")
  // Empty SEV-SNP fleet entries and HTTP 404 continuity manifest must fail closed
  assert.equal(byId.get("sev-snp").status, "fail")
  assert.equal(byId.get("continuity").status, "fail")
})

async function sha256Bytes(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0)
  const buf = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    buf.set(p, off)
    off += p.length
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf))
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

async function buildSingleLeafKt(ktKp, address, manifestShaHex, timestampMs = 1_700_000_000_000) {
  const enc = new TextEncoder()
  const addrHash = await sha256Bytes(enc.encode(`elektrine-kt:${address.trim().toLowerCase()}`))
  const fpBytes = new Uint8Array(32)
  for (let i = 0; i < 32; i += 1) {
    fpBytes[i] = Number.parseInt(manifestShaHex.slice(i * 2, i * 2 + 2), 16)
  }
  const leaf = new Uint8Array(1 + 32 + 1 + 1 + 32 + 8)
  leaf[0] = 1
  leaf.set(addrHash, 1)
  leaf[33] = KIND_MANIFEST
  leaf[34] = 32
  leaf.set(fpBytes, 35)
  new DataView(leaf.buffer).setBigUint64(67, BigInt(timestampMs), false)

  const root = await sha256Bytes(new Uint8Array([0]), leaf)
  const label = enc.encode("elektrine-kt-head-v1")
  const headMsg = new Uint8Array(label.length + 8 + 32 + 8)
  headMsg.set(label, 0)
  new DataView(headMsg.buffer).setBigUint64(label.length, 1n, false)
  headMsg.set(root, label.length + 8)
  new DataView(headMsg.buffer).setBigUint64(label.length + 8 + 32, BigInt(timestampMs), false)
  const headSig = ed25519.sign(headMsg, ktKp.secretKey)

  return {
    head: {
      size: 1,
      root: bytesToBase64(root),
      timestamp: timestampMs,
      public_key: bytesToBase64(ktKp.publicKey),
      signature: bytesToBase64(headSig)
    },
    proof: {
      leaf: bytesToBase64(leaf),
      position: 0,
      size: 1,
      path: []
    }
  }
}

function makeContinuityManifest(seq, edKp, pqKp = null, overrides = {}) {
  const base = {
    version: CONTINUITY_MANIFEST_VERSION,
    sequence: seq,
    issued_at: "2026-12-01T00:00:00Z",
    expires_at: "2027-01-15T00:00:00Z",
    primary_domain: "elektrine.com",
    backup_domains: ["elektrine.org"],
    onion_hosts: [],
    i2p_hosts: [],
    pinned_edge_ips: [],
    dnssec_ds_pins: [],
    mirrors: { github: "https://github.com/elektrine-hq", ipfs: null, nostr: null },
    ...overrides
  }
  const payload = canonicalContinuityPayload(base)
  const signed = {
    ...base,
    signed_by: bytesToBase64(edKp.publicKey),
    ed25519_sig: bytesToBase64(ed25519.sign(payload, edKp.secretKey))
  }
  if (pqKp) {
    signed.pq_signed_by = bytesToBase64(pqKp.publicKey)
    signed.mldsa65_sig = bytesToBase64(mlDsaSign(payload, pqKp.secretKey))
  }
  return signed
}

test("runNerveTransparencyAudit enforces signed canary freshness, mandatory PQ release sigs, KT inclusion, continuity rollback/expiry, and SEV-SNP fleet checks", async () => {
  const enc = new TextEncoder()
  const releaseEd = ed25519.keygen()
  const releasePq = mlDsaKeygen()
  const canaryPq = mlDsaKeygen()
  const ktKp = ed25519.keygen()

  const canaryPubPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(canaryPq.publicKey)}\n-----END PUBLIC KEY-----\n`
  const canaryPubSha256 = bytesToHex(await sha256Bytes(canaryPq.publicKey))

  const nowMs = Date.parse("2026-12-20T12:00:00Z")

  // 1) Warrant canary parsed directly from signed /canary/current.md (ignores unsigned /api/transparency/canaries)
  const freshCanaryMd = "# Elektrine Transparency Canary\n\nPublished: 2026-12-03\nValid until: 2027-01-03\n"
  const freshCanarySig = mlDsaSign(enc.encode(freshCanaryMd), canaryPq.secretKey)

  const expiredCanaryMd = "# Elektrine Transparency Canary\n\nPublished: 2026-10-01\nValid until: 2026-11-01\n"
  const expiredCanarySig = mlDsaSign(enc.encode(expiredCanaryMd), canaryPq.secretKey)

  assert.equal(parseSignedCanaryValidity(freshCanaryMd, nowMs).valid, true)
  assert.equal(parseSignedCanaryValidity(expiredCanaryMd, nowMs).valid, false)

  // 2) Signed build manifest + KT inclusion
  const manifestObj = {
    format: "elektrine-frontend-manifest-v1",
    algorithm: "sha384",
    assets: { "/assets/app.js": "sha384-APP" }
  }
  const canonicalStr = canonicalManifestJson(manifestObj)
  const manifestSha = bytesToHex(await sha256Bytes(enc.encode(canonicalStr)))
  const buildEdSig = bytesToBase64(ed25519.sign(enc.encode(canonicalStr), releaseEd.secretKey))
  const buildPqSig = bytesToBase64(mlDsaSign(enc.encode(canonicalStr), releasePq.secretKey))
  const ktData = await buildSingleLeafKt(ktKp, FRONTEND_MANIFEST_KT_ADDRESS, manifestSha)

  const validBuild = {
    ...manifestObj,
    manifest_sha256: manifestSha,
    signed: {
      manifest: canonicalStr,
      signature: buildEdSig,
      pq_signature: buildPqSig
    },
    kt: {
      address: FRONTEND_MANIFEST_KT_ADDRESS,
      fingerprint: `manifest:${manifestSha}`,
      proof: ktData.proof
    }
  }

  // 3) elektrined SHA256SUMS + Ed25519 + ML-DSA-65
  const sumsText = "deadbeef  elektrined-linux-amd64\n"
  const sumsMsg = new Uint8Array(enc.encode("elektrine-release-sums-v1\n").length + enc.encode(sumsText).length)
  sumsMsg.set(enc.encode("elektrine-release-sums-v1\n"), 0)
  sumsMsg.set(enc.encode(sumsText), enc.encode("elektrine-release-sums-v1\n").length)
  const sumsEdSig = bytesToBase64(ed25519.sign(sumsMsg, releaseEd.secretKey))
  const sumsPqSig = mlDsaSign(sumsMsg, releasePq.secretKey)

  // 4) Continuity manifest seq 5 (hybrid Ed25519 + ML-DSA-65)
  const contSeq5 = makeContinuityManifest(5, releaseEd, releasePq)
  const continuityMap = new Map()
  const continuityStore = {
    get: async (k) => continuityMap.get(k) || null,
    set: async (k, v) => continuityMap.set(k, structuredClone(v))
  }

  const baseAuditOpts = {
    nowMs,
    continuityStore,
    releaseEdKeys: [bytesToBase64(releaseEd.publicKey)],
    releasePqKeys: [bytesToBase64(releasePq.publicKey)],
    ktLogPublicKey: bytesToBase64(ktKp.publicKey),
    canaryPqPubKeySha256: canaryPubSha256
  }

  const makeFetch = (overrides = {}) => async (url) => {
    const u = new URL(url)
    const p = u.pathname + u.search
    if (p in overrides) return overrides[p]
    if (u.pathname in overrides) return overrides[u.pathname]
    const map = {
      "/canary-key.mldsa65.pem": mockResp(canaryPubPem),
      "/canary/current.md": mockResp(freshCanaryMd),
      "/canary/current.md.mldsa65.sig": mockResp(freshCanarySig),
      "/api/transparency/canaries": mockResp(
        JSON.stringify({ current: { status: "active", valid_until: "2099-01-01", sha256: "0".repeat(64) } })
      ),
      "/api/kt/head": mockResp(JSON.stringify(ktData.head)),
      "/.well-known/elektrine-build.json": mockResp(JSON.stringify(validBuild)),
      "/.well-known/elektrine-continuity.json": mockResp(JSON.stringify(contSeq5)),
      "/elektrined/SHA256SUMS": mockResp(sumsText),
      "/elektrined/SHA256SUMS.sig": mockResp(sumsEdSig),
      "/elektrined/SHA256SUMS.mldsa65.sig": mockResp(sumsPqSig),
      "/api/attestations/log?limit=25&include_reports=1": mockResp(JSON.stringify({ entries: [] }))
    }
    return map[p] || mockResp("not found", 404)
  }

  // Baseline valid run: canary, kt-head, build-manifest, continuity, elektrined-sums ALL pass!
  const good = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch()
  })
  const goodById = new Map(good.checks.map((c) => [c.id, c]))
  assert.equal(goodById.get("canary").status, "pass")
  assert.equal(goodById.get("kt-head").status, "pass")
  assert.equal(goodById.get("build-manifest").status, "pass")
  assert.equal(goodById.get("continuity").status, "pass")
  assert.equal(goodById.get("elektrined-sums").status, "pass")
  // Empty fleet entries MUST fail
  assert.equal(goodById.get("sev-snp").status, "fail")

  // Bypass test A: Expired signed canary MUST fail even when unsigned /api/transparency/canaries lies with 2099-01-01
  const expiredRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({
      "/canary/current.md": mockResp(expiredCanaryMd),
      "/canary/current.md.mldsa65.sig": mockResp(expiredCanarySig)
    })
  })
  assert.equal(new Map(expiredRes.checks.map((c) => [c.id, c])).get("canary").status, "fail")

  // Bypass test B: Stripping pq_signature from build manifest MUST fail when releasePqKeys are pinned
  const noPqBuild = {
    ...validBuild,
    signed: { manifest: canonicalStr, signature: buildEdSig }
  }
  const noPqBuildRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/.well-known/elektrine-build.json": mockResp(JSON.stringify(noPqBuild)) })
  })
  assert.equal(new Map(noPqBuildRes.checks.map((c) => [c.id, c])).get("build-manifest").status, "fail")

  // Bypass test C: Build manifest missing KT inclusion proof MUST fail
  const noKtBuild = { ...validBuild, kt: { address: FRONTEND_MANIFEST_KT_ADDRESS, fingerprint: `manifest:${manifestSha}` } }
  const noKtBuildRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/.well-known/elektrine-build.json": mockResp(JSON.stringify(noKtBuild)) })
  })
  assert.equal(new Map(noKtBuildRes.checks.map((c) => [c.id, c])).get("build-manifest").status, "fail")

  // Bypass test D: Stripping SHA256SUMS.mldsa65.sig via HTTP 404 MUST fail when releasePqKeys are pinned
  const noPqSumsRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/elektrined/SHA256SUMS.mldsa65.sig": mockResp("not found", 404) })
  })
  assert.equal(new Map(noPqSumsRes.checks.map((c) => [c.id, c])).get("elektrined-sums").status, "fail")

  // Bypass test E: Continuity manifest sequence rollback (seq 4 < pinned 5), stripped PQ, missing expires_at, and 404 MUST ALL fail
  const contRollback = makeContinuityManifest(4, releaseEd, releasePq)
  const rollbackRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/.well-known/elektrine-continuity.json": mockResp(JSON.stringify(contRollback)) })
  })
  assert.equal(new Map(rollbackRes.checks.map((c) => [c.id, c])).get("continuity").status, "fail")

  const contNoPq = makeContinuityManifest(6, releaseEd, null)
  const noPqContRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/.well-known/elektrine-continuity.json": mockResp(JSON.stringify(contNoPq)) })
  })
  assert.equal(new Map(noPqContRes.checks.map((c) => [c.id, c])).get("continuity").status, "fail")

  const contNoExp = makeContinuityManifest(6, releaseEd, releasePq, { expires_at: undefined })
  delete contNoExp.expires_at
  const noExpContRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/.well-known/elektrine-continuity.json": mockResp(JSON.stringify(contNoExp)) })
  })
  assert.equal(new Map(noExpContRes.checks.map((c) => [c.id, c])).get("continuity").status, "fail")

  const cont404Res = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({ "/.well-known/elektrine-continuity.json": mockResp("not found", 404) })
  })
  assert.equal(new Map(cont404Res.checks.map((c) => [c.id, c])).get("continuity").status, "fail")

  // Bypass test F: Unpinned head.public_key on non-official origin MUST NEVER be auto-trusted as continuity signer
  const rogueKt = ed25519.keygen()
  const rogueKtData = await buildSingleLeafKt(rogueKt, FRONTEND_MANIFEST_KT_ADDRESS, manifestSha)
  const rogueCont = makeContinuityManifest(1, rogueKt, releasePq)
  const rogueRes = await runNerveTransparencyAudit("https://selfhosted.example", {
    nowMs,
    continuityStore: { get: async () => null, set: async () => {} },
    fetchImpl: makeFetch({
      "/api/kt/head": mockResp(JSON.stringify(rogueKtData.head)),
      "/.well-known/elektrine-continuity.json": mockResp(JSON.stringify(rogueCont))
    })
  })
  const rogueById = new Map(rogueRes.checks.map((c) => [c.id, c]))
  assert.equal(rogueById.get("kt-head").status, "fail")
  assert.equal(rogueById.get("continuity").status, "fail")

  // Bypass test G: Fleet with only amd_sev_snp: false entries MUST still fail overall sev-snp check
  const unattestedFleetRes = await runNerveTransparencyAudit("https://elektrine.com", {
    ...baseAuditOpts,
    fetchImpl: makeFetch({
      "/api/attestations/log?limit=25&include_reports=1": mockResp(
        JSON.stringify({
          entries: [
            { kind: "edge_node", subject: "edge-1.nodes.elektrine.com", amd_sev_snp: false, sev_snp_report: null }
          ]
        })
      )
    })
  })
  assert.equal(new Map(unattestedFleetRes.checks.map((c) => [c.id, c])).get("sev-snp").status, "fail")
})

test("H10: Nerve transparency_audit rejects v1 REPORT_DATA downgrade on live fleet roles and restricts UKI pin exemption strictly to dedicated_node (warn)", async () => {
  // 1. Live fleet roles reject sev_snp_report_data_version === 1 / "v1"
  for (const kind of ["mta_relay", "mta_outbound_relay", "edge_node", "maid_node", "kt_witness", "monarch_oracle"]) {
    for (const ver of [1, "1", "v1"]) {
      const cands = await expectedReportData({
        kind,
        subject: "mx1.elektrine.com",
        public_key: "ed25519Pub",
        boot_id: "boot-1",
        attestation_pubkey: "ap",
        binary_sha256: "a".repeat(64),
        seal_key_sha256: "b".repeat(64),
        tls_spki_sha256: "c".repeat(64),
        sev_snp_report_data_version: ver,
        manifest_json: JSON.stringify({ role: "primary", site_name: "edge-1" })
      })
      assert.deepEqual(cands, [], `expected empty REPORT_DATA for v1 downgrade on ${kind}`)
    }
  }

  // 2. End-to-end synthetic SEV-SNP check:
  //    - Fleet mta_relay on *.nodes.elektrine.com with unpinned measurement MUST FAIL ("fail")
  //    - dedicated_node with unpinned measurement MUST downgrade to "warn" (never "pass")
  const openssl = (args) => execFileSync("openssl", args, { stdio: ["ignore", "pipe", "pipe"] })
  const derIntHex = (val) => (val < 128 ? "0201" + val.toString(16).padStart(2, "0").toUpperCase() : "020200" + val.toString(16).padStart(2, "0").toUpperCase())
  const derEcdsaToSevLe72 = (derSig) => {
    let pos = 0
    assert.equal(derSig[pos++], 0x30)
    if (derSig[pos] & 0x80) pos += 1 + (derSig[pos] & 0x7f)
    else pos += 1
    const parts = []
    for (let i = 0; i < 2; i += 1) {
      assert.equal(derSig[pos++], 0x02)
      const len = derSig[pos++]
      let v = derSig.subarray(pos, pos + len)
      pos += len
      while (v.length > 48 && v[0] === 0) v = v.subarray(1)
      const be48 = Buffer.alloc(48)
      v.copy(be48, 48 - v.length)
      const le72 = Buffer.alloc(72)
      for (let j = 0; j < 48; j += 1) le72[j] = be48[47 - j]
      parts.push(le72)
    }
    return parts
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nerve-h10-test-"))
  let ca
  try {
    const chipId = nodeCrypto.randomBytes(64)
    const measurement = nodeCrypto.randomBytes(48)
    const blSpl = 4, teeSpl = 0, snpSpl = 29, ucodeSpl = 222
    const arkKey = path.join(dir, "ark.key")
    const askKey = path.join(dir, "ask.key")
    const vcekKey = path.join(dir, "vcek.key")
    const arkCrt = path.join(dir, "ark.pem")
    const askCsr = path.join(dir, "ask.csr")
    const askCrt = path.join(dir, "ask.pem")
    const vcekCsr = path.join(dir, "vcek.csr")
    const vcekDerPath = path.join(dir, "vcek.der")
    const arkDerPath = path.join(dir, "ark.der")
    const askDerPath = path.join(dir, "ask.der")
    const caExt = path.join(dir, "ca.ext")
    const vcekExt = path.join(dir, "vcek.ext")
    fs.writeFileSync(caExt, "basicConstraints = critical, CA:true\nkeyUsage = critical, keyCertSign, cRLSign\n")
    fs.writeFileSync(
      vcekExt,
      [
        "basicConstraints = critical, CA:false",
        "keyUsage = critical, digitalSignature",
        "1.3.6.1.4.1.3704.1.2 = DER:16084d696c616e2d4230",
        `1.3.6.1.4.1.3704.1.3.1 = DER:${derIntHex(blSpl)}`,
        `1.3.6.1.4.1.3704.1.3.2 = DER:${derIntHex(teeSpl)}`,
        `1.3.6.1.4.1.3704.1.3.3 = DER:${derIntHex(snpSpl)}`,
        `1.3.6.1.4.1.3704.1.3.8 = DER:${derIntHex(ucodeSpl)}`,
        `1.3.6.1.4.1.3704.1.4 = DER:${chipId.toString("hex").toUpperCase()}`
      ].join("\n") + "\n"
    )
    openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", arkKey])
    openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", askKey])
    openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", vcekKey])
    openssl([
      "req", "-new", "-x509", "-sha384", "-days", "30",
      "-key", arkKey, "-subj", "/O=Test AMD/CN=ARK-Milan",
      "-addext", "basicConstraints=critical,CA:true",
      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
      "-out", arkCrt
    ])
    openssl(["req", "-new", "-sha384", "-key", askKey, "-subj", "/O=Test AMD/CN=SEV-Milan", "-out", askCsr])
    openssl([
      "x509", "-req", "-sha384", "-days", "30",
      "-in", askCsr, "-CA", arkCrt, "-CAkey", arkKey, "-CAcreateserial",
      "-extfile", caExt, "-out", askCrt
    ])
    openssl(["req", "-new", "-sha384", "-key", vcekKey, "-subj", "/O=Test AMD/CN=SEV-VCEK", "-out", vcekCsr])
    openssl([
      "x509", "-req", "-sha384", "-days", "30",
      "-in", vcekCsr, "-CA", askCrt, "-CAkey", askKey, "-CAcreateserial",
      "-extfile", vcekExt, "-outform", "DER", "-out", vcekDerPath
    ])
    openssl(["x509", "-in", arkCrt, "-outform", "DER", "-out", arkDerPath])
    openssl(["x509", "-in", askCrt, "-outform", "DER", "-out", askDerPath])
    const arkDer = fs.readFileSync(arkDerPath)
    const askDer = fs.readFileSync(askDerPath)
    const vcekDer = fs.readFileSync(vcekDerPath)
    const vcekPem = fs.readFileSync(vcekKey, "utf8")
    const arkFp = nodeCrypto.createHash("sha256").update(arkDer).digest("hex")
    ca = {
      arkFp,
      measurementHex: measurement.toString("hex"),
      certBundle: {
        generation: "Milan",
        ark_der_b64: arkDer.toString("base64"),
        ask_der_b64: askDer.toString("base64"),
        vcek_der_b64: vcekDer.toString("base64")
      },
      signReport(rdBytes) {
        const raw = Buffer.alloc(1184)
        raw.writeUInt32LE(5, 0)
        raw.writeBigUInt64LE(0n, 8)
        raw.writeUInt32LE(0, 48)
        raw.writeUInt32LE(1, 52)
        raw.writeUInt32LE(0, 72)
        Buffer.from(rdBytes).copy(raw, 80)
        measurement.copy(raw, 144)
        raw[0x180] = blSpl
        raw[0x181] = teeSpl
        raw[0x186] = snpSpl
        raw[0x187] = ucodeSpl
        chipId.copy(raw, 0x1a0)
        const derSig = nodeCrypto.sign("sha384", raw.subarray(0, 672), vcekPem)
        const [rLe, sLe] = derEcdsaToSevLe72(derSig)
        rLe.copy(raw, 672)
        sLe.copy(raw, 744)
        return raw.toString("base64")
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }

  const ktKp = ed25519.keygen()
  const canaryPq = mlDsaKeygen()
  const canaryPubPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(canaryPq.publicKey)}\n-----END PUBLIC KEY-----\n`
  const canaryPubSha256 = bytesToHex(await sha256Bytes(canaryPq.publicKey))
  const enc = new TextEncoder()

  // Signed UKI pins containing a DIFFERENT measurement (so our synthetic measurement is unpinned)
  const pinsJson = JSON.stringify({
    measurements: [{ profile: "mx", measurement: "11".repeat(48) }]
  })
  const pinsPqSig = mlDsaSign(enc.encode(pinsJson), canaryPq.secretKey)

  const roleMask = "abcdef0123456789".repeat(4)
  const mtaOnDedHost = {
    kind: "mta_relay",
    subject: "deadbeef1111.nodes.elektrine.com",
    public_key: "pub-mta-1",
    boot_id: "boot-mta-1",
    kt_address: "_mta-h10-ext@attestation.elektrine.com",
    kt_position: 0,
    amd_sev_snp: true,
    manifest_json: JSON.stringify({
      hostname: "deadbeef1111.nodes.elektrine.com",
      public_key: "pub-mta-1",
      role: "primary",
      sev_snp_measurement: ca.measurementHex
    })
  }
  mtaOnDedHost.manifest_fingerprint = `manifest:${nodeCrypto.createHash("sha256").update(mtaOnDedHost.manifest_json).digest("hex")}`
  mtaOnDedHost.sev_snp_report = ca.signReport((await expectedReportData(mtaOnDedHost))[0])

  const dedNode = {
    kind: "dedicated_node",
    subject: "deadbeef2222.nodes.elektrine.com",
    public_key: "pub-ded-2",
    boot_id: "boot-ded-2",
    role_mask_digest: roleMask,
    isolation_level: "hardware_isolated",
    control_plane_admin_mode: "disabled",
    kt_address: "_ded-h10-ext@attestation.elektrine.com",
    kt_position: 1,
    amd_sev_snp: true,
    manifest_json: JSON.stringify({
      hostname: "deadbeef2222.nodes.elektrine.com",
      public_key: "pub-ded-2",
      role_mask_digest: roleMask,
      isolation_level: "hardware_isolated",
      control_plane_admin_mode: "disabled",
      sev_snp_measurement: ca.measurementHex
    })
  }
  dedNode.manifest_fingerprint = `manifest:${nodeCrypto.createHash("sha256").update(dedNode.manifest_json).digest("hex")}`
  dedNode.sev_snp_report = ca.signReport((await expectedReportData(dedNode))[0])

  const makeLeaf = (addr, fp) => {
    const addrHash = nodeCrypto.createHash("sha256").update(`elektrine-kt:${addr.toLowerCase()}`).digest()
    const fpHex = fp.replace(/^manifest:/, "")
    const leaf = Buffer.alloc(1 + 32 + 1 + 1 + 32 + 8)
    leaf[0] = 1
    addrHash.copy(leaf, 1)
    leaf[33] = KIND_MANIFEST
    leaf[34] = 32
    Buffer.from(fpHex, "hex").copy(leaf, 35)
    leaf.writeBigUInt64BE(BigInt(1_700_000_000_000), 67)
    return leaf
  }
  const hLeaf = (b) => nodeCrypto.createHash("sha256").update(Buffer.concat([Buffer.from([0]), b])).digest()
  const hNode = (l, r) => nodeCrypto.createHash("sha256").update(Buffer.concat([Buffer.from([1]), l, r])).digest()

  const leaf0 = makeLeaf(mtaOnDedHost.kt_address, mtaOnDedHost.manifest_fingerprint)
  const leaf1 = makeLeaf(dedNode.kt_address, dedNode.manifest_fingerprint)
  const h0 = hLeaf(leaf0)
  const h1 = hLeaf(leaf1)
  const root = hNode(h0, h1)
  mtaOnDedHost.kt_proof = { position: 0, size: 2, leaf: leaf0.toString("base64"), path: [h1.toString("base64")] }
  dedNode.kt_proof = { position: 1, size: 2, leaf: leaf1.toString("base64"), path: [h0.toString("base64")] }

  const label = enc.encode("elektrine-kt-head-v1")
  const headMsg = new Uint8Array(label.length + 8 + 32 + 8)
  headMsg.set(label, 0)
  new DataView(headMsg.buffer).setBigUint64(label.length, 2n, false)
  headMsg.set(root, label.length + 8)
  new DataView(headMsg.buffer).setBigUint64(label.length + 8 + 32, BigInt(1_700_000_000_000), false)
  const headSig = ed25519.sign(headMsg, ktKp.secretKey)

  const res = await runNerveTransparencyAudit("https://elektrine.com", {
    ktLogPublicKey: bytesToBase64(ktKp.publicKey),
    canaryPqPubKeySha256: canaryPubSha256,
    pinnedArkFingerprints: { Milan: ca.arkFp },
    fetchImpl: async (url) => {
      const u = new URL(url)
      if (u.pathname === "/canary-key.mldsa65.pem") return mockResp(canaryPubPem)
      if (u.pathname === "/api/attestations/uki-pins") return mockResp(pinsJson)
      if (u.pathname === "/api/attestations/uki-pins.asc") return mockResp("-----BEGIN PGP SIGNATURE-----\nAAA\n-----END PGP SIGNATURE-----\n")
      if (u.pathname === "/api/attestations/uki-pins.mldsa65.sig") return mockResp(pinsPqSig)
      if (u.pathname === "/api/kt/head") {
        return mockResp(
          JSON.stringify({
            size: 2,
            root: root.toString("base64"),
            timestamp: 1_700_000_000_000,
            public_key: bytesToBase64(ktKp.publicKey),
            signature: bytesToBase64(headSig)
          })
        )
      }
      if (u.pathname === "/api/attestations/log") {
        return mockResp(JSON.stringify({ entries: [mtaOnDedHost, dedNode] }))
      }
      if (u.pathname.endsWith("/certs")) {
        return mockResp(JSON.stringify(ca.certBundle))
      }
      return mockResp("not found", 404)
    }
  })

  const byId = new Map(res.checks.map((c) => [c.id, c]))
  assert.equal(byId.get("uki-pins").status, "pass")
  assert.equal(byId.get("kt-head").status, "pass")
  // Fleet mta_relay on *.nodes.elektrine.com MUST FAIL when unpinned!
  assert.equal(byId.get(`hw-mta_relay-${mtaOnDedHost.subject}`).status, "fail")
  // dedicated_node with valid hardware chain but unpinned measurement downgrades to "warn" (NOT "pass")!
  assert.equal(byId.get(`hw-dedicated_node-${dedNode.subject}`).status, "warn")
})
