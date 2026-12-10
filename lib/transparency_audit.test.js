import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

import { runNerveTransparencyAudit } from "./transparency_audit.js"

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
})
