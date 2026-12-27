import assert from "node:assert/strict"
import test from "node:test"
import { bytesToBase64 } from "../lib/crypto.js"
import {
  CONTINUITY_MANIFEST_VERSION,
  RUNTIME_INVARIANTS_VERSION,
  canonicalContinuityJson,
  canonicalContinuityPayload,
  clearPinnedContinuityManifestsForTests,
  computeRuntimeInvariantsDigestHex,
  fetchAndVerifyContinuityManifest,
  getPinnedContinuityManifest,
  resolveFailoverOrigins,
  verifyContinuityManifest,
  verifyRuntimeInvariants
} from "../lib/continuity.js"
import { keygen as mlDsaKeygen, sign as mlDsaSign } from "../lib/ml_dsa65.js"
import { ed25519 } from "../lib/vendor/noble-curves/ed25519.js"

const VALID_ONION = "elekhj7afj4qnrr4yd3bkzslsyo5jgfxw3orgjkhlcxifueodybyiiad.onion"
const VALID_SPKI = "a".repeat(64)
const FIXED_NOW_MS = Date.parse("2026-12-08T03:20:00Z")

function makeUnsignedManifest(overrides = {}) {
  return {
    version: CONTINUITY_MANIFEST_VERSION,
    sequence: 1,
    issued_at: "2026-12-08T03:00:00Z",
    expires_at: "2027-01-07T03:00:00Z",
    primary_domain: "elektrine.com",
    backup_domains: ["elektrine.org", "elektrine.net"],
    onion_hosts: [VALID_ONION],
    i2p_hosts: ["elektrine.i2p"],
    pinned_edge_ips: [
      {
        ip: "198.51.100.10",
        site: "edge-eu1",
        tls_spki_sha256: VALID_SPKI,
        sev_snp_attested: true,
        measured_boot_uki: true
      },
      {
        ip: "2001:db8::42",
        site: "edge-us1",
        tls_spki_sha256: VALID_SPKI,
        sev_snp_attested: true,
        measured_boot_uki: true
      }
    ],
    dnssec_ds_pins: ["2371 13 2 1234567890abcdef"],
    mirrors: {
      github: "https://github.com/elektrine-hq",
      ipfs: "ipns://elektrine.com",
      nostr: "npub1elektrine0000000000000000000000000000000000000000000000"
    },
    ...overrides
  }
}

function signTestManifest(manifest, edKeypair, pqKeypair = null) {
  const payload = canonicalContinuityPayload(manifest)
  const edSig = ed25519.sign(payload, edKeypair.secretKey)
  const signed = {
    ...manifest,
    signed_by: bytesToBase64(edKeypair.publicKey),
    ed25519_sig: bytesToBase64(edSig)
  }
  if (pqKeypair) {
    const pqSig = mlDsaSign(payload, pqKeypair.secretKey)
    signed.pq_signed_by = bytesToBase64(pqKeypair.publicKey)
    signed.mldsa65_sig = bytesToBase64(pqSig)
  }
  return signed
}

function makeMemoryStore() {
  const map = new Map()
  return {
    get: async (k) => map.get(k) || null,
    set: async (k, v) => {
      map.set(k, structuredClone(v))
    }
  }
}

test("canonicalContinuityJson sorts nested keys deterministically and strips signature fields", () => {
  const a = makeUnsignedManifest()
  const b = {
    signed_by: "abc",
    ed25519_sig: "def",
    pq_signed_by: "ghi",
    mldsa65_sig: "jkl",
    mirrors: { nostr: a.mirrors.nostr, github: a.mirrors.github, ipfs: a.mirrors.ipfs },
    ...a
  }
  assert.equal(canonicalContinuityJson(a), canonicalContinuityJson(b))
  assert.ok(!canonicalContinuityJson(b).includes("ed25519_sig"))
  assert.ok(!canonicalContinuityJson(b).includes("mldsa65_sig"))
})

test("verifies valid hybrid Ed25519 + ML-DSA-65 continuity manifest and rejects tampered fields", () => {
  const edKp = ed25519.keygen()
  const pqKp = mlDsaKeygen()
  const signed = signTestManifest(makeUnsignedManifest({ sequence: 2 }), edKp, pqKp)

  const okRes = verifyContinuityManifest(signed, {
    nowMs: FIXED_NOW_MS,
    trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
    trustedPqKeys: [bytesToBase64(pqKp.publicKey)],
    requirePq: true
  })
  assert.equal(okRes.ok, true)
  assert.equal(okRes.sequence, 2)
  assert.equal(okRes.pqVerified, true)

  // Tampering a domain invalidates signature
  const tampered = { ...signed, backup_domains: ["hijacked.example"] }
  const badRes = verifyContinuityManifest(tampered, {
    nowMs: FIXED_NOW_MS,
    trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
    trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
  })
  assert.equal(badRes.ok, false)
  assert.equal(badRes.reason, "invalid_ed25519_signature")

  // Corrupting ML-DSA-65 signature while keeping Ed25519 valid must fail
  const pqSigBytes = Uint8Array.from(atob(signed.mldsa65_sig), (c) => c.charCodeAt(0))
  pqSigBytes[0] ^= 0xff
  const badPq = { ...signed, mldsa65_sig: bytesToBase64(pqSigBytes) }
  const badPqRes = verifyContinuityManifest(badPq, {
    nowMs: FIXED_NOW_MS,
    trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
    trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
  })
  assert.equal(badPqRes.ok, false)
  assert.equal(badPqRes.reason, "invalid_mldsa65_signature")
})

test("TOFU pinning enforces monotonic sequence anti-rollback, anti-equivocation, and PQ anti-downgrade", async () => {
  clearPinnedContinuityManifestsForTests()
  const store = makeMemoryStore()
  const edKp = ed25519.keygen()
  const pqKp = mlDsaKeygen()
  const origin = "https://elektrine.com"
  const trustOpts = {
    trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
    trustedPqKeys: [bytesToBase64(pqKp.publicKey)],
    customStore: store,
    nowMs: FIXED_NOW_MS
  }

  // 1. Pin sequence 5 (hybrid Ed25519 + ML-DSA-65)
  const seq5 = signTestManifest(makeUnsignedManifest({ sequence: 5 }), edKp, pqKp)
  const res5 = await fetchAndVerifyContinuityManifest(origin, {
    ...trustOpts,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(seq5) })
  })
  assert.equal(res5.ok, true)
  assert.equal(res5.sequence, 5)
  assert.equal(res5.pqVerified, true)

  const pinned = await getPinnedContinuityManifest(origin, store)
  assert.equal(pinned.sequence, 5)
  assert.equal(pinned.pqVerified, true)

  // 2. Rollback to sequence 4 must fail and surface failover origins from pinned manifest
  const seq4 = signTestManifest(makeUnsignedManifest({ sequence: 4 }), edKp, pqKp)
  const res4 = await fetchAndVerifyContinuityManifest(origin, {
    ...trustOpts,
    allowOnion: true,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(seq4) })
  })
  assert.equal(res4.ok, false)
  assert.equal(res4.reason, "sequence_rollback")
  assert.equal(res4.failoverActive, true)
  assert.equal(res4.failoverOrigins[0].origin, "https://elektrine.org")
  assert.equal(res4.failoverOrigins[2].origin, `http://${VALID_ONION}`)

  // 3. Equivocation at sequence 5 with modified body must fail
  const seq5Alt = signTestManifest(
    makeUnsignedManifest({ sequence: 5, backup_domains: ["alt-backup.org"] }),
    edKp,
    pqKp
  )
  const resAlt = await fetchAndVerifyContinuityManifest(origin, {
    ...trustOpts,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(seq5Alt) })
  })
  assert.equal(resAlt.ok, false)
  assert.equal(resAlt.reason, "sequence_equivocation")

  // 4. PQ downgrade (sequence 6 without ML-DSA-65 after PQ was pinned) must fail
  const seq6Classical = signTestManifest(makeUnsignedManifest({ sequence: 6 }), edKp, null)
  const resDown = await fetchAndVerifyContinuityManifest(origin, {
    ...trustOpts,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(seq6Classical) })
  })
  assert.equal(resDown.ok, false)
  assert.equal(resDown.reason, "pq_downgrade_detected")
  assert.equal(resDown.failoverActive, true)

  // 5. Network failure / seized domain retains pin and returns ordered failover list
  const resNet = await fetchAndVerifyContinuityManifest(origin, {
    ...trustOpts,
    allowOnion: false,
    fetch: async () => {
      throw new Error("ENOTFOUND elektrine.com")
    }
  })
  assert.equal(resNet.ok, false)
  assert.equal(resNet.status, "unreachable")
  assert.equal(resNet.failoverActive, true)
  assert.deepEqual(
    resNet.failoverOrigins.map((e) => e.origin),
    ["https://elektrine.org", "https://elektrine.net", "https://198.51.100.10", "https://[2001:db8::42]"]
  )

  // 6. Advancing cleanly to sequence 6 with both Ed25519 + ML-DSA-65 succeeds
  const seq6Hybrid = signTestManifest(makeUnsignedManifest({ sequence: 6 }), edKp, pqKp)
  const res6 = await fetchAndVerifyContinuityManifest(origin, {
    ...trustOpts,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(seq6Hybrid) })
  })
  assert.equal(res6.ok, true)
  assert.equal(res6.sequence, 6)
  assert.equal(res6.pqVerified, true)
})

test("resolveFailoverOrigins orders backup_domains -> onion_hosts (when allowed) -> pinned_edge_ips with SPKI pin", () => {
  const manifest = makeUnsignedManifest()

  const noOnion = resolveFailoverOrigins(manifest, { allowOnion: false })
  assert.deepEqual(
    noOnion.map((item) => [item.kind, item.origin, item.tlsSpkiSha256]),
    [
      ["backup_domain", "https://elektrine.org", null],
      ["backup_domain", "https://elektrine.net", null],
      ["edge_ip", "https://198.51.100.10", VALID_SPKI],
      ["edge_ip", "https://[2001:db8::42]", VALID_SPKI]
    ]
  )
  for (const edge of noOnion.filter((item) => item.kind === "edge_ip")) {
    assert.equal(edge.tlsSpkiEnforcedInBrowser, false)
  }

  const withOnion = resolveFailoverOrigins(manifest, { allowOnion: true })
  assert.deepEqual(
    withOnion.map((item) => [item.kind, item.origin]),
    [
      ["backup_domain", "https://elektrine.org"],
      ["backup_domain", "https://elektrine.net"],
      ["onion", `http://${VALID_ONION}`],
      ["edge_ip", "https://198.51.100.10"],
      ["edge_ip", "https://[2001:db8::42]"]
    ]
  )
})

test("verifyRuntimeInvariants validates zero-log-invariants-v1 SHA-256 digest and requires hardware attestation + signature for verified", () => {
  const passing = {
    version: RUNTIME_INVARIANTS_VERSION,
    zero_writable_block_mounts: true,
    writable_non_tmpfs_mounts: [],
    swap_total_kb: 0,
    zero_swap: true,
    zero_shell_or_ssh_binaries: true,
    found_shell_paths: [],
    zero_unauthorized_outbound_sockets: true,
    unauthorized_outbound_ports: [],
    all_passed: true
  }
  passing.invariants_digest_hex = computeRuntimeInvariantsDigestHex(passing)

  // Unkeyed SHA-256 without hardware attestation / signature -> NEVER "verified"
  const unauth = verifyRuntimeInvariants(passing)
  assert.equal(unauth.ok, false)
  assert.equal(unauth.status, "unauthenticated_digest")
  assert.equal(unauth.authenticated, false)
  assert.equal(unauth.digestValid, true)
  assert.equal(unauth.allPassed, true)

  // Hardware flags set but missing signature -> still "unauthenticated_digest"
  const noSig = verifyRuntimeInvariants(passing, {
    sev_snp_attested: true,
    measured_boot_uki: true
  })
  assert.equal(noSig.ok, false)
  assert.equal(noSig.status, "unauthenticated_digest")

  // Hardware flags set + self-supplied untrusted pubkey -> MUST NEVER be "verified"!
  const edKp = ed25519.keygen()
  const sigBytes = ed25519.sign(
    new TextEncoder().encode(`${RUNTIME_INVARIANTS_VERSION}\n${passing.invariants_digest_hex}`),
    edKp.secretKey
  )
  const selfSignedUntrusted = verifyRuntimeInvariants(passing, {
    sev_snp_attested: true,
    measured_boot_uki: true,
    attestation_pubkey: bytesToBase64(edKp.publicKey),
    invariants_signature: bytesToBase64(sigBytes)
  })
  assert.equal(selfSignedUntrusted.ok, false)
  assert.equal(selfSignedUntrusted.status, "unauthenticated_digest")
  assert.equal(selfSignedUntrusted.authenticated, false)
  assert.equal(selfSignedUntrusted.reason, "unauthenticated_untrusted_key")

  // Pinned key WITHOUT verified hardware proof (only raw JSON booleans) -> still "unauthenticated_digest"
  const pinnedNoHwProof = verifyRuntimeInvariants(
    passing,
    {
      sev_snp_attested: true,
      measured_boot_uki: true,
      attestation_pubkey: bytesToBase64(edKp.publicKey),
      invariants_signature: bytesToBase64(sigBytes)
    },
    { trustedAttestationKeys: [bytesToBase64(edKp.publicKey)] }
  )
  assert.equal(pinnedNoHwProof.ok, false)
  assert.equal(pinnedNoHwProof.status, "unauthenticated_digest")
  assert.equal(pinnedNoHwProof.authenticated, false)
  assert.equal(pinnedNoHwProof.reason, "unauthenticated_no_hardware_attestation")

  // Verified hardware proof + pinned key + canonical Ed25519 signature -> "verified"
  const verified = verifyRuntimeInvariants(
    passing,
    {
      sev_snp_attested: true,
      measured_boot_uki: true,
      attestation_pubkey: bytesToBase64(edKp.publicKey),
      invariants_signature: bytesToBase64(sigBytes)
    },
    {
      trustedAttestationKeys: [bytesToBase64(edKp.publicKey)],
      verifiedHardwareAttestation: true
    }
  )
  assert.equal(verified.ok, true)
  assert.equal(verified.status, "verified")
  assert.equal(verified.authenticated, true)
  assert.equal(verified.digestValid, true)
  assert.equal(verified.allPassed, true)

  // Arbitrary substring invariants_signed_payload MUST be rejected even with trusted key + verified hardware
  const arbitraryPayload = `not-canonical-context ${passing.invariants_digest_hex} trailing-data`
  const arbitrarySig = ed25519.sign(new TextEncoder().encode(arbitraryPayload), edKp.secretKey)
  const substringAttack = verifyRuntimeInvariants(
    passing,
    {
      sev_snp_attested: true,
      measured_boot_uki: true,
      attestation_pubkey: bytesToBase64(edKp.publicKey),
      invariants_signed_payload: arbitraryPayload,
      invariants_signature: bytesToBase64(arbitrarySig)
    },
    {
      trustedAttestationKeys: [bytesToBase64(edKp.publicKey)],
      verifiedHardwareAttestation: true
    }
  )
  assert.equal(substringAttack.ok, false)
  assert.equal(substringAttack.status, "failed")
  assert.equal(substringAttack.reason, "invalid_attestation_signature")

  // Valid signature WITHOUT sev_snp_attested / measured_boot_uki -> still "unauthenticated_digest"
  const noHw = verifyRuntimeInvariants(
    passing,
    {
      sev_snp_attested: false,
      measured_boot_uki: true,
      attestation_pubkey: bytesToBase64(edKp.publicKey),
      invariants_signature: bytesToBase64(sigBytes)
    },
    {
      trustedAttestationKeys: [bytesToBase64(edKp.publicKey)],
      verifiedHardwareAttestation: true
    }
  )
  assert.equal(noHw.ok, false)
  assert.equal(noHw.status, "unauthenticated_digest")

  // Tampered signature on attested payload -> hard "failed"
  const badSigBytes = new Uint8Array(sigBytes)
  badSigBytes[0] ^= 0xff
  const badSig = verifyRuntimeInvariants(
    passing,
    {
      sev_snp_attested: true,
      measured_boot_uki: true,
      attestation_pubkey: bytesToBase64(edKp.publicKey),
      invariants_signature: bytesToBase64(badSigBytes)
    },
    {
      trustedAttestationKeys: [bytesToBase64(edKp.publicKey)],
      verifiedHardwareAttestation: true
    }
  )
  assert.equal(badSig.ok, false)
  assert.equal(badSig.status, "failed")
  assert.equal(badSig.reason, "invalid_attestation_signature")

  // Tampered digest must fail
  const tamperedDigest = { ...passing, invariants_digest_hex: "0".repeat(64) }
  const badDigest = verifyRuntimeInvariants(tamperedDigest)
  assert.equal(badDigest.ok, false)
  assert.equal(badDigest.status, "failed")
  assert.equal(badDigest.digestValid, false)
  assert.equal(badDigest.reason, "digest_mismatch")

  // Forged all_passed=true when swap > 0 must fail
  const forged = { ...passing, swap_total_kb: 1024, zero_swap: false, all_passed: true }
  forged.invariants_digest_hex = computeRuntimeInvariantsDigestHex(forged)
  const badForged = verifyRuntimeInvariants(forged)
  assert.equal(badForged.ok, false)
  assert.equal(badForged.status, "failed")
  assert.equal(badForged.reason, "inconsistent_invariant_flags")

  // Honestly failing check (valid digest, one of the 4 booleans false) reports digestValid=true, ok=false
  const failing = {
    version: RUNTIME_INVARIANTS_VERSION,
    zero_writable_block_mounts: true,
    writable_non_tmpfs_mounts: [],
    swap_total_kb: 0,
    zero_swap: true,
    zero_shell_or_ssh_binaries: false,
    found_shell_paths: ["/bin/sh"],
    zero_unauthorized_outbound_sockets: true,
    unauthorized_outbound_ports: [],
    all_passed: false
  }
  failing.invariants_digest_hex = computeRuntimeInvariantsDigestHex(failing)
  const failRes = verifyRuntimeInvariants(failing)
  assert.equal(failRes.ok, false)
  assert.equal(failRes.status, "failed")
  assert.equal(failRes.digestValid, true)
  assert.equal(failRes.allPassed, false)
  assert.equal(failRes.reason, "invariants_failed")
})

test("verifyContinuityManifest fails closed when trustedEd25519Keys or trustedPqKeys are empty", () => {
  const edKp = ed25519.keygen()
  const pqKp = mlDsaKeygen()
  const signed = signTestManifest(makeUnsignedManifest({ sequence: 10 }), edKp, pqKp)

  // Non-official origin without explicit trusted keys -> defaults to [] -> fails closed
  const nonOfficial = verifyContinuityManifest(signed, {
    nowMs: FIXED_NOW_MS,
    origin: "https://untrusted-mirror.example"
  })
  assert.equal(nonOfficial.ok, false)
  assert.equal(nonOfficial.reason, "no_trusted_signers")

  // Explicit empty trustedEd25519Keys -> fails closed
  const emptyEd = verifyContinuityManifest(signed, {
    nowMs: FIXED_NOW_MS,
    origin: "https://elektrine.com",
    trustedEd25519Keys: [],
    trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
  })
  assert.equal(emptyEd.ok, false)
  assert.equal(emptyEd.reason, "no_trusted_signers")

  // Valid Ed25519 key but empty trustedPqKeys when PQ signature is present -> fails closed
  const emptyPq = verifyContinuityManifest(signed, {
    nowMs: FIXED_NOW_MS,
    origin: "https://elektrine.com",
    trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
    trustedPqKeys: []
  })
  assert.equal(emptyPq.ok, false)
  assert.equal(emptyPq.reason, "no_trusted_pq_signers")
})

test("verifyContinuityManifest blocks first-use PQ downgrade when trustedPqKeys are pinned and rejects online KT_LOG_PUBLIC_KEY", async () => {
  const { KT_LOG_PUBLIC_KEY } = await import("../lib/release_key.js")
  const edKp = ed25519.keygen()
  const pqKp = mlDsaKeygen()

  // 1. First use (no prior TOFU pin) with non-empty trustedPqKeys MUST reject classical-only manifest
  const classicalFirstUse = signTestManifest(makeUnsignedManifest({ sequence: 1 }), edKp, null)
  const firstUseDowngrade = verifyContinuityManifest(classicalFirstUse, {
    nowMs: FIXED_NOW_MS,
    trustedEd25519Keys: [bytesToBase64(edKp.publicKey)],
    trustedPqKeys: [bytesToBase64(pqKp.publicKey)]
  })
  assert.equal(firstUseDowngrade.ok, false)
  assert.equal(firstUseDowngrade.reason, "pq_downgrade_detected")

  // 2. Online KT_LOG_PUBLIC_KEY must NOT be accepted as a continuity manifest signer on official origins
  const fakeKtSigned = {
    ...makeUnsignedManifest({ sequence: 1 }),
    signed_by: KT_LOG_PUBLIC_KEY,
    ed25519_sig: bytesToBase64(new Uint8Array(64).fill(1))
  }
  const ktSignerRes = verifyContinuityManifest(fakeKtSigned, {
    nowMs: FIXED_NOW_MS,
    origin: "https://elektrine.com"
  })
  assert.equal(ktSignerRes.ok, false)
  assert.equal(ktSignerRes.reason, "untrusted_signer")
})
