import assert from "node:assert/strict"
import test from "node:test"
import {
  computeEcJwkThumbprint,
  createDpopProof,
  getOrCreateDpopKey,
  normalizeHtu,
  wipeDpopKey
} from "./dpop.js"
import { getAuthMe, loginWithAccount } from "./api.js"

function b64urlToBytes(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4)
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0))
}

function decodeJwtPart(part) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(part)))
}

test("Nerve DPoP generates non-extractable ES256 key, signs verifiable RFC 9449 proof, and strips query", async () => {
  await wipeDpopKey()
  const record = await getOrCreateDpopKey()
  assert.ok(record?.privateKey)
  assert.equal(record.privateKey.extractable, false)
  assert.equal(record.jkt.length, 43)
  assert.equal(await computeEcJwkThumbprint(record.publicJwk), record.jkt)
  assert.equal(normalizeHtu("https://elektrine.com/api/auth/me?a=1#hash"), "https://elektrine.com/api/auth/me")

  const proof = await createDpopProof({
    method: "get",
    url: "https://elektrine.com/api/auth/me?foo=bar",
    accessToken: "ekt_test_token",
    nonce: "nonce-xyz"
  })

  const parts = proof.split(".")
  assert.equal(parts.length, 3)
  const header = decodeJwtPart(parts[0])
  const claims = decodeJwtPart(parts[1])
  assert.equal(header.typ, "dpop+jwt")
  assert.equal(header.alg, "ES256")
  assert.equal(header.jwk.kty, "EC")
  assert.equal(header.jwk.crv, "P-256")
  assert.equal(claims.htm, "GET")
  assert.equal(claims.htu, "https://elektrine.com/api/auth/me")
  assert.equal(claims.nonce, "nonce-xyz")
  assert.equal(typeof claims.ath, "string")
  assert.equal(claims.ath.length, 43)

  const pubKey = await crypto.subtle.importKey(
    "jwk",
    header.jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  )
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    b64urlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  )
  assert.equal(ok, true)
})

test("Nerve api.request sends Authorization: DPoP, retries use_dpop_nonce, and attaches DPoP on login", async (t) => {
  await wipeDpopKey()
  const prevFetch = globalThis.fetch
  t.after(async () => {
    globalThis.fetch = prevFetch
    await wipeDpopKey()
  })

  const calls = []
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, method: opts.method, headers: { ...opts.headers } })
    if (calls.length === 1) {
      return new Response(JSON.stringify({ token: "ekt_bound", dpop_bound: true }), {
        status: 200,
        headers: { "content-type": "application/json", "dpop-nonce": "nonce-first" }
      })
    }
    if (calls.length === 2) {
      return new Response(JSON.stringify({ error: "use_dpop_nonce" }), {
        status: 401,
        headers: {
          "content-type": "application/json",
          "dpop-nonce": "nonce-rotated",
          "www-authenticate": 'DPoP algs="ES256 EdDSA", error="use_dpop_nonce"'
        }
      })
    }
    return new Response(JSON.stringify({ user: { id: 7 } }), {
      status: 200,
      headers: { "content-type": "application/json", "dpop-nonce": "nonce-rotated" }
    })
  }

  const loginRes = await loginWithAccount("https://elektrine.example", "alice", "pw")
  assert.equal(loginRes.dpop_bound, true)
  assert.ok(calls[0].headers.DPoP, "login request must include DPoP issuance proof")

  const meRes = await getAuthMe({
    serverUrl: "https://elektrine.example",
    apiToken: "ekt_bound",
    dpopBound: true
  })
  assert.equal(meRes.user.id, 7)
  assert.equal(calls.length, 3, "must transparently retry once on use_dpop_nonce")
  assert.equal(calls[1].headers.Authorization, "DPoP ekt_bound")
  assert.equal(decodeJwtPart(calls[1].headers.DPoP.split(".")[1]).nonce, "nonce-first")
  assert.equal(decodeJwtPart(calls[2].headers.DPoP.split(".")[1]).nonce, "nonce-rotated")
})

test("L-5: bound DPoP requests fail closed on proof creation error without downgrading to Bearer", async (t) => {
  await wipeDpopKey()
  const prevFetch = globalThis.fetch
  const prevSign = crypto.subtle.sign.bind(crypto.subtle)
  t.after(async () => {
    globalThis.fetch = prevFetch
    crypto.subtle.sign = prevSign
    await wipeDpopKey()
  })

  // Generate key first, then simulate signing failure
  await getOrCreateDpopKey()
  crypto.subtle.sign = async () => {
    throw new Error("hardware keystore locked")
  }

  let fetchCalled = false
  globalThis.fetch = async () => {
    fetchCalled = true
    return new Response(JSON.stringify({ user: { id: 7 } }), { status: 200 })
  }

  await assert.rejects(
    () =>
      getAuthMe({
        serverUrl: "https://elektrine.example",
        apiToken: "ekt_bound",
        dpopBound: true
      }),
    /hardware keystore locked|DPoP proof generation failed/
  )
  assert.equal(fetchCalled, false, "must never downgrade a DPoP-bound request to Bearer")
})
