import assert from "node:assert/strict"
import test from "node:test"
import {
  LEGACY_UPGRADE_CONFIRMATION_CODE,
  PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE,
  SRP_DOWNGRADE_BLOCKED_CODE,
  rememberSrp,
  signIn,
  srpCompleted
} from "./sign_in.js"
import { clientProof, createVerifier, groupPrime } from "./srp_client.js"
import {
  accountKeyCacheMeta,
  accountSrpSecret,
  base64ToBytes,
  bytesToBase64,
  clearAccountKeyCache,
  concatBytes
} from "./crypto.js"

const serverUrl = "https://elektrine.test"
const password = "correct horse battery staple"
const sampleSalt = "AAECAwQFBgcICQoLDA0ODw=="
const sampleKdf = { algorithm: "argon2id", t: 3, m: 32768, p: 1 }

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return bytes
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}
function i2osp(val, len) {
  let hex = val.toString(16)
  if (hex.length % 2) hex = `0${hex}`
  const bin = hexToBytes(hex)
  const out = new Uint8Array(len)
  out.set(bin, len - bin.length)
  return out
}
function modPow(base, exp, mod) {
  let res = 1n
  let b = ((base % mod) + mod) % mod
  let e = exp
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod
    e >>= 1n
    b = (b * b) % mod
  }
  return res
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))
}

async function makeMockSrpSession(identity, secret, version) {
  const N = groupPrime(version)
  const G = 5n
  const N_LEN = 512
  const saltBytes = Uint8Array.from(atob(sampleSalt), (c) => c.charCodeAt(0))
  const { verifier: verifierB64 } = await createVerifier(identity, secret, saltBytes, version)
  const v = BigInt(`0x${bytesToHex(Uint8Array.from(atob(verifierB64), (c) => c.charCodeAt(0)))}`)
  const k = BigInt(`0x${bytesToHex(await sha256(concatBytes([i2osp(N, N_LEN), i2osp(G, N_LEN)])))}`)
  const b = 123456789n
  const B = (k * v + modPow(G, b, N)) % N
  const bHex = bytesToHex(i2osp(B, N_LEN))
  return {
    bHex,
    async computeM2(aHex, m1Hex) {
      const A = BigInt(`0x${aHex}`)
      const u = BigInt(`0x${bytesToHex(await sha256(concatBytes([i2osp(A, N_LEN), i2osp(B, N_LEN)])))}`)
      const S = modPow((A * modPow(v, u, N)) % N, b, N)
      const K = await sha256(i2osp(S, N_LEN))
      const M2 = await sha256(concatBytes([i2osp(A, N_LEN), hexToBytes(m1Hex), K]))
      return bytesToHex(M2)
    }
  }
}

function setupMockStorage(initial = {}) {
  const store = { ...initial }
  globalThis.chrome = {
    runtime: { lastError: null },
    storage: {
      local: {
        async get(key) {
          if (key === null || key === undefined) return { ...store }
          return { [key]: store[key] }
        },
        async set(values) {
          Object.assign(store, values)
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            delete store[k]
          }
        }
      }
    }
  }
  return store
}

function fakeServer(routes) {
  const requests = []
  globalThis.fetch = async (url, options = {}) => {
    const path = new URL(url).pathname
    const body = options.body ? JSON.parse(options.body) : null
    const handler = routes[path]
    if (!handler && path === "/api/auth/opaque/params") {
      return { ok: false, status: 404, json: async () => ({}) }
    }
    requests.push({ path, body })
    assert.ok(handler, `Unexpected request path: ${path}`)
    const { status = 200, json } = await handler(body)
    return { ok: status < 400, status, json: async () => json }
  }
  return requests
}

function v3Challenge(identity = "ada") {
  return {
    enroll: false,
    salt: sampleSalt,
    B: "05",
    identity,
    challenge_id: "ch-v3",
    version: 3,
    kdf: sampleKdf
  }
}

test("SRP v3 sign-in proves password without sending plaintext and persists version '3'", async (t) => {
  const store = setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  const secret = await accountSrpSecret(password, sampleSalt, sampleKdf)
  const srpServer = await makeMockSrpSession("ada", secret, 3)

  const requests = fakeServer({
    "/api/auth/srp/challenge": () => ({ json: { ...v3Challenge("ada"), B: srpServer.bHex } }),
    "/api/auth/srp/verify": async (body) => ({
      json: {
        token: "ept_v3",
        M2: await srpServer.computeM2(body.A, body.M1),
        user: { id: 42, username: "ada" }
      }
    })
  })

  const session = await signIn({ serverUrl, username: "ada", password })
  assert.equal(session.token, "ept_v3")
  assert.equal(requests.length, 2)
  assert.equal(requests[1].path, "/api/auth/srp/verify")
  assert.equal(JSON.stringify(requests).includes(password), false)
  assert.equal(
    store["elektrine:srp:ada"],
    undefined,
    "SRP pin must never store plaintext username in chrome.storage.local"
  )
  const hashedKeys = Object.keys(store).filter((k) => k.startsWith("elektrine:srp-h3:"))
  assert.equal(hashedKeys.length, 1)
  assert.equal(store[hashedKeys[0]], "3")
  assert.equal(await srpCompleted("ada"), "3")
})

test("SRP sign-in fails closed when server omits M2 mutual authentication proof", async (t) => {
  setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  fakeServer({
    "/api/auth/srp/challenge": () => ({ json: v3Challenge("ada") }),
    "/api/auth/srp/verify": () => ({ json: { token: "ept_spoofed", user: { id: 42, username: "ada" } } })
  })

  await assert.rejects(
    signIn({ serverUrl, username: "ada", password }),
    /Server SRP mutual authentication proof \(M2\) failed/
  )
})

test("401 on SRP verify NEVER falls back to plaintext loginWithAccount even when srpCompleted is unset", async (t) => {
  setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  const requests = fakeServer({
    "/api/auth/srp/challenge": () => ({ json: v3Challenge("fresh-user") }),
    "/api/auth/srp/verify": () => ({ status: 401, json: { error: "Invalid username or password" } })
  })

  await assert.rejects(
    signIn({ serverUrl, username: "fresh-user", password }),
    /Invalid username or password/
  )
  assert.equal(requests.length, 2)
  assert.equal(requests.some((r) => r.path === "/api/auth/login"), false)
  assert.equal(JSON.stringify(requests).includes(password), false)
})

test("hard-blocks enroll: true and version < 3 downgrades when srpCompleted is already set ('1' or '3')", async (t) => {
  const store = setupMockStorage({
    "elektrine:srp:legacy-flag": "1",
    "elektrine:srp:modern-user": "3"
  })
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  // 1) Backward-compatible "1" flag blocks { enroll: true } even if allowLegacyUpgrade: true is passed
  const req1 = fakeServer({
    "/api/auth/srp/challenge": () => ({ json: { enroll: true, identity: "legacy-flag" } })
  })
  await assert.rejects(
    signIn({ serverUrl, username: "legacy-flag", password, allowLegacyUpgrade: true }),
    (err) => {
      assert.equal(err.code, SRP_DOWNGRADE_BLOCKED_CODE)
      return true
    }
  )
  assert.equal(req1.length, 1)

  // 2) "3" flag blocks { version: 1 } and { version: 2 } even if allowLegacyUpgrade: true is passed
  for (const downgradedVersion of [1, 2]) {
    const reqV = fakeServer({
      "/api/auth/srp/challenge": () => ({
        json: {
          enroll: false,
          salt: sampleSalt,
          B: "05",
          identity: "modern-user",
          challenge_id: "ch-down",
          version: downgradedVersion,
          kdf: sampleKdf
        }
      })
    })

    await assert.rejects(
      signIn({ serverUrl, username: "modern-user", password, allowLegacyUpgrade: true }),
      (err) => {
        assert.equal(err.code, SRP_DOWNGRADE_BLOCKED_CODE)
        return true
      }
    )
    assert.equal(reqV.length, 1)
  }

  // 3) Server attempting identity-aliasing bypass (username = modern-user, challenge.identity = spoofed)
  const reqAlias = fakeServer({
    "/api/auth/srp/challenge": () => ({ json: { enroll: true, identity: "spoofed-identity" } })
  })
  await assert.rejects(
    signIn({ serverUrl, username: "modern-user", password, allowLegacyUpgrade: true }),
    (err) => {
      assert.equal(err.code, SRP_DOWNGRADE_BLOCKED_CODE)
      return true
    }
  )
  assert.equal(reqAlias.length, 1)
  assert.equal(store["elektrine:srp:spoofed-identity"], undefined)
})

test("requires explicit confirmation (legacy-upgrade-confirmation-required) for unmigrated accounts before enrolling or running v1/v2", async (t) => {
  const store = setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  // Case A: { enroll: true } on unknown identity without allowLegacyUpgrade -> throws confirmation error, never sends password
  const enrollRequests = fakeServer({
    "/api/auth/srp/challenge": () => ({ json: { enroll: true, identity: "old-account" } }),
    "/api/auth/login": () => ({ json: { token: "ept_migrated", user: { id: 9, username: "old-account" } } })
  })

  await assert.rejects(
    signIn({ serverUrl, username: "old-account", password }),
    (err) => {
      assert.equal(err.code, LEGACY_UPGRADE_CONFIRMATION_CODE)
      assert.match(err.message, /Never continue if you created this account with Zero-Knowledge encryption/)
      return true
    }
  )
  assert.equal(enrollRequests.length, 1)
  assert.equal(JSON.stringify(enrollRequests).includes(password), false)

  // Retrying WITH allowLegacyUpgrade: true enrolls v3 verifier and marks srpCompleted = "3"
  const migratedSession = await signIn({
    serverUrl,
    username: "old-account",
    password,
    allowLegacyUpgrade: true
  })
  assert.equal(migratedSession.token, "ept_migrated")
  assert.equal(enrollRequests.at(-1).path, "/api/auth/login")
  assert.equal(enrollRequests.at(-1).body.srp.version, 3)
  assert.equal(store["elektrine:srp:old-account"], undefined)
  assert.equal(await srpCompleted("old-account"), "3")

  // Subsequent { enroll: true } for that same account is now HARD-BLOCKED!
  await assert.rejects(
    signIn({ serverUrl, username: "old-account", password, allowLegacyUpgrade: true }),
    (err) => err.code === SRP_DOWNGRADE_BLOCKED_CODE
  )

  // Case B: Retired composite-modulus { version: 1 } challenges are rejected even with allowLegacyUpgrade
  const v1Requests = fakeServer({
    "/api/auth/srp/challenge": () => ({
      json: {
        enroll: false,
        salt: sampleSalt,
        B: "05",
        identity: "v1-user",
        challenge_id: "ch-v1",
        version: 1
      }
    })
  })

  await assert.rejects(
    signIn({ serverUrl, username: "v1-user", password }),
    (err) => err.code === LEGACY_UPGRADE_CONFIRMATION_CODE
  )
  await assert.rejects(
    signIn({ serverUrl, username: "v1-user", password, allowLegacyUpgrade: true }),
    /unknown-srp-version|unsupported-srp-version/
  )
  assert.equal(v1Requests.length, 2)
})

test("srp_client clientProof rejects invalid server ephemeral B (0, N, 2N)", async () => {
  const N = groupPrime(3)
  const nHex = N.toString(16)
  const twoNHex = (N * 2n).toString(16)

  await assert.rejects(
    clientProof("ada", "secret", sampleSalt, "00", 3),
    /invalid-srp-B|Invalid SRP server ephemeral B/
  )
  await assert.rejects(
    clientProof("ada", "secret", sampleSalt, nHex, 3),
    /invalid-srp-B|Invalid SRP server ephemeral B/
  )
  await assert.rejects(
    clientProof("ada", "secret", sampleSalt, twoNHex, 3),
    /invalid-srp-B|Invalid SRP server ephemeral B/
  )
})

test("accountKeyCache hashes cache tag instead of storing plaintext password and zeroizes on clearAccountKeyCache()", async () => {
  clearAccountKeyCache()
  assert.equal(accountKeyCacheMeta(), null)

  const secret1 = await accountSrpSecret(password, sampleSalt, sampleKdf)
  const meta = accountKeyCacheMeta()
  assert.ok(meta)
  assert.equal(meta.hasSecretField, false)
  assert.equal(meta.tag.includes(password), false)
  assert.equal(meta.keyLength, 32)

  // Cached hit derives identical secret
  const secret2 = await accountSrpSecret(password, sampleSalt, sampleKdf)
  assert.equal(secret1, secret2)

  clearAccountKeyCache()
  assert.equal(accountKeyCacheMeta(), null)
})

test("OPAQUE login succeeds without writeLocal crash, persists hashed opaque pin, returns _opaqueKek, and blocks SRP downgrade", async (t) => {
  const store = setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  const { createMockOpaqueServer } = await import("./test_opaque_helper.js")
  const opaqueServer = await createMockOpaqueServer(password)

  const requests = fakeServer({
    "/api/auth/srp/challenge": (body) => {
      assert.ok(body.ke1)
      assert.equal(body.pq_ct, undefined)
      return { json: opaqueServer.beginAuth(body.ke1) }
    },
    "/api/auth/opaque/verify": (body) => {
      opaqueServer.verifyKe3(body.challenge_id, body.ke3)
      return {
        json: {
          token: "ekt_monarch_opaque",
          user: { id: 99, username: "a0123456789abcd", monarch_mode: true }
        }
      }
    }
  })

  const session = await signIn({ serverUrl, username: "alice@elektrine.com", password })
  assert.equal(session.token, "ekt_monarch_opaque")
  assert.ok(session._opaqueKek instanceof Uint8Array)
  assert.equal(session._opaqueKek.byteLength, 32)
  assert.deepEqual(session._opaqueKek, opaqueServer.expectedKek)
  assert.equal(requests.length, 2)
  assert.equal(requests[1].path, "/api/auth/opaque/verify")

  const opaqueKeys = Object.keys(store).filter((k) => k.startsWith("elektrine:opaque-h1:"))
  assert.equal(opaqueKeys.length, 1)
  assert.equal(store[opaqueKeys[0]], 1)
  assert.equal(await srpCompleted("alice@elektrine.com"), "3")

  // Spoofed SRP downgrade after OPAQUE sign-in MUST be blocked
  fakeServer({
    "/api/auth/srp/challenge": () => ({
      json: v3Challenge("alice@elektrine.com")
    })
  })
  await assert.rejects(
    signIn({ serverUrl, username: "alice@elektrine.com", password }),
    (err) => err.code === SRP_DOWNGRADE_BLOCKED_CODE
  )
})

test("PQ-OPAQUE login fetches /api/auth/opaque/params, sends pq_ct in srpChallenge, and verifies X-Wing AKE", async (t) => {
  setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  const { createMockOpaqueServer } = await import("./test_opaque_helper.js")
  const opaqueServer = await createMockOpaqueServer(password, {
    xwingSeed: new Uint8Array(32).fill(0x42)
  })

  const requests = fakeServer({
    "/api/auth/opaque/params": () => ({
      json: {
        version: 1,
        pq_ake: "xwing",
        server_xwing_pk: opaqueServer.serverXwingPkB64
      }
    }),
    "/api/auth/srp/challenge": (body) => {
      assert.ok(body.ke1)
      assert.ok(body.pq_ct, "pq_ct must be included when server advertises xwing")
      assert.equal(base64ToBytes(body.pq_ct).length, 1120)
      return { json: opaqueServer.beginAuth(body.ke1, body.pq_ct) }
    },
    "/api/auth/opaque/verify": (body) => {
      opaqueServer.verifyKe3(body.challenge_id, body.ke3)
      return {
        json: {
          token: "ekt_monarch_pq_opaque",
          user: { id: 100, username: "a0123456789abcd", monarch_mode: true }
        }
      }
    }
  })

  const session = await signIn({ serverUrl, username: "bob@elektrine.com", password })
  assert.equal(session.token, "ekt_monarch_pq_opaque")
  assert.deepEqual(session._opaqueKek, opaqueServer.expectedKek)
  assert.deepEqual(
    requests.map((r) => r.path),
    ["/api/auth/opaque/params", "/api/auth/srp/challenge", "/api/auth/opaque/verify"]
  )
})

test("PQ-OPAQUE signIn fails closed when pq_ake === 'xwing' has missing or malformed server_xwing_pk", async (t) => {
  setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  for (const paramsPayload of [
    { version: 1, pq_ake: "xwing" },
    { version: 1, pq_ake: "xwing", server_xwing_pk: "" },
    { version: 1, pq_ake: "xwing", server_xwing_pk: bytesToBase64(new Uint8Array(100)) },
    { version: 1, pq_ake: "xwing", server_xwing_pk: bytesToBase64(new Uint8Array(1217)) },
    { version: 1, pq_ake: "xwing", server_xwing_pk: "not-valid-base64!!!" }
  ]) {
    const requests = fakeServer({
      "/api/auth/opaque/params": () => ({ json: paramsPayload }),
      "/api/auth/srp/challenge": () => {
        throw new Error("srpChallenge must not be called when server_xwing_pk is invalid")
      }
    })

    await assert.rejects(
      signIn({ serverUrl, username: "bob@elektrine.com", password }),
      /invalid-server-xwing-pk/
    )
    assert.deepEqual(
      requests.map((r) => r.path),
      ["/api/auth/opaque/params"]
    )
  }
})

test("PQ-OPAQUE TOFU-pins xwing per origin and blocks silent downgrade to classical or 404 on subsequent signIn and official origins", async (t) => {
  const store = setupMockStorage()
  t.after(() => {
    delete globalThis.chrome
    clearAccountKeyCache()
  })

  const { createMockOpaqueServer } = await import("./test_opaque_helper.js")
  const opaqueServer = await createMockOpaqueServer(password, {
    xwingSeed: new Uint8Array(32).fill(0x55)
  })

  // 1) First PQ-OPAQUE sign-in succeeds and TOFU-pins xwing for serverUrl
  fakeServer({
    "/api/auth/opaque/params": () => ({
      json: { version: 1, pq_ake: "xwing", server_xwing_pk: opaqueServer.serverXwingPkB64 }
    }),
    "/api/auth/srp/challenge": (body) => ({ json: opaqueServer.beginAuth(body.ke1, body.pq_ct) }),
    "/api/auth/opaque/verify": (body) => {
      opaqueServer.verifyKe3(body.challenge_id, body.ke3)
      return { json: { token: "ekt_pq_1", user: { id: 101, username: "a0123456789abcd", monarch_mode: true } } }
    }
  })

  const first = await signIn({ serverUrl, username: "pq-user@elektrine.test", password })
  assert.equal(first.token, "ekt_pq_1")
  const pqPinKeys = Object.keys(store).filter((k) => k.startsWith("elektrine:opaque-pq-v1:"))
  assert.equal(pqPinKeys.length, 1)
  assert.equal(store[pqPinKeys[0]], "xwing")

  // 2) Subsequent /api/auth/opaque/params returning 404 MUST fail closed (no silent classical downgrade)
  fakeServer({
    "/api/auth/srp/challenge": () => {
      throw new Error("srpChallenge must not be called on PQ downgrade")
    }
  })
  await assert.rejects(
    signIn({ serverUrl, username: "pq-user@elektrine.test", password }),
    (err) => err.code === PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE
  )

  // 3) Subsequent /api/auth/opaque/params omitting pq_ake MUST also fail closed
  fakeServer({
    "/api/auth/opaque/params": () => ({ json: { version: 1, pq_ake: null } }),
    "/api/auth/srp/challenge": () => {
      throw new Error("srpChallenge must not be called on classical downgrade")
    }
  })
  await assert.rejects(
    signIn({ serverUrl, username: "pq-user@elektrine.test", password }),
    (err) => err.code === PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE
  )

  // 4) Official Elektrine origin fails closed on 404 /api/auth/opaque/params even before first pin
  fakeServer({
    "/api/auth/srp/challenge": () => {
      throw new Error("srpChallenge must not be called on official origin PQ downgrade")
    }
  })
  await assert.rejects(
    signIn({ serverUrl: "https://elektrine.com", username: "bob@elektrine.com", password }),
    (err) => err.code === PQ_OPAQUE_DOWNGRADE_BLOCKED_CODE
  )
})
