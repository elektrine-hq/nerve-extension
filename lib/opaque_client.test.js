import test from "node:test"
import assert from "node:assert/strict"
import { sha256 } from "./vendor/noble-hashes/sha2.js"

import { opaqueLoginFinish, opaqueLoginStart, resolveServerXwingPk } from "./opaque_client.js"
import { bytesToBase64, isOpaqueExportPayload, unwrapOpaquePayload } from "./crypto.js"
import {
  xwingDecapsulate,
  xwingEncapsulate,
  xwingEncapsulateDeterministic,
  xwingKeygenFromSeed
} from "./xwing.js"

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

const GOLDEN = {
  password: "opaque-golden-vector-password",
  blind: 0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefn,
  clientNonce: new Uint8Array(32).fill(0x33),
  clientEphemSk: 0x0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020101n,
  ke1_b64:
    "IBQjIxLeuRg7zmNjnQH68tK70lbyLS8TBiSOCrZ+Oz8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMxRLOTg9rdZrFs/Nk0DJZ87K+MvBqMFSDb2ziuK9Z9J0",
  ke2_b64:
    "wnG1JjB1qaomHHm3/OzCixH48s4MMU2b90RDvFSlbB5ERERERERERERERERERERERERERERERERERERERERERNe7Pe5TT0QKVs9q0OvX7aBnl+fhySbuo24lJYAPjca6+DmiV/ez8KSW2FAjVjIX1/TjNHARDi841jijlClO+Kq/oZeuJhPnvlSFkwqlg7LEfLUp60ThRWjgP5HlzIp2syYr+WK/u9EVy/DITl/P38BSZWhGCG/26hXAtE8wX20lVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV2jV5m4gFEC6m/1UiNLCL+21e796/F8/kzpu+JDIhTcHDUIs0VyVrp8YJRRMZq4FD5/ZZ5wc4oLzxSNPQ2XUsZnt4Dc8dt3HbEHBZgqu5o/FQmOnm4xW3DOfYbu/FXg0I=",
  ke3_b64:
    "TIHWpu4W47uYBqAaQ83SyJ7dnLJcaM83a+8myCGVMYo9rWld+xxPyUeXmlHHa1XMFNF9I9eVydP/gqC7TkWbOw==",
  export_key_hex:
    "0fb5ff61817c46bfb89ab0ebcf9a581a9b1625f6843153787741e6d3cb4663f06ef7b55b1fd9485b1a4237295b306b0b7a92fa078214092289c945caf8c5b85a",
  kek_hex: "2963f806015ca3ffe2d89f2e21dc0958c9cc844a4f80b917f73f59ed753c99ad",
  session_key_hex:
    "5eecc840e84d3cd81efc92eb559c853ee91c5a4a10c485e8028618755e1c2c52dbe4d934deb049fa9c57090b30b258457a19dfa420f762ac71d8cad3cfeddc8a"
}

test("extension WebCrypto OPAQUE matches Elixir Elektrine.Auth.Opaque golden vector and unwraps opaque-export MDK", async () => {
  const { state, ke1 } = await opaqueLoginStart(GOLDEN.password, {
    blind: GOLDEN.blind,
    clientNonce: GOLDEN.clientNonce,
    clientEphemSk: GOLDEN.clientEphemSk
  })
  assert.equal(ke1, GOLDEN.ke1_b64)

  const finished = await opaqueLoginFinish(state, GOLDEN.ke2_b64)
  assert.equal(finished.ke3, GOLDEN.ke3_b64)
  assert.equal(bytesToHex(finished.exportKey), GOLDEN.export_key_hex)
  assert.equal(bytesToHex(finished.kek), GOLDEN.kek_hex)
  assert.equal(bytesToHex(finished.sessionKey), GOLDEN.session_key_hex)

  // Wrap a random MDK with account_key.js opaque-export AAD and unwrap via extension
  const mdk = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aad = new TextEncoder().encode(JSON.stringify(["elektrine:vault-mdk", 3, "opaque-export", 2]))
  const aesKey = await crypto.subtle.importKey("raw", finished.kek, { name: "AES-GCM" }, false, [
    "encrypt"
  ])
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, mdk)
  )
  const payload = {
    version: 3,
    algorithm: "AES-GCM",
    kdf: "opaque-export",
    opaque_version: 2,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ct)
  }
  assert.equal(isOpaqueExportPayload(payload), true)
  const unwrapped = await unwrapOpaquePayload(payload, finished.kek)
  assert.deepEqual(unwrapped, mdk)
  assert.equal(state.passwordBytes.every((b) => b === 0), true)
})

test("extension CFRG X-Wing matches Rust/Elixir bit-for-bit", () => {
  const seed = new Uint8Array(32).fill(0x42)
  const eseed = new Uint8Array(64).fill(0x99)
  const kp = xwingKeygenFromSeed(seed)
  assert.equal(kp.publicKey.length, 1216)

  const { ciphertext, sharedSecret } = xwingEncapsulateDeterministic(kp.publicKey, eseed)
  assert.equal(ciphertext.length, 1120)
  assert.equal(sharedSecret.length, 32)
  assert.deepEqual(xwingDecapsulate(ciphertext, kp), sharedSecret)

  assert.equal(
    bytesToHex(sha256(kp.publicKey)),
    "7d710330a772125b75ce0175d359fb345afef6fa87a47596ccd75116ffb61056"
  )
  assert.equal(
    bytesToHex(sha256(ciphertext)),
    "c7d6f860fe193754a10172dee072543fbeeaf025cedc3dc728e9d92f5d425fb3"
  )
  assert.equal(
    bytesToHex(sharedSecret),
    "5233375b10fde1df18b27e1994494e5340525e9af6feb7fd688e2dcbcb7432d7"
  )

  const rnd = xwingEncapsulate(kp.publicKey)
  assert.deepEqual(xwingDecapsulate(rnd.ciphertext, seed), rnd.sharedSecret)

  const tamperedM = new Uint8Array(rnd.ciphertext)
  tamperedM[0] ^= 0xff
  assert.notDeepEqual(xwingDecapsulate(tamperedM, kp), rnd.sharedSecret)

  const tamperedX = new Uint8Array(rnd.ciphertext)
  tamperedX[1088] ^= 0x01
  assert.notDeepEqual(xwingDecapsulate(tamperedX, kp), rnd.sharedSecret)

  const zeroX = new Uint8Array(rnd.ciphertext)
  zeroX.fill(0, 1088)
  assert.throws(() => xwingDecapsulate(zeroX, kp), /low-order-x25519-shared-secret/)
})

test("extension PQ-OPAQUE (X-Wing + Ristretto255 3DH) matches Elixir Elektrine.Auth.Opaque bit-for-bit", async () => {
  const PQ_GOLDEN = {
    password: "opaque-golden-vector-password",
    blind: 0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefn,
    clientNonce: new Uint8Array(32).fill(0x33),
    clientEphemSk: 0x0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020101n,
    xwingEseed: new Uint8Array(64).fill(0x99),
    server_xwing_pk_b64:
      "Qky4mGNkcmmgKxFecDbDKkDHhGMJTaROYXSeA5o/6vewo4PNf2E0KVFymOtn8KNrFbIyEIyyJbi3uyI7lNk366YZCrfBwygcqENZh6tj/QiBS0qXnDOZdzGuSktXMhiqZ+c/UzZPgCe0OHQucCWo5zvAKddyKqqoutrLnSCH7dN51aIy9fUpX1oVrUh16Op/evQmszl8F6KXUadv5lxu9hEzenHMUyZN62CJ4pcF/aVJPvg0mjbO3KOajdKvvqtW8KwK7uSQngx3e8KRN5VB2xHDhIA9veq/qEQwVXtb51IZo+NPV2Gpy5fM4/S635WXFWtTOySy3wMxXtxROgQy5rxhalJwJ7pWEMLDR+ueYgMZ2Qg7csNSaOkqAUifY3Arg1q5cxgpfZMU8yvPaHWP4KCZXAC8NNjD4Ft53/xaTjW5Blln6AdNZfcRkvZ1rvlMszcpvBJLsLe22XqyC3ZBENIEfiCQnSaQ1LRuVyEUP9CgucYFe/WHp8GPa9GA0VxLGAp7aQi7gjwQENQQgZU2ALukKWmyVtMUuXhEd5vK58F2R1XDoCpFniaKslcPP/kwz+LEXaw1eyQ3WxgTYJAATqKZ79fDwWZ44oi2D0ey+KJYvJGcPxET8QREhSIGOCx5LcE14isKo2p848UQA2yrXRpty1pKmaHE/cupM1FfptVnY0Ck3nK+XxhUEdl1lBhvdjhSn/Fo/Mu1t0VhpJB8LYI9XAszhOXFuaik/NRFhxkorYYrlOtgdjsJn2kCJKoTstoydsQ7iro5PAWZ3nOmJBI+tAda8bOR2KA2O0uDNcWuitEfc6ZB14aOm0eRYWF9CKRR43AiStGth4uHyPgDrmUkb3TMQPhkbJk4jGRTxRDHF+i6IDSdl+i/idlyZUeUwSIYZ1wd9hGqXAsK7oUDkYlzTxBClUys6RjGamM/8lFRQgNlewdvcfrM+taFugZy6wcq3HczVgllYQOEYQWwcKCr8hIJdDcVyoAk0VWUCWSqgQM9Isq3qkO/YmaOvaWKMgzJIEwuiIurspednqat79NkeyRDq0qQnYsOoYuD46x8ZLFUzZLLxgNHtSyPe0dmBhS1l9O6qlzA8KuCxOIYSVxYIMiEIYq7GFCI6eMvQkBRkSV70IJuNGp30ykHWGmgTOYgedbIy0w8aVQ7gTC+X+W7opTB1llG0spp4hNH+vdIDitaTOtI8SCEFkSuNAM4n7OoSVfFBTzEjOGqGbGoHXmSdtFgnHFMICFrpCbKLkwZmpl3N9GuLKU7DktjqsOy1LWkSyiy26JRSMOVbFMYhyGH7CCE0ka5mboJdZBdStNOoTyWv1GDDLjGU4e3WUpIR5Rkr3UazezNXOywcspxiGTIwxGfWXA9UkRp/FaQDdnDMRI7L9GdZGSU9tWu/vQGgwuEc+Vj84RdBfnPyIRrBWOT2ZmzGvI08lccTuUcdZhsRdBYGXpe/3SUyXcWaweoZUJ5CNWplVkPPdHESbosO/IXnSG8WIkd5hjMKhQOrmgGlxBWiQOT0DujMDq4IDc+c8y0F+Gk25f77Htr54XCNz9c03YxKLrLcyzIlsEeZ6wKvwdqQKgLs05IXDsIJqAUyxVPmEVI31bOm6RqyxgmQA==",
    pq_ct_b64:
      "ZANflj0qHYJZuDX5zmA4eNtdIjpwrEFfoCH+P8my9Uf+2uNN8av2nIC7HcmlTjhstbWVEXCFih+mSeuOkMdZtj5xqEWVmaLT6bbEpCuMvYVQfHu9KTyNkcSoij26l47HZsqvmo7w+bAyx87SDglU6JCVdExZqHDHCvSnbBbn9TjyZ4iBtNOUKrjrsFjKiLPxQD2/nifb2WFbFNMuEv0ozEVcal1dwi6SuLFLo54rsX005HWET6ffW0JAeOstfDiq78a7ite4M8i34kgjU9mddzT/vvOSQFvC3SuvSdCUhJ+fccqu8nebl1sEQuOWSiYFL77RTUhQPKGWd9JmqHVp/qquLj31Gpu9/D+M4v/1V91PU93gXQMKOA07E+CUsDEKoAUSYpaDwnXAShYF7ZarnVNeG3dPQ8E3v4XHmu/gNJ55wzjz2gZN2hHiMonAJ9Avf5LktgkavFzCeWOA7H4C4+toRK4oWB3XN7oZZCH/ySjLX1rxuppmCUiBtUYkKX6S0DFrdcFPKR2Ey0Sg/6mgiql/8j2cl9/H+YEkYsGZliIGvJAyL0ih+CqzqCWZFaXzd6CG3lUE7phw63LXj5vSnYTXWFbZoRyJlnqmsgvOpnxRR4jBUWk52wD7DfVf6Q3cdZxipOLqiQmtwEtpqR5UICL3B7K6O4vDPvvqfaj0O0Fv9lQ1EUMCI6lt+rMkvF/dMG4vpQdkVK1dmDokl10Kw0SJB7Ti94uH3X8UEWMYez0ekvkAJWf0pVuWOV1eIXK4pfAZaxiU1m+T7/tWMYPugVQrUirQUVxHPcRhLJNAVVbEskFDLgZZr1UKxLrBppeyM/vtrJnoabnympmaoXyfOf3hazqZ/HpjS47X9EpFyVMXRGj/RL3U4ZtVZuHgbgfTYERtVz5KpF89RTmfQYP2N6e+JBdYgxNBk1cELNCMNW8n/oZbptBcx/wj4KXcz6xpTC6v9uEIzpvRuqWN63xhyNmlRZB1BhmAN3PTXZq//txq0gubyg6BvsdDVyA20EBJJUfQUa2UvVcpD9vei59SyLUly+1nS6OhyVWq77xmQ0xLFsseGJDPvy4+3SSjt8n0SFw0MC7KkunKui8nzHwwi2IBklUKcYvvKJ7tqKn+SEFjMS/1FiIjX5qjyt17k+bEr0Y68sFonylQgOEIfpKLGgKZ8LCt+4E5/C9tmxW/xi5VkUfjZWs/Er9XargJ67MNv1HEBV5W0N1XefP63a8RoHr6y6M+SJLS7tn7jg8nWndY1Y3FHcMSRofr5v+q+0TNXFpPa/9e1eJg6p33j6CvuhrjIhrEJt34AgXey6Z5xwXpu9ngzHLhoRkwp4NTFM+Q8loWxXiD48p4jPjwCajlbxs8UMxJbXeJbdsRreXSpmyNNa5CM+X6KcWsONGsR1VzhvZStUc1aLjEqa75OvsZvz3Imxlhfq5sjC5sjl2P9Ta6GTg2z/H06GbBOXFdMGQI0mp2921jijmvwQAQhNJUEQ==",
    ke1_b64:
      "IBQjIxLeuRg7zmNjnQH68tK70lbyLS8TBiSOCrZ+Oz8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMxRLOTg9rdZrFs/Nk0DJZ87K+MvBqMFSDb2ziuK9Z9J0",
    ke2_b64:
      "3p/aPXkcKw6ZH4HkZCimJ1iuktd7kTA1aJkfMlORiABVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVYyDdHKGUIbQdB7FCZasVGTU/ekoondcPaFcyPX+okib6KKhTPPtHRVKhip99+8UsDIZOSn7tSVTbc7fNMoUH9Pn4fD9uE8Ki0YOcZcv7RK8i03DvtkeuHKppafQ7BOJ1ZRHjicph/iJ02jOcJBtQgZRj/1sg6PtCp0X8iLbtPRsREREREREREREREREREREREREREREREREREREREREREQe+gmACsS2JYwBzq2GL1r4Y/oCfSyzirFf/0Hk1+zMYm2fRN29wO/2vIaRDgDyujQQF3uWeP5/EkxEgxEazqnqoqh3D/bRcr+xClHwGrrfz4q5kzuvzTB3a2TS2/3rgNE=",
    ke3_b64:
      "AOR+gRdEVje4IEolIDuAos8rnqpW38Pyf04l8w4rPN6VVUQoBC6EKLvo3+6MzrADML54y6DjCSP0CT4SGyGWZg==",
    session_key_hex:
      "476d0a04a17cf19b562a9fbe7f009bfaab2d7432ef4a88ba9cdf1f418b338bd3f2069b5aabd8dcd1dadf259b45996cfd45dc450a026a82df66380028dd79a19c",
    export_key_hex:
      "a1657fe8f1dcf57df7d67da986d1aad1d7448bdfe326609971d87eb9eabc77766f116abdfae7bf3448d6ee0dee456402275af848a56c5c8f29daf17d0801cf1e",
    kek_hex: "3f8c6d702948dd35ff1f0505cd27a2fe4962ccb6037845add2243288fb7672c2"
  }

  const { state, ke1, pqCt } = await opaqueLoginStart(PQ_GOLDEN.password, {
    blind: PQ_GOLDEN.blind,
    clientNonce: PQ_GOLDEN.clientNonce,
    clientEphemSk: PQ_GOLDEN.clientEphemSk,
    serverXwingPk: PQ_GOLDEN.server_xwing_pk_b64,
    xwingEseed: PQ_GOLDEN.xwingEseed
  })
  assert.equal(ke1, PQ_GOLDEN.ke1_b64)
  assert.equal(pqCt, PQ_GOLDEN.pq_ct_b64)

  const finished = await opaqueLoginFinish(state, PQ_GOLDEN.ke2_b64)
  assert.equal(finished.ke3, PQ_GOLDEN.ke3_b64)
  assert.equal(finished.pqAke, true)
  assert.equal(bytesToHex(finished.sessionKey), PQ_GOLDEN.session_key_hex)
  assert.equal(bytesToHex(finished.exportKey), PQ_GOLDEN.export_key_hex)
  assert.equal(bytesToHex(finished.kek), PQ_GOLDEN.kek_hex)
  assert.equal(state.passwordBytes.every((b) => b === 0), true)
  assert.equal(state.pqCtx.ss.every((b) => b === 0), true)

  // Classical client (without pqCt) MUST reject PQ server KE2
  const { state: classicalState, pqCt: nullPqCt } = await opaqueLoginStart(PQ_GOLDEN.password, {
    blind: PQ_GOLDEN.blind,
    clientNonce: PQ_GOLDEN.clientNonce,
    clientEphemSk: PQ_GOLDEN.clientEphemSk
  })
  assert.equal(nullPqCt, null)
  await assert.rejects(
    () => opaqueLoginFinish(classicalState, PQ_GOLDEN.ke2_b64),
    /opaque-invalid-server-proof/
  )
  assert.equal(classicalState.passwordBytes.every((b) => b === 0), true)
})

test("resolveServerXwingPk and opaqueLoginStart fail closed on malformed X-Wing public keys", async () => {
  assert.equal(resolveServerXwingPk(null), null)
  assert.equal(resolveServerXwingPk({ version: 1 }), null)
  assert.equal(resolveServerXwingPk({ pq_ake: "none", server_xwing_pk: "abc" }), null)

  assert.throws(() => resolveServerXwingPk({ pq_ake: "xwing" }), /invalid-server-xwing-pk/)
  assert.throws(
    () => resolveServerXwingPk({ pq_ake: "xwing", server_xwing_pk: "" }),
    /invalid-server-xwing-pk/
  )
  assert.throws(
    () => resolveServerXwingPk({ pq_ake: "xwing", server_xwing_pk: bytesToBase64(new Uint8Array(100)) }),
    /invalid-server-xwing-pk/
  )

  await assert.rejects(
    () => opaqueLoginStart("pw", { serverXwingPk: new Uint8Array(100) }),
    /invalid-server-xwing-pk/
  )
  await assert.rejects(
    () => opaqueLoginStart("pw", { serverXwingPk: null, requireXwing: true }),
    /invalid-server-xwing-pk/
  )

  // Invalid ML-KEM-768 modulus (>= 3329) and low-order X25519 key still reject
  const badModulus = new Uint8Array(1216).fill(0xff)
  await assert.rejects(
    () => opaqueLoginStart("pw", { serverXwingPk: badModulus }),
    /invalid-mlkem-public-key/
  )

  const validPk = xwingKeygenFromSeed(new Uint8Array(32).fill(0x42)).publicKey
  const lowOrderX25519 = new Uint8Array(validPk)
  lowOrderX25519.fill(0, 1184)
  await assert.rejects(
    () => opaqueLoginStart("pw", { serverXwingPk: lowOrderX25519 }),
    /low-order-x25519-shared-secret/
  )
})
