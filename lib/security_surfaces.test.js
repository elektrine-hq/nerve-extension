import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import test from "node:test"
import { fileURLToPath } from "node:url"

import {
  allowedRemoteFileUrl,
  fetchRemoteFile,
  readResponseBytesWithinLimit
} from "./remote_file.js"
import {
  bestUriMatch,
  entryAllowedForPage,
  findExistingEntry,
  rankEntries,
  subdomainBase
} from "./entry_match.js"
import { rpIdAllowed } from "./passkey.js"
import { isPublicSuffix, registrableDomain } from "./psl.js"

const rootDir = join(dirname(fileURLToPath(import.meta.url)), "..")

test("allowedRemoteFileUrl permits only public https:// URLs and rejects loopback, .localhost, and private IPs", async () => {
  // Valid public https URLs
  assert.equal(allowedRemoteFileUrl("https://cdn.elektrine.com/report.pdf"), true)
  assert.equal(allowedRemoteFileUrl("https://8.8.8.8/dns.json"), true)
  assert.equal(allowedRemoteFileUrl("https://[2606:4700:4700::1111]/asset.png"), true)

  // Cleartext http or non-https schemes
  assert.equal(allowedRemoteFileUrl("http://cdn.elektrine.com/report.pdf"), false)
  assert.equal(allowedRemoteFileUrl("http://localhost:4000/secret"), false)
  assert.equal(allowedRemoteFileUrl("http://127.0.0.1:8080/secret"), false)
  assert.equal(allowedRemoteFileUrl("http://[::1]:8080/secret"), false)
  assert.equal(allowedRemoteFileUrl("file:///etc/passwd"), false)
  assert.equal(allowedRemoteFileUrl("data:text/plain,hello"), false)

  // Loopback & local hostnames over https
  assert.equal(allowedRemoteFileUrl("https://localhost/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://app.localhost/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://printer.local/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://127.0.0.1/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://127.255.255.254/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://0.0.0.0/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://[::1]/secret"), false)
  assert.equal(allowedRemoteFileUrl("https://[::]/secret"), false)

  // RFC1918, CGNAT, link-local / cloud metadata, multicast
  assert.equal(allowedRemoteFileUrl("https://10.0.0.1/a"), false)
  assert.equal(allowedRemoteFileUrl("https://172.16.0.1/a"), false)
  assert.equal(allowedRemoteFileUrl("https://172.31.255.255/a"), false)
  assert.equal(allowedRemoteFileUrl("https://172.32.0.1/a"), true)
  assert.equal(allowedRemoteFileUrl("https://192.168.1.10/a"), false)
  assert.equal(allowedRemoteFileUrl("https://169.254.169.254/latest/meta-data/"), false)
  assert.equal(allowedRemoteFileUrl("https://100.64.0.1/a"), false)

  // IPv6 ULA, link-local, IPv4-mapped loopback/private
  assert.equal(allowedRemoteFileUrl("https://[fc00::1]/a"), false)
  assert.equal(allowedRemoteFileUrl("https://[fd12:3456:789a::1]/a"), false)
  assert.equal(allowedRemoteFileUrl("https://[fe80::1]/a"), false)
  assert.equal(allowedRemoteFileUrl("https://[::ffff:127.0.0.1]/a"), false)
  assert.equal(allowedRemoteFileUrl("https://[::ffff:10.0.0.1]/a"), false)
  assert.equal(allowedRemoteFileUrl("https://[::ffff:192.168.0.1]/a"), false)

  // Redirect to loopback is blocked BEFORE fetching loopback
  const fetchedUrls = []
  globalThis.fetch = async (url) => {
    fetchedUrls.push(url)
    return {
      ok: false,
      status: 302,
      headers: new Headers({ location: "https://127.0.0.1:8443/internal" })
    }
  }
  await assert.rejects(fetchRemoteFile("https://cdn.example.com/file.png"), /public https/)
  assert.deepEqual(fetchedUrls, ["https://cdn.example.com/file.png"])
})

test("fetchRemoteFile enforces request timeout and readResponseBytesWithinLimit cancels streaming oversized bodies", async () => {
  // 1) Request timeout aborts a stalled fetch
  globalThis.fetch = async (_url, init) =>
    new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason || new Error("aborted")))
    })

  await assert.rejects(
    fetchRemoteFile("https://cdn.example.com/slow.bin", { timeoutMs: 25 }),
    /Timed out/i
  )

  // 2) Streaming response without Content-Length cancels immediately upon exceeding maxBytes
  let cancelled = false
  let chunksPulled = 0
  const stream = new ReadableStream({
    pull(controller) {
      chunksPulled += 1
      controller.enqueue(new Uint8Array(600))
    },
    cancel() {
      cancelled = true
    }
  })

  const fakeResponse = {
    ok: true,
    status: 200,
    headers: new Headers(),
    body: stream
  }

  await assert.rejects(readResponseBytesWithinLimit(fakeResponse, 1024), /too large/i)
  assert.equal(cancelled, true)
  assert.ok(chunksPulled <= 2, `expected stream to cancel by chunk 2, got ${chunksPulled}`)

  // 3) Valid streaming response within limit concatenates chunks accurately
  const okStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array([1, 2, 3]))
      controller.enqueue(new Uint8Array([4, 5]))
      controller.close()
    }
  })
  const okBytes = await readResponseBytesWithinLimit(
    { ok: true, status: 200, headers: new Headers(), body: okStream },
    1024
  )
  assert.deepEqual(Array.from(okBytes), [1, 2, 3, 4, 5])
})

test("entry_match enforces host prerequisite in findExistingEntry, PSL in subdomainBase, port/scheme in host mode, and URI match on empty query", () => {
  const entries = [
    { id: 1, title: "My Bank", login_username: "ada@elektrine.com", website: "https://bank.example.com" },
    { id: 2, title: "Mail", login_username: "ada@elektrine.com", website: "https://mail.example.com" }
  ]

  // 1) findExistingEntry NEVER matches an unrelated host even when username and title match!
  assert.equal(
    findExistingEntry(entries, {
      username: "ada@elektrine.com",
      website: "https://evil-phish.org",
      submitUrl: "https://evil-phish.org/login"
    }),
    null
  )
  assert.equal(
    findExistingEntry(entries, {
      username: "ada@elektrine.com",
      submitUrl: "https://bank.example.com/login"
    })?.id,
    1
  )

  // 2) subdomainBase consults PUBLIC_SUFFIX_LIST so public suffixes never match across tenants
  assert.equal(subdomainBase("github.io"), false)
  assert.equal(subdomainBase("co.uk"), false)
  assert.equal(subdomainBase("vercel.app"), false)
  assert.equal(subdomainBase("alice.github.io"), true)
  assert.equal(subdomainBase("example.co.uk"), true)

  assert.equal(
    bestUriMatch({ website: "https://github.io", match: "subdomains" }, "https://alice.github.io/login"),
    null
  )
  assert.equal(
    bestUriMatch({ website: "https://alice.github.io", match: "subdomains" }, "https://bob.github.io/login"),
    null
  )
  assert.equal(
    bestUriMatch({ website: "https://alice.github.io", match: "subdomains" }, "https://app.alice.github.io/login"),
    "subdomain"
  )

  // 3) "host" match mode enforces port equality and forbids https -> http downgrade
  const httpsEntry = { website: "https://app.example.com" }
  assert.equal(entryAllowedForPage(httpsEntry, "https://app.example.com/login"), true)
  assert.equal(entryAllowedForPage(httpsEntry, "https://app.example.com:8443/login"), false)
  assert.equal(entryAllowedForPage(httpsEntry, "http://app.example.com/login"), false)

  const portEntry = { website: "http://localhost:4000" }
  assert.equal(entryAllowedForPage(portEntry, "http://localhost:4000/login"), true)
  assert.equal(entryAllowedForPage(portEntry, "http://localhost:3000/login"), false)

  // 4) rankEntries requires Boolean(match) when query === ""
  assert.deepEqual(rankEntries(entries, "https://unrelated.example.org/login", ""), [])
  assert.deepEqual(
    rankEntries(entries, "https://bank.example.com/login", "").map((r) => r.entry.id),
    [1]
  )
})

test("form_fields isVisible rejects opacity <= 0.05, tiny rects (<8px), inert, hidden, and offscreen traps", async (t) => {
  await import("../content/form_fill.js")
  await import("../content/form_fields.js")

  class FakeInput {
    constructor({ name, opacity = "1", width = 160, height = 32, left = 10, top = 10, inert = false, hidden = false, parent = null }) {
      this.tagName = "INPUT"
      this.name = name
      this.id = ""
      this.disabled = false
      this.readOnly = false
      this.inert = inert
      this.hidden = hidden
      this.parentElement = parent
      this.maxLength = -1
      this.labels = []
      this.value = ""
      this._style = { visibility: "visible", display: "block", opacity }
      this._rect = { width, height, left, top, right: left + width, bottom: top + height }
    }
    getAttribute(attr) {
      if (attr === "name") return this.name
      if (attr === "type") return "text"
      return ""
    }
    closest() {
      return null
    }
    getBoundingClientRect() {
      return this._rect
    }
    dispatchEvent() {}
  }

  globalThis.HTMLInputElement = FakeInput
  globalThis.HTMLSelectElement = class {}
  globalThis.HTMLTextAreaElement = class {}
  globalThis.HTMLFormElement = class {}
  globalThis.window = {
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle: (el) => el._style
  }

  const controls = []
  globalThis.document = {
    documentElement: { lang: "en", clientWidth: 1280, clientHeight: 800 },
    forms: [],
    contains: () => true,
    querySelectorAll: () => controls
  }

  t.after(() => {
    delete globalThis.HTMLInputElement
    delete globalThis.HTMLSelectElement
    delete globalThis.HTMLTextAreaElement
    delete globalThis.HTMLFormElement
    delete globalThis.window
    delete globalThis.document
  })

  const fields = globalThis.nerveContent.formFields()

  const visibleNumber = new FakeInput({ name: "cardNumber" })
  const zeroOpacityCvv = new FakeInput({ name: "cvc", opacity: "0" })
  const lowOpacityName = new FakeInput({ name: "cardholder", opacity: "0.05" })
  const tinyTrap = new FakeInput({ name: "expMonth", width: 2, height: 2 })
  const inertTrap = new FakeInput({ name: "expYear", inert: true })
  const offscreenTrap = new FakeInput({ name: "cvc", left: -500, top: -500 })
  const hiddenParent = { inert: false, hidden: false, parentElement: null, _style: { display: "block", visibility: "visible", opacity: "0.01" } }
  const childOfTransparentParent = new FakeInput({ name: "cardholder", parent: hiddenParent })

  assert.equal(fields.isVisible(visibleNumber), true)
  assert.equal(fields.isVisible(zeroOpacityCvv), false)
  assert.equal(fields.isVisible(lowOpacityName), false)
  assert.equal(fields.isVisible(tinyTrap), false)
  assert.equal(fields.isVisible(inertTrap), false)
  assert.equal(fields.isVisible(offscreenTrap), false)
  assert.equal(fields.isVisible(childOfTransparentParent), false)

  controls.push(
    visibleNumber,
    zeroOpacityCvv,
    lowOpacityName,
    tinyTrap,
    inertTrap,
    offscreenTrap,
    childOfTransparentParent
  )

  const filledCount = fields.fillItem("card", {
    cardholder: "Ada Lovelace",
    number: "4111 2222 3333 4444",
    exp_month: "09",
    exp_year: "2029",
    code: "999"
  })

  assert.equal(filledCount, 1)
  assert.equal(visibleNumber.value, "4111222233334444")
  assert.equal(zeroOpacityCvv.value, "")
  assert.equal(lowOpacityName.value, "")
  assert.equal(tinyTrap.value, "")
  assert.equal(inertTrap.value, "")
  assert.equal(offscreenTrap.value, "")
  assert.equal(childOfTransparentParent.value, "")
})

test("pairing_content.js keeps pairing_secret out of DOM until a trusted click submits the top-level form", () => {
  const scriptSource = readFileSync(join(rootDir, "pairing_content.js"), "utf8")
  const secretHex = "a".repeat(64)

  const secretInput = { value: "" }
  let buttonClickHandler = null
  let formSubmitHandler = null
  let submitted = false

  const button = {
    disabled: true,
    addEventListener(type, fn) {
      if (type === "click") buttonClickHandler = fn
    }
  }
  const form = {
    querySelector(sel) {
      if (sel === 'input[name="pairing_secret"]') return secretInput
      if (sel === 'button[type="submit"]') return button
      return null
    },
    addEventListener(type, fn) {
      if (type === "submit") formSubmitHandler = fn
    }
  }

  class MockHTMLFormElement {}
  MockHTMLFormElement.prototype.submit = function submit() {
    submitted = true
  }

  const mockWindow = {
    location: {
      pathname: "/account/nerve/extension/connect",
      search: `?pairing_id=${"b".repeat(32)}`,
      origin: "https://elektrine.test"
    },
    addEventListener() {},
    removeEventListener() {},
    postMessage() {}
  }
  mockWindow.top = mockWindow

  const mockDocument = {
    querySelector(sel) {
      if (sel === "form[data-nerve-pairing]") return form
      return null
    }
  }

  const mockChrome = {
    runtime: {
      lastError: null,
      sendMessage(msg, cb) {
        if (msg.type === "nerve-pairing:secret") {
          cb({ ok: true, pairingSecret: secretHex })
        }
      }
    }
  }

  const runner = new Function(
    "window",
    "document",
    "chrome",
    "HTMLFormElement",
    "URLSearchParams",
    "crypto",
    "setTimeout",
    "clearTimeout",
    scriptSource
  )

  runner(
    mockWindow,
    mockDocument,
    mockChrome,
    MockHTMLFormElement,
    URLSearchParams,
    globalThis.crypto,
    (fn) => {
      fn()
      return 1
    },
    () => {}
  )

  // 1) Immediately after load, button is enabled, but secretInput.value is STILL empty!
  assert.equal(button.disabled, false)
  assert.equal(secretInput.value, "")

  // 2) Scripted submit without trusted click does NOT populate secret or submit!
  formSubmitHandler({ preventDefault() {} })
  assert.equal(secretInput.value, "")
  assert.equal(submitted, false)

  // 3) Untrusted click (isTrusted: false) does NOT arm submission!
  buttonClickHandler({ isTrusted: false })
  formSubmitHandler({ preventDefault() {} })
  assert.equal(secretInput.value, "")
  assert.equal(submitted, false)

  // 4) Trusted user click arms submission, populates secret, and submits!
  buttonClickHandler({ isTrusted: true })
  formSubmitHandler({ preventDefault() {} })
  assert.equal(secretInput.value, secretHex)
  assert.equal(submitted, true)
})

test("entry_match prefix mode enforces path-segment boundaries", () => {
  const entry = {
    id: 10,
    title: "Alice Profile",
    website: "https://example.com/alice",
    match: "prefix"
  }
  assert.equal(bestUriMatch(entry, "https://example.com/alice"), "prefix")
  assert.equal(bestUriMatch(entry, "https://example.com/alice/"), "prefix")
  assert.equal(bestUriMatch(entry, "https://example.com/alice/settings"), "prefix")
  assert.equal(bestUriMatch(entry, "https://example.com/alice?tab=1"), "prefix")
  assert.equal(bestUriMatch(entry, "https://example.com/alice-evil"), null)
  assert.equal(bestUriMatch(entry, "https://example.com/alice2"), null)

  const trailingSlashEntry = {
    id: 11,
    title: "Alice Dir",
    website: "https://example.com/alice/",
    match: "prefix"
  }
  assert.equal(bestUriMatch(trailingSlashEntry, "https://example.com/alice/sub"), "prefix")
  assert.equal(bestUriMatch(trailingSlashEntry, "https://example.com/alice-evil"), null)
})

test("form_fields and login_fields isVisible reject self clipPath, opacity < 0.5, and occluded inputs via elementsFromPoint", async (t) => {
  await import("../content/form_fill.js")
  await import("../content/form_fields.js")
  await import("../content/login_fields.js")

  class FakeInput {
    constructor({ name, type = "text", opacity = "1", clipPath = "none", width = 160, height = 32, left = 10, top = 10 }) {
      this.tagName = "INPUT"
      this.type = type
      this.name = name
      this.id = name
      this.disabled = false
      this.readOnly = false
      this.hidden = false
      this.inert = false
      this.parentElement = null
      this.labels = []
      this._style = { display: "block", visibility: "visible", opacity, clipPath }
      this._rect = { width, height, left, top, right: left + width, bottom: top + height }
    }
    getAttribute(k) {
      if (k === "type") return this.type
      if (k === "name") return this.name
      return null
    }
    getBoundingClientRect() {
      return this._rect
    }
    closest() {
      return null
    }
    contains(other) {
      return other === this
    }
  }

  const prev = {
    window: globalThis.window,
    document: globalThis.document,
    HTMLInputElement: globalThis.HTMLInputElement,
    HTMLSelectElement: globalThis.HTMLSelectElement,
    HTMLTextAreaElement: globalThis.HTMLTextAreaElement
  }
  t.after(() => Object.assign(globalThis, prev))

  const overlayDiv = { tagName: "DIV", id: "evil-overlay" }
  const occludedInput = new FakeInput({ name: "occluded", type: "password" })
  const clippedInput = new FakeInput({ name: "clipped", type: "password", clipPath: "inset(50%)" })
  const translucentInput = new FakeInput({ name: "translucent", type: "password", opacity: "0.2" })
  const clearInput = new FakeInput({ name: "clear", type: "password", opacity: "0.9" })

  globalThis.HTMLInputElement = FakeInput
  globalThis.HTMLSelectElement = class {}
  globalThis.HTMLTextAreaElement = class {}
  globalThis.window = {
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle: (el) => el._style
  }
  globalThis.document = {
    forms: [],
    documentElement: { clientWidth: 1280, clientHeight: 800 },
    elementsFromPoint: (cx, cy) => {
      if (cx > 0 && cy > 0 && globalThis.__testOcclude) return [overlayDiv, occludedInput]
      return [clearInput]
    },
    querySelectorAll: () => [clearInput, clippedInput, translucentInput, occludedInput]
  }

  const formFields = globalThis.nerveContent.formFields()
  const loginFields = globalThis.nerveContent.loginFields({ activeField: () => null })

  globalThis.__testOcclude = false
  assert.equal(formFields.isVisible(clearInput), true)
  assert.equal(formFields.isVisible(clippedInput), false)
  assert.equal(formFields.isVisible(translucentInput), false)

  // Verify login_fields.findPasswordField ignores clipped, translucent, and occluded password fields
  globalThis.__testOcclude = true
  assert.equal(formFields.isVisible(occludedInput), false)
  assert.equal(loginFields.findPasswordField({ form: globalThis.document }), null)

  globalThis.__testOcclude = false
  assert.equal(loginFields.findPasswordField({ form: globalThis.document }), clearInput)
  delete globalThis.__testOcclude
})

test("form_fields and login_fields isVisible reject filter, maskImage, legacy clip, zero-alpha color, fontSize 0px, and opaque covering labels", async (t) => {
  await import("../content/form_fill.js")
  await import("../content/form_fields.js")
  await import("../content/login_fields.js")

  class FakeInput {
    constructor({ name, type = "password", style = {}, parent = null, labels = [] }) {
      this.tagName = "INPUT"
      this.type = type
      this.name = name
      this.id = name
      this.disabled = false
      this.readOnly = false
      this.hidden = false
      this.inert = false
      this.parentElement = parent
      this.labels = labels
      this._style = { display: "block", visibility: "visible", opacity: "1", ...style }
      this._rect = { width: 160, height: 32, left: 10, top: 10, right: 170, bottom: 42 }
    }
    getAttribute(k) {
      if (k === "type") return this.type
      if (k === "name") return this.name
      return null
    }
    getBoundingClientRect() {
      return this._rect
    }
    closest() {
      return null
    }
    contains(other) {
      return other === this
    }
  }

  const prev = {
    window: globalThis.window,
    document: globalThis.document,
    HTMLInputElement: globalThis.HTMLInputElement,
    HTMLSelectElement: globalThis.HTMLSelectElement,
    HTMLTextAreaElement: globalThis.HTMLTextAreaElement
  }
  t.after(() => Object.assign(globalThis, prev))

  let currentStack = []
  globalThis.HTMLInputElement = FakeInput
  globalThis.HTMLSelectElement = class {}
  globalThis.HTMLTextAreaElement = class {}
  globalThis.window = {
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle: (el) => el._style
  }
  globalThis.document = {
    forms: [],
    documentElement: { clientWidth: 1280, clientHeight: 800 },
    elementsFromPoint: () => currentStack,
    querySelectorAll: () => []
  }

  const formFields = globalThis.nerveContent.formFields()
  const loginFields = globalThis.nerveContent.loginFields({ activeField: () => null })

  const assertBothHidden = (el, msg) => {
    currentStack = [el]
    assert.equal(formFields.isVisible(el), false, `form_fields: ${msg}`)
    assert.equal(loginFields.validField(el), false, `login_fields: ${msg}`)
  }

  // Self CSS hiding tricks
  assertBothHidden(new FakeInput({ name: "f1", style: { filter: "opacity(0)" } }), "filter opacity(0)")
  assertBothHidden(new FakeInput({ name: "f2", style: { filter: "blur(10px)" } }), "filter blur")
  assertBothHidden(new FakeInput({ name: "m1", style: { maskImage: "linear-gradient(transparent, transparent)" } }), "maskImage")
  assertBothHidden(new FakeInput({ name: "m2", style: { webkitMaskImage: "url(#hide)" } }), "webkitMaskImage")
  assertBothHidden(new FakeInput({ name: "c1", style: { clip: "rect(0px, 0px, 0px, 0px)" } }), "legacy clip")
  assertBothHidden(new FakeInput({ name: "z1", style: { color: "rgba(0, 0, 0, 0)" } }), "zero-alpha rgba color")
  assertBothHidden(new FakeInput({ name: "z2", style: { color: "transparent" } }), "transparent color")
  assertBothHidden(new FakeInput({ name: "z3", style: { color: "rgb(0 0 0 / 0%)" } }), "slash zero-alpha color")
  assertBothHidden(new FakeInput({ name: "fs", style: { fontSize: "0px" } }), "fontSize 0px")

  // Ancestor CSS hiding tricks
  const filterParent = { inert: false, hidden: false, parentElement: null, _style: { display: "block", visibility: "visible", opacity: "1", filter: "opacity(0)" } }
  const maskParent = { inert: false, hidden: false, parentElement: null, _style: { display: "block", visibility: "visible", opacity: "1", maskImage: "linear-gradient(transparent, transparent)" } }
  const clipParent = { inert: false, hidden: false, parentElement: null, _style: { display: "block", visibility: "visible", opacity: "1", clip: "rect(0px, 0px, 0px, 0px)" } }
  assertBothHidden(new FakeInput({ name: "pf", parent: filterParent }), "ancestor filter")
  assertBothHidden(new FakeInput({ name: "pm", parent: maskParent }), "ancestor maskImage")
  assertBothHidden(new FakeInput({ name: "pc", parent: clipParent }), "ancestor legacy clip")

  // Opaque <label for="..."> covering the center of the input MUST be rejected!
  const opaqueLabel = {
    tagName: "LABEL",
    _style: { backgroundColor: "rgb(255, 255, 255)", backgroundImage: "none" },
    contains: () => false
  }
  const inputUnderOpaqueLabel = new FakeInput({ name: "lbl_opaque", labels: [opaqueLabel] })
  currentStack = [opaqueLabel, inputUnderOpaqueLabel]
  assert.equal(formFields.isVisible(inputUnderOpaqueLabel), false)
  assert.equal(loginFields.validField(inputUnderOpaqueLabel), false)

  // Transparent floating <label for="..."> covering the input center is allowed
  const transparentLabel = {
    tagName: "LABEL",
    _style: { backgroundColor: "rgba(0, 0, 0, 0)", backgroundImage: "none" },
    contains: () => false
  }
  const inputUnderFloatingLabel = new FakeInput({ name: "lbl_float", labels: [transparentLabel] })
  currentStack = [transparentLabel, inputUnderFloatingLabel]
  assert.equal(formFields.isVisible(inputUnderFloatingLabel), true)
  assert.equal(loginFields.validField(inputUnderFloatingLabel), true)
})

test("PSL registrableDomain, WebAuthn rpIdAllowed, and subdomain autofill enforce multi-label, wildcard, and exception PSL boundaries", () => {
  // 1) registrableDomain + isPublicSuffix handle multi-label suffixes, wildcards, and exceptions
  assert.equal(isPublicSuffix("app.render.com"), true)
  assert.equal(isPublicSuffix("render.com"), false)
  assert.equal(registrableDomain("render.com"), "render.com")
  assert.equal(registrableDomain("attacker.app.render.com"), "attacker.app.render.com")
  assert.equal(registrableDomain("sub.attacker.app.render.com"), "attacker.app.render.com")

  assert.equal(isPublicSuffix("s3.amazonaws.com"), true)
  assert.equal(registrableDomain("attacker.s3.amazonaws.com"), "attacker.s3.amazonaws.com")

  // Wildcard *.compute.amazonaws.com
  assert.equal(isPublicSuffix("us-east-1.compute.amazonaws.com"), true)
  assert.equal(
    registrableDomain("attacker.us-east-1.compute.amazonaws.com"),
    "attacker.us-east-1.compute.amazonaws.com"
  )

  // Wildcard *.yokohama.jp with exception !city.yokohama.jp
  assert.equal(isPublicSuffix("foo.yokohama.jp"), true)
  assert.equal(registrableDomain("foo.yokohama.jp"), null)
  assert.equal(registrableDomain("tenant.foo.yokohama.jp"), "tenant.foo.yokohama.jp")
  assert.equal(isPublicSuffix("city.yokohama.jp"), false)
  assert.equal(registrableDomain("city.yokohama.jp"), "city.yokohama.jp")
  assert.equal(registrableDomain("sub.city.yokohama.jp"), "city.yokohama.jp")

  // 2) WebAuthn rpIdAllowed refuses crossing multi-label & wildcard PSL boundaries
  assert.equal(rpIdAllowed("render.com", "https://attacker.app.render.com"), false)
  assert.equal(rpIdAllowed("app.render.com", "https://attacker.app.render.com"), false)
  assert.equal(rpIdAllowed("amazonaws.com", "https://attacker.s3.amazonaws.com"), false)
  assert.equal(rpIdAllowed("amazonaws.com", "https://attacker.us-east-1.compute.amazonaws.com"), false)
  assert.equal(rpIdAllowed("compute.amazonaws.com", "https://attacker.us-east-1.compute.amazonaws.com"), false)
  assert.equal(rpIdAllowed("windows.net", "https://attacker.blob.core.windows.net"), false)
  assert.equal(rpIdAllowed("yokohama.jp", "https://tenant.foo.yokohama.jp"), false)

  // Legitimate same-site rpIds still pass
  assert.equal(rpIdAllowed("attacker.app.render.com", "https://sub.attacker.app.render.com"), true)
  assert.equal(rpIdAllowed("render.com", "https://dashboard.render.com"), true)
  assert.equal(rpIdAllowed("example.com", "https://login.example.com"), true)
  assert.equal(rpIdAllowed("city.yokohama.jp", "https://portal.city.yokohama.jp"), true)

  // 3) entry_match "subdomains" mode refuses crossing PSL eTLD+1 boundaries
  assert.equal(
    bestUriMatch({ website: "https://render.com", match: "subdomains" }, "https://attacker.app.render.com/login"),
    null
  )
  assert.equal(
    bestUriMatch({ website: "https://amazonaws.com", match: "subdomains" }, "https://attacker.s3.amazonaws.com/login"),
    null
  )
  assert.equal(
    bestUriMatch(
      { website: "https://amazonaws.com", match: "subdomains" },
      "https://attacker.us-east-1.compute.amazonaws.com/login"
    ),
    null
  )
  assert.equal(
    bestUriMatch(
      { website: "https://attacker.app.render.com", match: "subdomains" },
      "https://sub.attacker.app.render.com/login"
    ),
    "subdomain"
  )
  assert.equal(
    bestUriMatch(
      { website: "https://city.yokohama.jp", match: "subdomains" },
      "https://www.city.yokohama.jp/login"
    ),
    "subdomain"
  )
})
