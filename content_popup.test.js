import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import test from "node:test"
import { fileURLToPath } from "node:url"
import vm from "node:vm"

const rootDir = dirname(fileURLToPath(import.meta.url))

function createMockElement(tagName = "div") {
  const listeners = new Map()
  const children = []
  const el = {
    tagName: tagName.toUpperCase(),
    id: "",
    className: "",
    value: "",
    disabled: false,
    hidden: false,
    dataset: {},
    style: {
      setProperty() {},
      removeProperty() {}
    },
    attributes: {},
    children,
    parentElement: null,
    innerHTML: "",
    textContent: "",
    classList: {
      add() {},
      remove() {},
      toggle() {},
      contains() {
        return false
      }
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, [])
      listeners.get(type).push(fn)
    },
    dispatchEvent(event) {
      event.target = event.target || el
      event.preventDefault = event.preventDefault || (() => {})
      event.stopPropagation = event.stopPropagation || (() => {})
      for (const fn of listeners.get(event.type) || []) {
        fn(event)
      }
    },
    appendChild(child) {
      child.parentElement = el
      children.push(child)
      return child
    },
    replaceChildren(...next) {
      children.length = 0
      for (const child of next) el.appendChild(child)
    },
    querySelector(sel) {
      if (sel === ".nerve-button") return el._button || null
      if (sel === ".nerve-popover") return el._popover || null
      if (sel === ".nerve-banner") return el._banner || null
      return null
    },
    querySelectorAll() {
      return []
    },
    closest(sel) {
      if (sel === ".nerve-item" && el.className.includes("nerve-item")) return el
      if (sel === "[data-action]" && el.dataset.action) return el
      return null
    },
    contains(target) {
      return target === el || children.includes(target)
    },
    focus() {},
    getBoundingClientRect() {
      return { left: 10, top: 10, right: 210, bottom: 50, width: 200, height: 40 }
    },
    checkVisibility() {
      return true
    },
    getAttribute(name) {
      return el.attributes[name] ?? null
    },
    setAttribute(name, val) {
      el.attributes[name] = String(val)
    },
    attachShadow() {
      const shadow = createMockElement("shadow-root")
      shadow._button = createMockElement("button")
      shadow._popover = createMockElement("div")
      shadow._banner = createMockElement("div")
      shadow.appendChild(shadow._button)
      shadow.appendChild(shadow._popover)
      shadow.appendChild(shadow._banner)
      el._shadow = shadow
      return shadow
    }
  }
  return el
}

test("content.js inline popover Enter key triggers fill ONLY when event.isTrusted === true", async () => {
  const sentMessages = []
  const hostList = []

  const docRoot = createMockElement("html")
  const docBody = createMockElement("body")

  const sandbox = {
    __ELEKTRINE_NERVE_POPOVER_DWELL_MS: 0,
    URL,
    Promise,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    JSON,
    Math,
    Date,
    RegExp,
    Error,
    setTimeout,
    clearTimeout,
    console,
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    getComputedStyle: () => ({
      display: "block",
      visibility: "visible",
      opacity: "1",
      pointerEvents: "auto"
    }),
    nerveContent: {
      inlineStyles: "",
      inlineTheme: {
        CSS_VAR_BY_THEME_KEY: { color_base_content: "--base-content" },
        resolveTheme: () => ({ values: { color_base_content: "#ffffff" }, isLight: false })
      },
      text: {
        hostLabel: (u) => u,
        successMessageForFill: () => "Filled",
        stagedFillBlockedMessage: () => "Blocked",
        safeHost: () => "bank.example.com",
        hostsRelated: () => true,
        escapeHtml: (v) => String(v),
        escapeAttribute: (v) => String(v)
      },
      loginFields: () => ({
        fillCredentials: () => ({ filled: { username: true, password: true } }),
        loginContextForField: () => null,
        findPasswordField: () => null,
        findUsernameField: () => null,
        validField: () => true,
        rankPasswordCandidates: () => [],
        looksLikePasswordChange: () => false,
        selectedText: () => ""
      }),
      inlineLayout: () => ({
        inlineButtonSize: () => 24,
        inlineButtonPosition: () => ({ top: 0, left: 0 }),
        applyInlineFieldStyle() {},
        viewportRect: () => ({ width: 1280, height: 800 }),
        clamp: (v) => v
      }),
      formFields: () => ({
        fillContextForField: () => null,
        fillItem: () => ({ filled: true }),
        newPasswordContext: () => null,
        passwordFieldRoles: () => ({}),
        setControlValue() {}
      })
    },
    location: {
      protocol: "https:",
      hostname: "bank.example.com",
      origin: "https://bank.example.com",
      href: "https://bank.example.com/login"
    },
    history: {
      pushState() {},
      replaceState() {}
    },
    window: null,
    document: {
      readyState: "complete",
      title: "Bank Login",
      forms: [],
      documentElement: {
        ...docRoot,
        appendChild(el) {
          hostList.push(el)
          return el
        }
      },
      body: docBody,
      activeElement: null,
      addEventListener() {},
      querySelector() {
        return null
      },
      querySelectorAll() {
        return []
      },
      createElement(tag) {
        return createMockElement(tag)
      },
      contains() {
        return true
      },
      elementFromPoint() {
        return hostList[0] || null
      }
    },
    chrome: {
      runtime: {
        lastError: null,
        onMessage: { addListener() {} },
        sendMessage(message, cb) {
          sentMessages.push(message)
          if (message.type === "nerve:fill-entry") {
            cb?.({
              ok: true,
              credentials: { username: "ada", password: "secret", entryId: message.entryId }
            })
            return
          }
          cb?.({ ok: true })
        }
      }
    }
  }
  sandbox.window = {
    ...sandbox,
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener() {},
    setTimeout,
    clearTimeout
  }

  const code = readFileSync(join(rootDir, "content.js"), "utf8")
  vm.runInNewContext(code, sandbox, { filename: "content.js" })

  assert.equal(hostList.length, 1)
  const shadow = hostList[0]._shadow
  const popover = shadow._popover
  const row = createMockElement("button")
  row.className = "nerve-item"
  row.dataset = { action: "fill-entry", entryId: "55" }
  popover.appendChild(row)

  sentMessages.length = 0

  // 1) Untrusted Enter keydown MUST be ignored
  shadow.dispatchEvent({
    type: "keydown",
    key: "Enter",
    isTrusted: false,
    target: row
  })
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(
    sentMessages.some((m) => m.type === "nerve:fill-entry"),
    false,
    "Untrusted Enter keydown must not trigger fill-entry"
  )

  // 2) Trusted Enter keydown MUST execute fill-entry
  shadow.dispatchEvent({
    type: "keydown",
    key: "Enter",
    isTrusted: true,
    target: row
  })
  await new Promise((r) => setTimeout(r, 20))
  const fillCalls = sentMessages.filter((m) => m.type === "nerve:fill-entry")
  assert.equal(fillCalls.length, 1)
  assert.equal(fillCalls[0].entryId, 55)
})

test("content.js with real form_fields.js supports fill-item via trusted click and trusted Enter while ignoring untrusted Enter", async () => {
  const sentMessages = []
  const hostList = []
  const docListeners = new Map()

  class MockElement {
    constructor(tagName = "div") {
      this.tagName = tagName.toUpperCase()
      this.id = ""
      this.className = ""
      this.value = ""
      this.disabled = false
      this.readOnly = false
      this.hidden = false
      this.inert = false
      this.maxLength = -1
      this.labels = []
      this.dataset = {}
      this.attributes = {}
      this.children = []
      this.parentElement = null
      this.previousElementSibling = null
      this.form = null
      this.style = {
        setProperty() {},
        removeProperty() {}
      }
      this._listeners = new Map()
      this._innerHTML = ""
      this._textContent = ""
      this.classList = {
        add() {},
        remove() {},
        toggle() {},
        contains() {
          return false
        }
      }
    }
    get innerHTML() {
      return this._innerHTML
    }
    set innerHTML(val) {
      this._innerHTML = String(val)
    }
    get textContent() {
      return this._textContent
    }
    set textContent(val) {
      this._textContent = String(val)
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, [])
      this._listeners.get(type).push(fn)
    }
    dispatchEvent(event) {
      event.target = event.target || this
      event.preventDefault = event.preventDefault || (() => {})
      event.stopPropagation = event.stopPropagation || (() => {})
      for (const fn of this._listeners.get(event.type) || []) {
        fn(event)
      }
    }
    appendChild(child) {
      child.parentElement = this
      this.children.push(child)
      return child
    }
    replaceChildren(...next) {
      this.children.length = 0
      for (const child of next) this.appendChild(child)
    }
    querySelector(sel) {
      if (sel === ".nerve-button") return this._button || null
      if (sel === ".nerve-popover") return this._popover || null
      if (sel === ".nerve-banner") return this._banner || null
      return null
    }
    querySelectorAll() {
      return []
    }
    closest(sel) {
      if (sel === ".nerve-item" && this.className.includes("nerve-item")) return this
      if (sel === "[data-action]" && this.dataset.action) return this
      return null
    }
    contains(target) {
      return target === this || this.children.some((c) => c === target || c.contains?.(target))
    }
    focus() {}
    getBoundingClientRect() {
      return { left: 10, top: 10, right: 210, bottom: 50, width: 200, height: 40 }
    }
    checkVisibility() {
      return true
    }
    getAttribute(name) {
      return this.attributes[name] ?? null
    }
    setAttribute(name, val) {
      this.attributes[name] = String(val)
      if (name === "id") this.id = String(val)
      if (name === "name") this.name = String(val)
      if (name === "type") this.type = String(val)
      if (name === "autocomplete") this.autocomplete = String(val)
    }
    attachShadow() {
      const shadow = new MockElement("shadow-root")
      shadow._button = new MockElement("button")
      shadow._popover = new MockElement("div")
      shadow._banner = new MockElement("div")
      shadow.appendChild(shadow._button)
      shadow.appendChild(shadow._popover)
      shadow.appendChild(shadow._banner)
      this._shadow = shadow
      return shadow
    }
  }
  class MockHTMLInputElement extends MockElement {
    constructor() {
      super("input")
      this.type = "text"
      this.name = ""
      this.autocomplete = ""
      this.placeholder = ""
    }
  }
  class MockHTMLSelectElement extends MockElement {
    constructor() {
      super("select")
      this.options = []
    }
  }
  class MockHTMLTextAreaElement extends MockElement {
    constructor() {
      super("textarea")
    }
  }
  class MockHTMLFormElement extends MockElement {
    constructor() {
      super("form")
    }
  }

  const ccInput = new MockHTMLInputElement()
  ccInput.setAttribute("type", "text")
  ccInput.setAttribute("name", "cc-number")
  ccInput.setAttribute("autocomplete", "cc-number")

  const docRoot = new MockElement("html")
  docRoot.lang = "en"
  docRoot.clientWidth = 1280
  docRoot.clientHeight = 800
  docRoot.appendChild = (el) => {
    el.parentElement = docRoot
    hostList.push(el)
    return el
  }
  const docBody = new MockElement("body")

  const sandbox = {
    __ELEKTRINE_NERVE_POPOVER_DWELL_MS: 0,
    URL,
    Promise,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    JSON,
    Math,
    Date,
    RegExp,
    Error,
    Event: class {
      constructor(type, opts = {}) {
        this.type = type
        this.bubbles = Boolean(opts.bubbles)
      }
    },
    Element: MockElement,
    HTMLInputElement: MockHTMLInputElement,
    HTMLSelectElement: MockHTMLSelectElement,
    HTMLTextAreaElement: MockHTMLTextAreaElement,
    HTMLFormElement: MockHTMLFormElement,
    setTimeout,
    clearTimeout,
    console,
    navigator: { language: "en-US" },
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    getComputedStyle: () => ({
      display: "block",
      visibility: "visible",
      opacity: "1",
      pointerEvents: "auto",
      backgroundColor: "rgb(255, 255, 255)",
      color: "rgb(0, 0, 0)",
      borderTopColor: "rgb(200, 200, 200)",
      borderTopRightRadius: "4px"
    }),
    location: {
      protocol: "https:",
      hostname: "shop.example.com",
      origin: "https://shop.example.com",
      href: "https://shop.example.com/checkout"
    },
    history: {
      pushState() {},
      replaceState() {}
    },
    window: null,
    document: {
      readyState: "complete",
      title: "Checkout",
      forms: [],
      documentElement: docRoot,
      body: docBody,
      activeElement: null,
      addEventListener(type, fn) {
        if (!docListeners.has(type)) docListeners.set(type, [])
        docListeners.get(type).push(fn)
      },
      querySelector(sel) {
        if (sel === 'input[type="password"]') return null
        return null
      },
      querySelectorAll(sel) {
        if (sel.includes("input")) return [ccInput]
        return []
      },
      createElement(tag) {
        return new MockElement(tag)
      },
      contains(el) {
        return el === ccInput || hostList.includes(el)
      },
      elementsFromPoint() {
        return hostList[0] ? [hostList[0]] : []
      },
      elementFromPoint() {
        return hostList[0] || null
      }
    },
    chrome: {
      runtime: {
        lastError: null,
        onMessage: { addListener() {} },
        sendMessage(message, cb) {
          sentMessages.push(message)
          if (message.type === "nerve:get-fill-items") {
            cb?.({
              ok: true,
              status: "ready",
              items: [{ id: 88, title: "Corporate Visa", folder: "Cards" }]
            })
            return
          }
          if (message.type === "nerve:fill-item") {
            cb?.({ ok: true })
            return
          }
          cb?.({ ok: true })
        }
      }
    }
  }
  sandbox.window = {
    ...sandbox,
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener() {},
    setTimeout,
    clearTimeout
  }

  const contentModules = [
    "content/text.js",
    "content/inline_theme.js",
    "content/login_fields.js",
    "content/inline_layout.js",
    "content/form_fill.js",
    "content/form_fields.js",
    "content.js"
  ]
  for (const relPath of contentModules) {
    vm.runInNewContext(readFileSync(join(rootDir, relPath), "utf8"), sandbox, { filename: relPath })
  }

  assert.equal(hostList.length, 1)
  const shadow = hostList[0]._shadow
  const popover = shadow._popover

  // Focus the cc-number input so real form_fields.js sets card activeField & suggestionsContext
  for (const fn of docListeners.get("focusin") || []) {
    fn({ target: ccInput })
  }

  // Click inline button with trusted event so renderItemSuggestions populates card popover
  shadow._button.dispatchEvent({ type: "click", isTrusted: true, target: shadow._button })
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(sentMessages.some((m) => m.type === "nerve:get-fill-items"), true)
  assert.match(popover.innerHTML, /data-action="fill-item"/)
  assert.match(popover.innerHTML, /data-entry-id="88"/)

  const row = new MockElement("button")
  row.className = "nerve-item"
  row.dataset = { action: "fill-item", kind: "card", entryId: "88" }
  popover.appendChild(row)
  sentMessages.length = 0

  // 1) Untrusted Enter MUST be ignored
  shadow.dispatchEvent({
    type: "keydown",
    key: "Enter",
    isTrusted: false,
    target: row
  })
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(
    sentMessages.some((m) => m.type === "nerve:fill-item"),
    false,
    "Untrusted Enter must not trigger nerve:fill-item"
  )

  // 2) Trusted click MUST succeed without ReferenceError and send nerve:fill-item
  shadow.dispatchEvent({
    type: "click",
    isTrusted: true,
    target: row
  })
  await new Promise((r) => setTimeout(r, 20))
  const clickCalls = sentMessages.filter((m) => m.type === "nerve:fill-item")
  assert.equal(clickCalls.length, 1)
  assert.equal(clickCalls[0].entryId, 88)

  // 3) Trusted Enter MUST succeed without ReferenceError and send nerve:fill-item
  shadow.dispatchEvent({
    type: "keydown",
    key: "Enter",
    isTrusted: true,
    target: row
  })
  await new Promise((r) => setTimeout(r, 20))
  const enterCalls = sentMessages.filter((m) => m.type === "nerve:fill-item")
  assert.equal(enterCalls.length, 2)
  assert.equal(enterCalls[1].entryId, 88)
})

test("popup.js signInGate shows Monarch placeholder/help/inline-error and Capture loadClipProjects updates #clipProject in-place without clobbering user input", async (t) => {
  const prevWindow = globalThis.window
  const prevDocument = globalThis.document
  const prevChrome = globalThis.chrome
  const prevFetch = globalThis.fetch
  t.after(() => {
    if (prevWindow === undefined) delete globalThis.window
    else globalThis.window = prevWindow
    if (prevDocument === undefined) delete globalThis.document
    else globalThis.document = prevDocument
    if (prevChrome === undefined) delete globalThis.chrome
    else globalThis.chrome = prevChrome
    globalThis.fetch = prevFetch
  })

  const docListeners = new Map()
  const appEl = createMockElement("div")
  const toastEl = createMockElement("div")
  let clipSelectEl = null
  let renderCount = 0

  const syncMockDomFromHtml = (html) => {
    renderCount += 1
    if (html.includes('id="clipProject"')) {
      if (!clipSelectEl) {
        clipSelectEl = createMockElement("select")
        clipSelectEl.id = "clipProject"
        clipSelectEl.replaceChildren(
          Object.assign(createMockElement("option"), { value: "", textContent: "Inbox" })
        )
      }
    } else {
      clipSelectEl = null
    }
  }
  let innerHtmlStore = ""
  Object.defineProperty(appEl, "innerHTML", {
    get: () => innerHtmlStore,
    set: (v) => {
      innerHtmlStore = String(v)
      syncMockDomFromHtml(innerHtmlStore)
    }
  })
  appEl.querySelector = (sel) => {
    if (sel === "#clipProject") return clipSelectEl
    return null
  }

  const localStore = { serverUrl: "https://elektrine.test" }
  const sessionStore = {}

  globalThis.window = {
    location: { search: "" },
    close() {}
  }
  globalThis.document = {
    documentElement: createMockElement("html"),
    activeElement: null,
    addEventListener(type, fn) {
      docListeners.set(type, fn)
    },
    querySelector(sel) {
      if (sel === "#app") return appEl
      if (sel === "#toast") return toastEl
      return null
    },
    createElement(tag) {
      return createMockElement(tag)
    }
  }
  globalThis.chrome = {
    runtime: {
      lastError: null,
      getManifest: () => ({ version: "1.0.0", permissions: [] }),
      sendMessage(message, cb) {
        if (message.type === "nerve:sign-in") {
          cb?.({ ok: false, error: "Invalid username or password" })
          return
        }
        if (message.type === "nerve:get-vault-key") {
          cb?.({ ok: true, mdk: "" })
          return
        }
        if (message.type === "nerve:pin-status") {
          cb?.({ ok: true, enabled: false, available: false })
          return
        }
        cb?.({ ok: true })
      }
    },
    tabs: {
      query(_q, cb) {
        cb?.([{ id: 7, url: "https://article.example.org/post", title: "Article" }])
      }
    },
    storage: {
      local: {
        get(keys, cb) {
          let res
          if (keys === null || keys === undefined) {
            res = { ...localStore }
          } else if (typeof keys === "object" && !Array.isArray(keys)) {
            res = { ...keys }
            for (const k of Object.keys(keys)) {
              if (k in localStore) res[k] = localStore[k]
            }
          } else {
            const list = Array.isArray(keys) ? keys : [keys]
            res = Object.fromEntries(list.filter((k) => k in localStore).map((k) => [k, localStore[k]]))
          }
          cb?.(res)
          return Promise.resolve(res)
        },
        set(vals, cb) {
          Object.assign(localStore, vals)
          cb?.()
          return Promise.resolve()
        },
        remove(keys, cb) {
          for (const k of [keys].flat()) delete localStore[k]
          cb?.()
          return Promise.resolve()
        }
      },
      session: {
        get(keys, cb) {
          let res
          if (keys === null || keys === undefined) {
            res = { ...sessionStore }
          } else if (typeof keys === "object" && !Array.isArray(keys)) {
            res = { ...keys }
            for (const k of Object.keys(keys)) {
              if (k in sessionStore) res[k] = sessionStore[k]
            }
          } else {
            const list = Array.isArray(keys) ? keys : [keys]
            res = Object.fromEntries(list.filter((k) => k in sessionStore).map((k) => [k, sessionStore[k]]))
          }
          cb?.(res)
          return Promise.resolve(res)
        },
        set(vals, cb) {
          Object.assign(sessionStore, vals)
          cb?.()
          return Promise.resolve()
        },
        remove(keys, cb) {
          for (const k of [keys].flat()) delete sessionStore[k]
          cb?.()
          return Promise.resolve()
        }
      }
    }
  }

  await import("./popup.js")
  await docListeners.get("DOMContentLoaded")()

  // 1) Disconnected signInGate displays Monarch placeholder, help text, and passkey sign-in button
  assert.match(innerHtmlStore, /placeholder="username or name@monarch-domain"/)
  assert.match(innerHtmlStore, /id="signInUsernameHelp"/)
  assert.match(innerHtmlStore, /data-action="sign-in-passkey"/)

  // Submitting bare username that returns 401 renders persistent inline error with Monarch @domain hint
  const form = {
    dataset: { form: "sign-in" },
    elements: {
      username: { value: "monarch_alice" },
      password: { value: "wrong-pass" }
    }
  }
  const submitListeners = []
  const origAdd = appEl.addEventListener
  // Trigger submit directly via captured event listener on appEl:
  // Wait: popup.js already bound submit on appEl before DOMContentLoaded; let's dispatch on appEl!
  appEl.dispatchEvent({
    type: "submit",
    target: { closest: (sel) => (sel === "[data-form]" ? form : null) }
  })
  await new Promise((r) => setTimeout(r, 20))
  assert.match(innerHtmlStore, /role="alert"/)
  assert.match(innerHtmlStore, /For Monarch accounts, enter your full username@domain\./)

  // 1b) Failed 2FA submission keeps user on signInCodeGate (#signInCode present) and renders inline role="alert" error
  const signInAttempts = []
  globalThis.chrome.runtime.sendMessage = (message, cb) => {
    if (message.type === "nerve:sign-in") {
      signInAttempts.push(message)
      if (!message.twoFactorCode) {
        cb?.({ ok: true, status: "two_factor_required" })
        return
      }
      if (message.twoFactorCode === "000000") {
        cb?.({ ok: false, status: 401, error: "Invalid two-factor code." })
        return
      }
      localStore.apiToken = "ekt_valid"
      localStore.userId = 42
      cb?.({ ok: true, status: "signed_in" })
      return
    }
    if (message.type === "nerve:get-vault-key") {
      cb?.({ ok: true, mdk: Buffer.from(new Uint8Array(32).fill(7)).toString("base64") })
      return
    }
    if (message.type === "nerve:pin-status") {
      cb?.({ ok: true, enabled: false, available: false })
      return
    }
    cb?.({ ok: true })
  }
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname
    if (path === "/api/ext/v1/nerve/entries") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { user_id: 42, master_configured: true, encryption_enabled: true, entries: [] }
        })
      }
    }
    if (path === "/api/ext/v1/engram/projects") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            projects: [
              { id: 101, name: "Research" },
              { id: 102, name: "Work" }
            ]
          }
        })
      }
    }
    throw new Error(`Unexpected path: ${path}`)
  }

  appEl.dispatchEvent({
    type: "submit",
    target: {
      closest: (sel) =>
        sel === "[data-form]"
          ? {
              dataset: { form: "sign-in" },
              elements: {
                username: { value: "twofa_alice" },
                password: { value: "correct-pass" }
              }
            }
          : null
    }
  })
  await new Promise((r) => setTimeout(r, 20))
  assert.match(innerHtmlStore, /id="signInCode"/)

  appEl.dispatchEvent({
    type: "submit",
    target: {
      closest: (sel) =>
        sel === "[data-form]"
          ? {
              dataset: { form: "sign-in-code" },
              elements: {
                code: { value: "000000" }
              }
            }
          : null
    }
  })
  await new Promise((r) => setTimeout(r, 20))
  assert.match(innerHtmlStore, /id="signInCode"/, "Failed 2FA must keep user on signInCodeGate")
  assert.doesNotMatch(innerHtmlStore, /id="signInUsername"/, "Failed 2FA must not kick user back to signInGate")
  assert.match(innerHtmlStore, /<p class="feedback error" role="alert">Invalid two-factor code\.<\/p>/)
  assert.doesNotMatch(innerHtmlStore, /For Monarch accounts, enter your full username@domain\./)

  const waitUntil = async (pred, timeoutMs = 2000) => {
    const deadline = Date.now() + timeoutMs
    while (!pred()) {
      if (Date.now() > deadline) break
      await new Promise((r) => setTimeout(r, 10))
    }
  }

  // Retry 2FA with valid code preserves password, clears inline error, and transitions popup to "ready"
  appEl.dispatchEvent({
    type: "submit",
    target: {
      closest: (sel) =>
        sel === "[data-form]"
          ? {
              dataset: { form: "sign-in-code" },
              elements: {
                code: { value: "123456" }
              }
            }
          : null
    }
  })
  await waitUntil(() => !/id="signInCode"/.test(innerHtmlStore) && /data-action="tab"/.test(innerHtmlStore))
  // Wait for any trailing post-sign-in async renders to settle before capturing baseline renderCount.
  let settledRenders = renderCount
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 15))
    if (renderCount === settledRenders) break
    settledRenders = renderCount
  }
  assert.equal(signInAttempts.at(-1)?.username, "twofa_alice")
  assert.equal(signInAttempts.at(-1)?.password, "correct-pass")
  assert.equal(signInAttempts.at(-1)?.twoFactorCode, "123456")

  // 2) Capture tab: async loadClipProjects updates #clipProject in-place WITHOUT calling full render()
  // Switch to Capture tab
  appEl.dispatchEvent({
    type: "click",
    target: { closest: () => ({ dataset: { action: "tab", tab: "capture" }, disabled: false }) }
  })
  const rendersBeforeProjects = renderCount
  // User edits clipTitle while projects fetch is in flight
  appEl.dispatchEvent({
    type: "input",
    target: {
      closest: (sel) => (sel === "[data-clip-field]" ? { dataset: { clipField: "title" }, value: "My Custom Title" } : null)
    }
  })

  await waitUntil(() => clipSelectEl && clipSelectEl.children.length === 3)
  await new Promise((r) => setTimeout(r, 20))

  // Full render() MUST NOT have been called again after loadClipProjects resolved!
  assert.equal(renderCount, rendersBeforeProjects)
  assert.ok(clipSelectEl, `Expected #clipProject in DOM, got: ${innerHtmlStore.slice(0, 700)}`)
  assert.deepEqual(
    clipSelectEl.children.map((o) => ({ value: o.value, text: o.textContent })),
    [
      { value: "", text: "Inbox" },
      { value: "101", text: "Research" },
      { value: "102", text: "Work" }
    ]
  )

  // 3) Scoped passkey session (keyScope: "nerve" + engramKey) encrypts & captures cleanly to Engram
  const {
    bytesToBase64,
    decryptValue,
    deriveFeatureKey,
    deriveFeatureKeyBytes
  } = await import("./lib/crypto.js")
  const rawMdk = new Uint8Array(32).fill(9)
  const [nerveSubkey, engramSubkey, somaSubkey] = await Promise.all([
    deriveFeatureKeyBytes(rawMdk, "nerve"),
    deriveFeatureKeyBytes(rawMdk, "engram"),
    deriveFeatureKeyBytes(rawMdk, "soma")
  ])
  const scopedPrevSendMsg = globalThis.chrome.runtime.sendMessage
  const scopedPrevFetch = globalThis.fetch
  let popupCaptured = null
  globalThis.chrome.runtime.sendMessage = (message, cb) => {
    if (message.type === "nerve:get-vault-key") {
      cb?.({
        ok: true,
        mdk: bytesToBase64(nerveSubkey),
        keyScope: "nerve",
        engramKey: bytesToBase64(engramSubkey),
        somaKey: bytesToBase64(somaSubkey)
      })
      return
    }
    scopedPrevSendMsg(message, cb)
  }
  globalThis.chrome.tabs.sendMessage = (_tabId, _msg, cb) => {
    cb?.({
      ok: true,
      capture: {
        url: "https://article.example.org/post",
        title: "Scoped Capture Article",
        selectionText: "",
        articleMarkdown: "Captured cleanly after passkey pairing."
      }
    })
  }
  globalThis.fetch = async (url, opts = {}) => {
    if (new URL(url).pathname === "/api/ext/v1/engram/sources" && opts.method === "POST") {
      popupCaptured = JSON.parse(opts.body).source
      return { ok: true, status: 201, json: async () => ({ data: { source: { public_id: "src-1" } } }) }
    }
    return scopedPrevFetch(url, opts)
  }

  appEl.dispatchEvent({
    type: "click",
    target: { closest: () => ({ dataset: { action: "capture" }, disabled: false }) }
  })
  for (let i = 0; i < 40 && !popupCaptured; i += 1) {
    await new Promise((r) => setTimeout(r, 10))
  }
  assert.ok(popupCaptured?.encrypted_content, "Scoped passkey pairing should allow popup Engram capture")
  const engramKey = await deriveFeatureKey(rawMdk, "engram")
  const openedPopupClip = JSON.parse(
    await decryptValue(popupCaptured.encrypted_content, engramKey, {
      field: "content",
      purpose: "engram",
      rid: popupCaptured.rid,
      uid: 42,
      v: 3
    })
  )
  assert.equal(openedPopupClip.title, "My Custom Title")

  // 4) Locking shows the one-tap "Unlock with passkey on website" option on passwordGate
  appEl.dispatchEvent({
    type: "click",
    target: { closest: () => ({ dataset: { action: "lock" }, disabled: false }) }
  })
  await new Promise((r) => setTimeout(r, 20))
  assert.match(innerHtmlStore, /data-action="unlock-passkey"/)
})

test("content.js requires trusted ArrowDown + host integrity, enforces 300ms popover dwell, uses Top Layer popover, and raises z-index to 2147483647", async () => {
  const inlineThemeSrc = readFileSync(join(rootDir, "content/inline_theme.js"), "utf8")
  assert.doesNotMatch(inlineThemeSrc, /z-index:\s*2147483646/)
  assert.equal((inlineThemeSrc.match(/z-index:\s*2147483647/g) || []).length >= 3, true)

  const sentMessages = []
  const hostList = []
  const docListeners = new Map()
  let fakeNow = 10_000
  let hostOccluded = false

  class FakeDate extends Date {
    static now() {
      return fakeNow
    }
  }

  class TopLayerElement {
    constructor(tagName = "div") {
      this.tagName = tagName.toUpperCase()
      this.id = ""
      this.className = ""
      this.value = ""
      this.type = "password"
      this.disabled = false
      this.readOnly = false
      this.hidden = false
      this.dataset = {}
      this.attributes = {}
      this.children = []
      this.parentElement = null
      this.innerHTML = ""
      this.textContent = ""
      this.style = { setProperty() {}, removeProperty() {} }
      this._listeners = new Map()
      this._popoverOpen = false
      this._showPopoverCalls = 0
      this._hidePopoverCalls = 0
    }
    showPopover() {
      this._popoverOpen = true
      this._showPopoverCalls += 1
    }
    hidePopover() {
      this._popoverOpen = false
      this._hidePopoverCalls += 1
    }
    matches(sel) {
      if (sel === ":popover-open") return this._popoverOpen
      return false
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, [])
      this._listeners.get(type).push(fn)
    }
    dispatchEvent(event) {
      event.target = event.target || this
      event.preventDefault = event.preventDefault || (() => {})
      event.stopPropagation = event.stopPropagation || (() => {})
      for (const fn of this._listeners.get(event.type) || []) fn(event)
    }
    appendChild(child) {
      child.parentElement = this
      this.children.push(child)
      return child
    }
    querySelector(sel) {
      if (sel === ".nerve-button") return this._button || null
      if (sel === ".nerve-popover") return this._popover || null
      if (sel === ".nerve-banner") return this._banner || null
      if (sel === ".nerve-item:not(:disabled)" || sel === "button") return this._firstRow || null
      return null
    }
    querySelectorAll() {
      return []
    }
    closest(sel) {
      if (sel === ".nerve-item" && this.className.includes("nerve-item")) return this
      if (sel === "[data-action]" && this.dataset.action) return this
      return null
    }
    contains(target) {
      return target === this || this.children.includes(target)
    }
    focus() {
      this._focused = true
    }
    getBoundingClientRect() {
      return { left: 10, top: 10, right: 210, bottom: 50, width: 200, height: 40 }
    }
    getAttribute(name) {
      return this.attributes[name] ?? null
    }
    setAttribute(name, val) {
      this.attributes[name] = String(val)
    }
    attachShadow() {
      const shadow = new TopLayerElement("shadow-root")
      shadow._button = new TopLayerElement("button")
      shadow._popover = new TopLayerElement("div")
      shadow._banner = new TopLayerElement("div")
      shadow.appendChild(shadow._button)
      shadow.appendChild(shadow._popover)
      shadow.appendChild(shadow._banner)
      this._shadow = shadow
      return shadow
    }
  }
  class FakeInputElement extends TopLayerElement {
    constructor() {
      super("input")
    }
  }

  const pwInput = new FakeInputElement()
  const docRoot = new TopLayerElement("html")
  const overlayEl = new TopLayerElement("div")

  const sandbox = {
    URL,
    Promise,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    JSON,
    Math,
    Date: FakeDate,
    RegExp,
    Error,
    HTMLInputElement: FakeInputElement,
    HTMLFormElement: TopLayerElement,
    setTimeout,
    clearTimeout,
    console,
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    getComputedStyle: () => ({
      display: "block",
      visibility: "visible",
      opacity: "1",
      pointerEvents: "auto"
    }),
    nerveContent: {
      inlineStyles: "",
      inlineTheme: {
        CSS_VAR_BY_THEME_KEY: { color_base_content: "--base-content" },
        resolveTheme: () => ({ values: { color_base_content: "#ffffff" }, scheme: "dark", monarch: false })
      },
      text: {
        hostLabel: () => "bank.example.com",
        successMessageForFill: () => "Filled",
        stagedFillBlockedMessage: () => "Blocked",
        safeHost: () => "bank.example.com",
        hostsRelated: () => true,
        escapeHtml: (v) => String(v),
        escapeAttribute: (v) => String(v)
      },
      loginFields: () => ({
        fillCredentials: () => ({ filled: { username: true, password: true } }),
        loginContextForField: (f) => ({ field: f, form: null, passwordField: f, usernameField: null }),
        findPasswordField: () => pwInput,
        findUsernameField: () => null,
        validField: () => true,
        rankPasswordCandidates: () => [pwInput],
        looksLikePasswordChange: () => false,
        selectedText: () => ""
      }),
      inlineLayout: () => ({
        inlineButtonSize: () => 24,
        inlineButtonPosition: () => ({ top: 10, left: 180 }),
        applyInlineFieldStyle() {},
        viewportRect: () => ({ top: 0, left: 0, right: 1280, bottom: 800, width: 1280, height: 800 }),
        clamp: (v) => v
      }),
      formFields: () => ({
        fillContextForField: () => null,
        fillItem: () => 0,
        isVisible: () => true,
        newPasswordContext: () => null,
        passwordFieldRoles: () => ({}),
        setControlValue() {}
      })
    },
    location: {
      protocol: "https:",
      hostname: "bank.example.com",
      origin: "https://bank.example.com",
      href: "https://bank.example.com/login"
    },
    history: { pushState() {}, replaceState() {} },
    window: null,
    document: {
      readyState: "complete",
      title: "Bank Login",
      forms: [],
      documentElement: {
        ...docRoot,
        appendChild(el) {
          hostList.push(el)
          return el
        }
      },
      body: new TopLayerElement("body"),
      activeElement: pwInput,
      addEventListener(type, fn) {
        if (!docListeners.has(type)) docListeners.set(type, [])
        docListeners.get(type).push(fn)
      },
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: (tag) => new TopLayerElement(tag),
      contains: () => true,
      elementsFromPoint: () => (hostOccluded ? [overlayEl, hostList[0]] : [hostList[0]])
    },
    chrome: {
      runtime: {
        lastError: null,
        onMessage: { addListener() {} },
        sendMessage(message, cb) {
          sentMessages.push(message)
          if (message.type === "nerve:get-suggestions") {
            cb?.({
              ok: true,
              status: "ready",
              entries: [{ id: 55, title: "Bank", login_username: "ada", website: "https://bank.example.com" }]
            })
            return
          }
          if (message.type === "nerve:fill-entry") {
            cb?.({ ok: true, credentials: { username: "ada", password: "secret", entryId: message.entryId } })
            return
          }
          cb?.({ ok: true })
        }
      }
    }
  }
  sandbox.window = {
    ...sandbox,
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener() {},
    setTimeout,
    clearTimeout
  }

  vm.runInNewContext(readFileSync(join(rootDir, "content.js"), "utf8"), sandbox, { filename: "content.js" })

  const shadow = hostList[0]._shadow
  const button = shadow._button
  const popover = shadow._popover
  const banner = shadow._banner

  // Top Layer popover="manual" enabled on shadow UI elements
  assert.equal(button.getAttribute("popover"), "manual")
  assert.equal(popover.getAttribute("popover"), "manual")
  assert.equal(banner.getAttribute("popover"), "manual")

  // Focus password field -> shows inline button in Top Layer
  for (const fn of docListeners.get("focusin") || []) fn({ target: pwInput })
  assert.equal(button._showPopoverCalls, 1)

  sentMessages.length = 0

  // 1) Untrusted synthetic ArrowDown MUST NOT open or focus popover
  for (const fn of docListeners.get("keydown") || []) {
    fn({
      type: "keydown",
      key: "ArrowDown",
      isTrusted: false,
      target: pwInput,
      preventDefault() {},
      stopPropagation() {}
    })
  }
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(popover.style.display, undefined)
  assert.equal(sentMessages.some((m) => m.type === "nerve:get-suggestions"), false)

  // 2) Trusted ArrowDown when host UI is occluded MUST NOT open popover (and hides button)
  hostOccluded = true
  for (const fn of docListeners.get("keydown") || []) {
    fn({
      type: "keydown",
      key: "ArrowDown",
      isTrusted: true,
      target: pwInput,
      preventDefault() {},
      stopPropagation() {}
    })
  }
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(sentMessages.some((m) => m.type === "nerve:get-suggestions"), false)
  assert.equal(button._hidePopoverCalls >= 1, true)

  // 3) Trusted ArrowDown when host UI is unobstructed opens popover in Top Layer
  hostOccluded = false
  for (const fn of docListeners.get("focusin") || []) fn({ target: pwInput })
  for (const fn of docListeners.get("keydown") || []) {
    fn({
      type: "keydown",
      key: "ArrowDown",
      isTrusted: true,
      target: pwInput,
      preventDefault() {},
      stopPropagation() {}
    })
  }
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(popover.style.display, "block")
  assert.equal(popover._showPopoverCalls, 1)

  const row = new TopLayerElement("button")
  row.className = "nerve-item"
  row.dataset = { action: "fill-entry", entryId: "55" }
  popover.appendChild(row)

  // 4) Trusted Enter within 300ms dwell window (at +100ms) MUST be ignored
  fakeNow += 100
  shadow.dispatchEvent({ type: "keydown", key: "Enter", isTrusted: true, target: row })
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(sentMessages.some((m) => m.type === "nerve:fill-entry"), false)

  // 5) Trusted Enter after 300ms dwell window (at +350ms) MUST execute fill-entry
  fakeNow += 250
  shadow.dispatchEvent({ type: "keydown", key: "Enter", isTrusted: true, target: row })
  await new Promise((r) => setTimeout(r, 10))
  assert.equal(sentMessages.filter((m) => m.type === "nerve:fill-entry").length, 1)
  assert.equal(popover._hidePopoverCalls >= 1, true)
})
