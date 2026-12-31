// Carries passkey requests between passkey_page.js, in the page's world, and
// the background. The background reads the page's origin from the browser,
// not from anything said here, so a page that forges a message only gets
// what it could have asked navigator.credentials for.
(function passkeyBridge() {
  const CHANNEL = "elektrine-nerve-passkey"
  const offers = new Map()
  let banner = null
  let activeOfferId = null

  window.addEventListener("message", (event) => {
    const data = event.data

    if (
      event.source !== window ||
      event.origin !== window.location.origin ||
      event.origin === "null" ||
      data?.channel !== CHANNEL ||
      data.direction !== "to-extension"
    ) {
      return
    }
    if (typeof data.id !== "string") return

    if (data.kind === "abort") {
      withdrawOffer(data.id)
      void send({ type: "passkey:abort", id: data.id })
      return
    }

    if (data.kind === "create" || data.kind === "get") {
      void handleRequest(data)
    }
  })

  async function handleRequest(data) {
    // Acknowledge receipt immediately so passkey_page.js knows the bridge is active
    // and will not fall back prematurely while an interactive Nerve prompt is open.
    window.postMessage(
      { channel: CHANNEL, direction: "to-page", id: data.id, kind: "ack" },
      window.location.origin
    )

    const reply = await send({
      type: "passkey:request",
      id: data.id,
      kind: data.kind,
      options: data.options,
      conditional: Boolean(data.conditional)
    })

    // A sign-in offered as autofill waits for the user to pick Nerve, as the
    // browser's own autofill would.
    if (reply.action === "offer") {
      offerPasskey(data, reply)
      return
    }

    answer(data.id, reply)
  }

  function answer(id, reply) {
    window.postMessage({ channel: CHANNEL, direction: "to-page", id, reply }, window.location.origin)
  }

  function send(message) {
    return new Promise((resolve) => {
      let settled = false
      const finish = (response) => {
        if (settled) return
        settled = true
        resolve(response?.ok ? response : { action: "fallback" })
      }
      try {
        // Dual callback + Promise handling for Firefox (callback-only chrome.*)
        // and Chromium MV3 / Promise-based mocks.
        const maybePromise = chrome.runtime.sendMessage(message, (response) => {
          if (chrome?.runtime?.lastError) {
            finish(null)
            return
          }
          finish(response)
        })
        if (maybePromise && typeof maybePromise.then === "function") {
          maybePromise.then(
            (response) => finish(response),
            () => finish(null)
          )
        }
      } catch (_error) {
        // The extension was reloaded or is unavailable; let the browser answer.
        finish(null)
      }
    })
  }

  function offerPasskey(data, reply) {
    offers.set(data.id, data)
    renderBanner(data.id, reply.rpId)
  }

  function withdrawOffer(id) {
    if (!offers.delete(id)) return
    if (activeOfferId === id) removeBanner()
  }

  async function useOffer(id) {
    const data = offers.get(id)
    if (!data) return

    offers.delete(id)
    removeBanner()
    const options =
      data.options && typeof data.options === "object"
        ? { ...data.options, allowCredentials: [] }
        : { allowCredentials: [] }
    answer(id, await send({ type: "passkey:request", id, kind: "get", options, conditional: false }))
  }

  function renderBanner(id, rpId) {
    removeBanner()

    banner = document.createElement("div")
    activeOfferId = id
    const shadow = banner.attachShadow({ mode: "closed" })

    shadow.innerHTML = `
      <style>
        :host { all: initial; }
        .bar {
          position: fixed; top: 16px; right: 16px; z-index: 2147483647;
          display: flex; align-items: center; gap: 10px; max-width: min(380px, calc(100vw - 32px));
          padding: 10px 12px; border-radius: 10px; border: 1px solid #3a3f4b;
          background: #1a1a1d; color: #e5e2e1; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
          font: 13px/1.4 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
        }
        p { margin: 0; flex: 1; min-width: 0; overflow-wrap: anywhere; }
        button {
          font: inherit; border-radius: 8px; padding: 6px 10px; cursor: pointer;
          border: 1px solid transparent;
        }
        .use { background: #5f87b8; color: #fff; }
        .close { background: transparent; color: #e5e2e1b3; border-color: #3a3f4b; }
      </style>
      <div class="bar" role="dialog" aria-label="Elektrine passkey">
        <p></p>
        <button class="use" type="button">Use passkey</button>
        <button class="close" type="button" aria-label="Dismiss">✕</button>
      </div>
    `
    shadow.querySelector("p").textContent = `Sign in to ${rpId} with a passkey from Elektrine?`
    shadow.querySelector(".use").addEventListener("click", (event) => {
      if (event && event.isTrusted !== true) return
      void useOffer(id)
    })
    shadow.querySelector(".close").addEventListener("click", (event) => {
      if (event && event.isTrusted !== true) return
      offers.delete(id)
      removeBanner()
      answer(id, { action: "fallback" })
    })

    document.documentElement.appendChild(banner)
  }

  function removeBanner() {
    banner?.remove()
    banner = null
    activeOfferId = null
  }
})()
