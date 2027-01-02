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
        :host {
          all: initial;
          color-scheme: dark;
          --bg: #0c0f14;
          --surface: #131820;
          --line: #222a35;
          --text: #dce6f0;
          --muted: #dce6f0b3;
          --primary: #5ec8ff;
          --on-primary: #03131f;
          --accent: #ff6a24;
          --shadow: 0 12px 32px -6px rgba(0, 0, 0, 0.5);
        }
        @media (prefers-color-scheme: light) {
          :host {
            color-scheme: light;
            --bg: #f5f7fa;
            --surface: #f5f7fa;
            --line: #d8dfe8;
            --text: #121821;
            --muted: #121821b3;
            --primary: #1f5f99;
            --on-primary: #ffffff;
            --accent: #b83d0a;
            --shadow: 0 12px 32px -6px rgba(18, 24, 33, 0.18);
          }
        }
        * { box-sizing: border-box; }
        .bar {
          position: fixed; top: 16px; right: 16px; z-index: 2147483647;
          display: flex; align-items: center; gap: 10px; max-width: min(400px, calc(100vw - 32px));
          padding: 10px 12px; border-radius: 0; border: 1px solid var(--line);
          background: var(--surface); color: var(--text); box-shadow: var(--shadow);
          font: 14px/1.45 "Geist", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          -webkit-font-smoothing: antialiased;
        }
        .mark { width: 14px; height: 13px; flex: none; fill: currentColor; }
        p { margin: 0; flex: 1; min-width: 0; overflow-wrap: anywhere; }
        button {
          font: inherit; font-size: 13px; font-weight: 500; border-radius: 0;
          cursor: pointer; border: 1px solid transparent; white-space: nowrap;
          transition: background 100ms ease, border-color 100ms ease, color 100ms ease;
        }
        button:focus-visible { outline: 1px solid var(--accent); outline-offset: 2px; }
        .use {
          height: 32px; padding: 0 12px;
          background: color-mix(in srgb, var(--primary) 88%, var(--bg));
          border-color: color-mix(in srgb, var(--primary) 88%, var(--bg));
          color: var(--on-primary);
        }
        .use:hover { background: var(--primary); border-color: var(--primary); }
        .close {
          display: inline-flex; align-items: center; justify-content: center;
          width: 28px; height: 28px; padding: 0; flex: none;
          background: transparent; color: var(--muted); border-color: transparent;
        }
        .close:hover { background: color-mix(in srgb, var(--text) 8%, var(--surface)); color: var(--text); border-color: var(--line); }
        .close svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round; }
      </style>
      <div class="bar" role="dialog" aria-label="Elektrine passkey">
        <svg class="mark" viewBox="0 0 72 66" aria-hidden="true"><path d="M15.872 0V38.784L55.168 21.248V0H71.168V31.616L31.744 49.152H71.168V65.152H0V0H15.872Z"/></svg>
        <p></p>
        <button class="use" type="button">Use passkey</button>
        <button class="close" type="button" aria-label="Dismiss"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 18 18 6M6 6l12 12"/></svg></button>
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
