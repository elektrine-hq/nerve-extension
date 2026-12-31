(function pairingContentScript() {
  if (window !== window.top) return
  if (window.location.pathname !== "/account/nerve/extension/connect") return
  if (!new URLSearchParams(window.location.search).get("pairing_id")) return

  const form = document.querySelector("form[data-nerve-pairing]")
  if (!form) return

  const KEY_WAIT_MS = 8000
  const CLICK_ARM_MS = 5000

  // Asks the page for this browser's unlocked scoped keys (nerve, engram, soma),
  // which it gives only after a real click on Connect. A locked page, or none
  // answering, just connects.
  function requestVaultKey(done) {
    const id = crypto.randomUUID()
    let finished = false
    let timer = null

    const finish = () => {
      if (finished) return
      finished = true
      clearTimeout(timer)
      window.removeEventListener("message", onMessage)
      done()
    }

    function onMessage(event) {
      if (event.source !== window || event.origin !== window.location.origin) return
      if (event.data?.type !== "nerve-extension:key" || event.data.id !== id) return
      if (typeof event.data.key !== "string") return finish()

      const payload = {
        type: "nerve-pairing:vault-key",
        key: event.data.key,
        keyScope: "nerve",
        ...(typeof event.data.engramKey === "string" && event.data.engramKey.trim() !== ""
          ? { engramKey: event.data.engramKey.trim() }
          : {}),
        ...(typeof event.data.somaKey === "string" && event.data.somaKey.trim() !== ""
          ? { somaKey: event.data.somaKey.trim() }
          : {}),
        ...(typeof event.data.username === "string" && event.data.username.trim() !== ""
          ? { username: event.data.username.trim() }
          : {})
      }
      chrome.runtime.sendMessage(payload, () => {
        void chrome.runtime.lastError
        finish()
      })
    }

    timer = setTimeout(finish, KEY_WAIT_MS)
    window.addEventListener("message", onMessage)
    window.postMessage({ type: "nerve-extension:key-request", id }, window.location.origin)
  }

  chrome.runtime.sendMessage({ type: "nerve-pairing:secret" }, (response) => {
    void chrome.runtime.lastError

    const secretInput = form.querySelector('input[name="pairing_secret"]')
    const button = form.querySelector('button[type="submit"]')
    const status = document.querySelector("[data-nerve-pairing-status]")
    const secret = response?.ok ? response.pairingSecret : null

    if (secretInput && button && typeof secret === "string" && /^[a-f0-9]{64}$/.test(secret)) {
      let armedUntil = 0
      button.disabled = false

      button.addEventListener(
        "click",
        (event) => {
          if (event.isTrusted && !button.disabled) {
            armedUntil = Date.now() + CLICK_ARM_MS
          }
        },
        true
      )

      form.addEventListener("submit", (event) => {
        event.preventDefault()
        if (button.disabled || Date.now() >= armedUntil) return
        armedUntil = 0
        button.disabled = true
        requestVaultKey(() => {
          secretInput.value = secret
          HTMLFormElement.prototype.submit.call(form)
        })
      })
      if (status) status.textContent = "Your Nerve extension started this request."
    } else if (status) {
      status.textContent =
        "The Nerve extension in this browser did not start this request. Close this page unless you just clicked Connect in the extension."
    }
  })
})()
