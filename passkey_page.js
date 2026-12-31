// Runs in the page's own world, before the page's scripts, so a site's call
// to navigator.credentials reaches Nerve first. It only relays: the
// extension decides whether Nerve answers, and when it does not, the
// browser's own create() or get() runs with the same options.
(function passkeyPage() {
  const credentials = navigator.credentials

  if (!credentials || typeof window.PublicKeyCredential !== "function") return

  // Elektrine's own sign-in and vault unlock always use native browser WebAuthn
  // synchronously inside the click gesture without passing through Nerve's relay.
  const pageHost = String(window.location?.hostname || "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "")
  if (pageHost === "elektrine.com" || pageHost === "www.elektrine.com") return

  const CHANNEL = "elektrine-nerve-passkey"
  const BRIDGE_ACK_TIMEOUT_MS = 1500
  const nativeCreate = credentials.create.bind(credentials)
  const nativeGet = credentials.get.bind(credentials)
  const pending = new Map()

  window.addEventListener("message", (event) => {
    const data = event.data

    if (
      event.source !== window ||
      event.origin !== window.location.origin ||
      event.origin === "null" ||
      data?.channel !== CHANNEL ||
      data.direction !== "to-page"
    ) {
      return
    }

    const entry = pending.get(data.id)
    if (!entry) return

    if (data.kind === "ack") {
      if (entry.ackTimer !== null && typeof clearTimeout === "function") {
        clearTimeout(entry.ackTimer)
        entry.ackTimer = null
      }
      return
    }

    pending.delete(data.id)
    if (entry.ackTimer !== null && typeof clearTimeout === "function") {
      clearTimeout(entry.ackTimer)
      entry.ackTimer = null
    }
    entry.resolve(data.reply || { action: "fallback" })
  })

  credentials.create = function create(options) {
    if (!options?.publicKey) return nativeCreate(options)
    return relay("create", options, () => nativeCreate(options))
  }

  credentials.get = function get(options) {
    if (!options?.publicKey) return nativeGet(options)
    return relay("get", options, () => nativeGet(options))
  }

  async function relay(kind, options, native) {
    const signal = options.signal

    if (signal?.aborted) throw abortError(signal)

    let publicKey

    try {
      publicKey = serialize(kind, options.publicKey)
    } catch (_error) {
      return native()
    }

    const reply = await ask(kind, publicKey, options.mediation === "conditional", signal)

    switch (reply.action) {
      case "result":
        return toCredential(reply.credential)
      case "error":
        throw new DOMException(reply.message || "The request failed.", reply.name || "NotAllowedError")
      case "cancel":
        throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError")
      case "aborted":
        throw abortError(signal)
      default:
        return native()
    }
  }

  function ask(kind, publicKey, conditional, signal) {
    const id = randomId()

    return new Promise((resolve) => {
      const entry = { resolve, ackTimer: null }
      pending.set(id, entry)

      if (typeof setTimeout === "function") {
        entry.ackTimer = setTimeout(() => {
          if (!pending.delete(id)) return
          entry.ackTimer = null
          resolve({ action: "fallback" })
        }, BRIDGE_ACK_TIMEOUT_MS)
        entry.ackTimer?.unref?.()
      }

      signal?.addEventListener(
        "abort",
        () => {
          if (!pending.delete(id)) return
          if (entry.ackTimer !== null && typeof clearTimeout === "function") {
            clearTimeout(entry.ackTimer)
            entry.ackTimer = null
          }
          window.postMessage({ channel: CHANNEL, direction: "to-extension", kind: "abort", id }, window.location.origin)
          resolve({ action: "aborted" })
        },
        { once: true }
      )

      window.postMessage(
        { channel: CHANNEL, direction: "to-extension", kind, id, options: publicKey, conditional },
        window.location.origin
      )
    })
  }

  function abortError(signal) {
    return signal?.reason ?? new DOMException("The operation was aborted.", "AbortError")
  }

  function serialize(kind, publicKey) {
    const base = {
      challenge: toBase64Url(publicKey.challenge),
      timeout: publicKey.timeout,
      extensions: plainExtensions(publicKey.extensions)
    }

    if (kind === "create") {
      return {
        ...base,
        rp: { id: publicKey.rp?.id, name: publicKey.rp?.name },
        user: {
          id: toBase64Url(publicKey.user.id),
          name: publicKey.user.name,
          displayName: publicKey.user.displayName
        },
        pubKeyCredParams: (publicKey.pubKeyCredParams || []).map(({ type, alg }) => ({ type, alg })),
        excludeCredentials: descriptors(publicKey.excludeCredentials),
        authenticatorSelection: publicKey.authenticatorSelection
          ? { ...publicKey.authenticatorSelection }
          : undefined,
        attestation: publicKey.attestation
      }
    }

    return {
      ...base,
      rpId: publicKey.rpId,
      allowCredentials: descriptors(publicKey.allowCredentials),
      userVerification: publicKey.userVerification
    }
  }

  function descriptors(list) {
    return (list || []).map((descriptor) => ({ type: descriptor.type, id: toBase64Url(descriptor.id) }))
  }

  // Only whether an extension was asked for matters to Nerve, and its inputs
  // may hold buffers that do not survive postMessage as plain data.
  function plainExtensions(extensions) {
    if (!extensions) return {}

    return Object.fromEntries(Object.keys(extensions).map((name) => [name, Boolean(extensions[name])]))
  }

  function toCredential(data) {
    const isCreate = Boolean(data.response.attestationObject)
    const Response = isCreate ? window.AuthenticatorAttestationResponse : window.AuthenticatorAssertionResponse
    const response = Object.create(Response.prototype)
    const fields = { clientDataJSON: toBuffer(data.response.clientDataJSON) }

    if (isCreate) {
      fields.attestationObject = toBuffer(data.response.attestationObject)
      defineMethods(response, {
        getAuthenticatorData: () => toBuffer(data.response.authenticatorData),
        getPublicKey: () => toBuffer(data.response.publicKey),
        getPublicKeyAlgorithm: () => data.response.publicKeyAlgorithm,
        getTransports: () => [...data.response.transports]
      })
    } else {
      fields.authenticatorData = toBuffer(data.response.authenticatorData)
      fields.signature = toBuffer(data.response.signature)
      fields.userHandle = data.response.userHandle ? toBuffer(data.response.userHandle) : null
    }

    defineValues(response, fields)

    const credential = Object.create(window.PublicKeyCredential.prototype)

    defineValues(credential, {
      id: data.id,
      rawId: toBuffer(data.rawId),
      type: data.type,
      authenticatorAttachment: data.authenticatorAttachment,
      response
    })
    defineMethods(credential, {
      getClientExtensionResults: () => structuredClone(data.clientExtensionResults || {}),
      toJSON: () => ({
        id: data.id,
        rawId: data.rawId,
        type: data.type,
        authenticatorAttachment: data.authenticatorAttachment,
        clientExtensionResults: structuredClone(data.clientExtensionResults || {}),
        response: structuredClone(data.response)
      })
    })

    return credential
  }

  function defineValues(target, values) {
    for (const [name, value] of Object.entries(values)) {
      Object.defineProperty(target, name, { value, enumerable: true })
    }
  }

  function defineMethods(target, methods) {
    for (const [name, value] of Object.entries(methods)) {
      Object.defineProperty(target, name, { value, writable: true, configurable: true })
    }
  }

  function toBase64Url(source) {
    const bytes = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source)
    let binary = ""
    bytes.forEach((byte) => {
      binary += String.fromCharCode(byte)
    })
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
  }

  function toBuffer(value) {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/")
    const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4))
    const bytes = new Uint8Array(binary.length)

    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index)
    }

    return bytes.buffer
  }

  function randomId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(12)), (byte) => byte.toString(16).padStart(2, "0")).join("")
  }
})()
