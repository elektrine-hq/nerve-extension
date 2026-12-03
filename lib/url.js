export function safeHost(value) {
  try {
    return new URL(value).hostname
  } catch (_error) {
    return ""
  }
}

export function webHost(value) {
  try {
    const url = new URL(value)
    return ["http:", "https:"].includes(url.protocol) ? url.hostname : ""
  } catch (_error) {
    return ""
  }
}

export function originFromUrl(url) {
  try {
    return new URL(url).origin
  } catch (_error) {
    return ""
  }
}
