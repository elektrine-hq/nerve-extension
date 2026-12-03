// Overwrites the clipboard with an empty string. Without clipboardRead the
// extension cannot tell whether the copied secret is still there, so it clears
// whatever the clipboard holds.
export async function clearClipboard(doc = document) {
  if (copyEmptyText(doc)) return

  await navigator.clipboard.writeText("")
}

// execCommand works in documents that do not have focus, such as the offscreen
// document; the copy handler replaces whatever would have been copied.
function copyEmptyText(doc) {
  const onCopy = (event) => {
    event.clipboardData.setData("text/plain", "")
    event.preventDefault()
  }

  doc.addEventListener("copy", onCopy)

  try {
    return doc.execCommand("copy")
  } catch (_error) {
    return false
  } finally {
    doc.removeEventListener("copy", onCopy)
  }
}
