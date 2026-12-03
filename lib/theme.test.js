import assert from "node:assert/strict"
import test from "node:test"
import { onPrimaryColor, resolveTheme } from "./theme.js"

test("resolveTheme uses main-app accent colors and applies Monarch red unless custom theme is set", () => {
  const dark = resolveTheme({ mode: "dark" }, false)
  assert.equal(dark.scheme, "dark")
  assert.equal(dark.monarch, false)
  assert.equal(dark.values.color_primary, "#5ec8ff")
  assert.equal(dark.values.color_accent, "#ff6a24")

  const light = resolveTheme({ mode: "light" }, false)
  assert.equal(light.scheme, "light")
  assert.equal(light.monarch, false)
  assert.equal(light.values.color_primary, "#1f5f99")
  assert.equal(light.values.color_accent, "#b83d0a")

  const monarchDark = resolveTheme({ mode: "dark" }, false, { monarchMode: true })
  assert.equal(monarchDark.scheme, "dark")
  assert.equal(monarchDark.monarch, true)
  assert.equal(monarchDark.values.color_primary, "#ff4757")
  assert.equal(monarchDark.values.color_secondary, "#ff6b81")
  assert.equal(monarchDark.values.color_accent, "#ff4757")

  const monarchLight = resolveTheme({ mode: "light" }, false, { monarchMode: true })
  assert.equal(monarchLight.scheme, "light")
  assert.equal(monarchLight.monarch, true)
  assert.equal(monarchLight.values.color_primary, "#c81e1e")
  assert.equal(monarchLight.values.color_secondary, "#991b1b")
  assert.equal(monarchLight.values.color_accent, "#c81e1e")

  const customWithMonarch = resolveTheme(
    { mode: "custom", values: { color_primary: "#22aa88", color_base_100: "#0c0f14" } },
    false,
    { monarchMode: true }
  )
  assert.equal(customWithMonarch.monarch, false)
  assert.equal(customWithMonarch.values.color_primary, "#22aa88")

  assert.equal(onPrimaryColor("#ff4757"), "#03131f")
  assert.equal(onPrimaryColor("#5ec8ff"), "#03131f")
  assert.equal(onPrimaryColor("#c81e1e"), "#ffffff")
  assert.equal(onPrimaryColor("#1f5f99"), "#ffffff")
})
