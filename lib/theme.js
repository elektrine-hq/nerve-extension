// Stock Elektrine palettes. Keep in sync with content/inline_theme.js,
// which content scripts load instead.
const DARK_THEME_VALUES = {
  color_primary: "#5ec8ff",
  color_secondary: "#8a9cff",
  color_accent: "#ff6a24",
  color_base_100: "#0c0f14",
  color_base_200: "#131820",
  color_base_300: "#222a35",
  color_base_content: "#dce6f0",
  color_info: "#52a8ff",
  color_success: "#00d492",
  color_warning: "#ffb900",
  color_error: "#ff4757"
}

const LIGHT_THEME_VALUES = {
  color_primary: "#1f5f99",
  color_secondary: "#4338ca",
  color_accent: "#b83d0a",
  color_base_100: "#f5f7fa",
  color_base_200: "#ebeff4",
  color_base_300: "#d8dfe8",
  color_base_content: "#121821",
  color_info: "#1d4ed8",
  color_success: "#047857",
  color_warning: "#8a5a00",
  color_error: "#c81e1e"
}

// Monarch accounts default to phosphor-red primary/accent unless a custom theme
// is configured, matching the web app and elektrined.
const MONARCH_DARK_OVERRIDES = {
  color_primary: "#ff4757",
  color_secondary: "#ff6b81",
  color_accent: "#ff4757"
}

const MONARCH_LIGHT_OVERRIDES = {
  color_primary: "#c81e1e",
  color_secondary: "#991b1b",
  color_accent: "#c81e1e"
}

const CSS_VAR_BY_THEME_KEY = {
  color_primary: "--primary",
  color_secondary: "--secondary",
  color_accent: "--accent",
  color_base_100: "--bg",
  color_base_200: "--bg-elevated",
  color_base_300: "--bg-muted",
  color_base_content: "--text",
  color_info: "--info",
  color_success: "--success",
  color_warning: "--warning",
  color_error: "--error"
}

const HEX_COLOR_PATTERN = /^#[0-9a-f]{6}$/i
const SYSTEM_LIGHT_QUERY = "(prefers-color-scheme: light)"

let appliedSettings = null
let watchingSystemTheme = false

export function normalizeTheme(theme) {
  const values = theme?.values && typeof theme.values === "object" ? theme.values : theme

  if (!values || typeof values !== "object") {
    return null
  }

  const normalized = {}

  for (const key of Object.keys(DARK_THEME_VALUES)) {
    const value = values[key]

    if (typeof value === "string" && HEX_COLOR_PATTERN.test(value.trim())) {
      normalized[key] = value.trim().toLowerCase()
    }
  }

  return { values: normalized }
}

// Mirrors the website: light and dark use the stock palettes, system follows
// the OS, and custom uses the account's palette. Monarch accounts override the
// stock palette with phosphor red unless a custom theme is set. A theme without
// a mode comes from an older server and is treated as custom.
export function resolveTheme(theme, prefersLight = systemPrefersLight(), { monarchMode = false } = {}) {
  const mode = theme?.mode
  const withMonarch = (scheme, base) => {
    if (!monarchMode) return { scheme, values: { ...base }, monarch: false }
    const overrides = scheme === "light" ? MONARCH_LIGHT_OVERRIDES : MONARCH_DARK_OVERRIDES
    return { scheme, values: { ...base, ...overrides }, monarch: true }
  }

  if (mode === "light") return withMonarch("light", LIGHT_THEME_VALUES)
  if (mode === "dark") return withMonarch("dark", DARK_THEME_VALUES)

  const custom = mode === "custom" || (theme && !mode) ? normalizeTheme(theme)?.values : null

  if (custom && Object.keys(custom).length) {
    const scheme = isLightColor(custom.color_base_100 || DARK_THEME_VALUES.color_base_100) ? "light" : "dark"
    const base = scheme === "light" ? LIGHT_THEME_VALUES : DARK_THEME_VALUES
    return { scheme, values: { ...base, ...custom }, monarch: false }
  }

  return prefersLight
    ? withMonarch("light", LIGHT_THEME_VALUES)
    : withMonarch("dark", DARK_THEME_VALUES)
}

export function applyTheme(settings = {}) {
  appliedSettings = settings
  watchSystemTheme()

  const monarchMode = Boolean(settings.apiToken && settings.monarchMode)
  const { scheme, values, monarch } = resolveTheme(
    settings.apiToken ? settings.theme : null,
    systemPrefersLight(),
    { monarchMode }
  )
  const root = document.documentElement

  for (const [themeKey, cssVar] of Object.entries(CSS_VAR_BY_THEME_KEY)) {
    root.style.setProperty(cssVar, values[themeKey])
  }

  root.style.colorScheme = scheme
  root.dataset.theme = scheme
  root.dataset.monarch = monarch ? "true" : "false"
  root.style.setProperty("--muted", `${values.color_base_content}b3`)
  root.style.setProperty("--muted-strong", `${values.color_base_content}db`)
  root.style.setProperty(
    "--on-primary",
    monarch && scheme === "dark" ? "#180205" : onPrimaryColor(values.color_primary)
  )
  root.style.setProperty(
    "--primary-strong",
    `color-mix(in srgb, var(--primary) 78%, ${scheme === "light" ? "#000000" : "#ffffff"} 22%)`
  )
}

function systemPrefersLight() {
  return Boolean(globalThis.matchMedia?.(SYSTEM_LIGHT_QUERY)?.matches)
}

function watchSystemTheme() {
  if (watchingSystemTheme || !globalThis.matchMedia) return

  watchingSystemTheme = true
  globalThis.matchMedia(SYSTEM_LIGHT_QUERY).addEventListener("change", () => {
    if (appliedSettings) applyTheme(appliedSettings)
  })
}

export function onPrimaryColor(hex) {
  if (typeof hex !== "string" || !HEX_COLOR_PATTERN.test(hex)) {
    return "#03131f"
  }

  const channel = (offset) => {
    const value = Number.parseInt(hex.slice(offset, offset + 2), 16) / 255
    return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
  }
  const luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
  const contrastWithWhite = 1.05 / (luminance + 0.05)
  const contrastWithDark = (luminance + 0.05) / 0.0569

  return contrastWithDark >= contrastWithWhite ? "#03131f" : "#ffffff"
}

function isLightColor(hex) {
  const red = Number.parseInt(hex.slice(1, 3), 16)
  const green = Number.parseInt(hex.slice(3, 5), 16)
  const blue = Number.parseInt(hex.slice(5, 7), 16)

  return (0.299 * red + 0.587 * green + 0.114 * blue) / 255 > 0.5
}
