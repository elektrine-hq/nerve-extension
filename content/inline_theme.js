globalThis.nerveContent = globalThis.nerveContent || {}

globalThis.nerveContent.inlineTheme = (function inlineTheme() {
  // The website's stock palettes; keep in sync with lib/theme.js.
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

  function normalizeTheme(theme) {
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

  function isLightColor(hex) {
    const red = Number.parseInt(hex.slice(1, 3), 16)
    const green = Number.parseInt(hex.slice(3, 5), 16)
    const blue = Number.parseInt(hex.slice(5, 7), 16)

    return (0.299 * red + 0.587 * green + 0.114 * blue) / 255 > 0.5
  }

  function resolveTheme(theme, { monarchMode = false } = {}) {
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

    return window.matchMedia?.("(prefers-color-scheme: light)")?.matches
      ? withMonarch("light", LIGHT_THEME_VALUES)
      : withMonarch("dark", DARK_THEME_VALUES)
  }

  return { CSS_VAR_BY_THEME_KEY, resolveTheme }
})()

globalThis.nerveContent.inlineStyles = `
  :host {
    all: initial;
    color-scheme: dark;
    --bg: #0c0f14;
    --bg-elevated: #131820;
    --bg-muted: #222a35;
    --text: #dce6f0;
    --muted: #dce6f0b3;
    --muted-strong: #dce6f0db;
    --primary: #5ec8ff;
    --secondary: #8a9cff;
    --accent: #ff6a24;
    --info: #52a8ff;
    --primary-strong: color-mix(in srgb, var(--primary) 78%, #ffffff 22%);
    --on-primary: #03131f;
    --success: #00d492;
    --warning: #ffb900;
    --error: #ff4757;
    --shadow: 0 12px 32px -6px rgba(0, 0, 0, 0.5);
    /* Fallbacks referenced by inline_layout.js when a field has no usable colors. */
    --field: var(--bg-elevated);
    --line: var(--bg-muted);
    /* Derived surfaces. applyInlineTheme sets --surface and --input-bg per
       scheme: the raised shade in dark, near-white in light. */
    --surface: var(--bg-elevated);
    --input-bg: var(--bg);
    --row-hover: color-mix(in srgb, var(--surface) 90%, var(--primary) 10%);
    --row-active: color-mix(in srgb, var(--surface) 82%, var(--primary) 18%);
    --focus-ring: color-mix(in srgb, var(--accent) 72%, var(--bg-muted));
    --font: "Geist", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --mono: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }

  .nerve-button,
  .nerve-popover,
  .nerve-banner,
  .nerve-popover *,
  .nerve-banner * {
    box-sizing: border-box;
  }

  .nerve-button,
  .nerve-popover,
  .nerve-banner {
    font-family: var(--font);
    font-size: 14px;
    line-height: 1.45;
    color: var(--text);
    -webkit-font-smoothing: antialiased;
  }

  :where(.nerve-popover, .nerve-banner) :where(button, input) {
    font: inherit;
    color: inherit;
    margin: 0;
  }

  .nerve-icon {
    display: block;
    flex: none;
    width: 16px;
    height: 16px;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.75;
    stroke-linecap: round;
    stroke-linejoin: round;
  }

  .nerve-mark {
    display: block;
    flex: none;
    width: 14px;
    height: 13px;
    fill: currentColor;
  }

  /* ---------- Inline field button ---------- */

  .nerve-button {
    position: fixed;
    inset: auto;
    z-index: 2147483647;
    display: none;
    align-items: center;
    justify-content: center;
    width: var(--inline-size, 28px);
    height: var(--inline-size, 28px);
    margin: 0;
    padding: 0;
    border: 0;
    /* Inside the page's own field, so it follows that field's corners. */
    border-radius: var(--inline-radius, 4px);
    background: var(--inline-bg, transparent);
    color: var(--inline-fg, var(--muted-strong));
    cursor: pointer;
    opacity: 0.55;
    transition:
      opacity 120ms ease,
      color 120ms ease,
      background 120ms ease;
  }

  .nerve-button:hover,
  .nerve-button:focus-visible,
  .nerve-button[aria-expanded="true"] {
    opacity: 1;
    color: var(--primary);
    background: color-mix(in srgb, var(--inline-bg, var(--surface)) 86%, var(--primary) 14%);
  }

  .nerve-button:focus-visible {
    outline: 1px solid var(--accent);
    outline-offset: -1px;
  }

  .nerve-logo {
    display: block;
    width: calc(var(--inline-size, 28px) * 0.56);
    height: calc(var(--inline-size, 28px) * 0.52);
    fill: currentColor;
  }

  /* ---------- Suggestions dropdown ---------- */

  .nerve-popover {
    position: fixed;
    inset: auto;
    z-index: 2147483647;
    display: none;
    width: var(--popover-width, 340px);
    margin: 0;
    padding: 0;
    overflow: hidden;
    border: 1px solid var(--bg-muted);
    border-radius: 0;
    background: var(--surface);
    box-shadow: var(--shadow);
  }

  .nerve-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    height: 38px;
    padding: 0 12px;
    border-bottom: 1px solid var(--bg-muted);
    background: var(--surface);
  }

  .nerve-brand {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    white-space: nowrap;
  }

  .nerve-brand .nerve-mark {
    color: var(--text);
  }

  .nerve-host {
    min-width: 0;
    overflow: hidden;
    color: var(--muted);
    font-size: 13px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .nerve-section-label {
    margin: 0;
    padding: 10px 12px 4px;
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
  }

  .nerve-list {
    max-height: 264px;
    overflow-y: auto;
    padding: 0 0 4px;
    overscroll-behavior: contain;
  }

  .nerve-item {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    min-height: 48px;
    padding: 7px 12px;
    border: 0;
    border-radius: 0;
    background: transparent;
    text-align: left;
    cursor: pointer;
    transition: background 100ms ease;
  }

  .nerve-item:hover,
  .nerve-item:focus-visible {
    background: var(--row-hover);
  }

  .nerve-item:active {
    background: var(--row-active);
  }

  .nerve-item:focus-visible {
    outline: 1px solid var(--accent);
    outline-offset: -1px;
  }

  .nerve-item:disabled {
    cursor: progress;
    opacity: 0.6;
  }

  .nerve-avatar {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    width: 32px;
    height: 32px;
    border-radius: 999px;
    background: var(--bg-muted);
    color: var(--muted-strong);
    font-size: 14px;
    font-weight: 600;
    line-height: 1;
    text-transform: uppercase;
  }

  .nerve-item-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    flex: 1;
  }

  .nerve-item-title,
  .nerve-item-meta {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .nerve-item-title {
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
  }

  .nerve-item-meta {
    color: var(--muted);
    font-size: 13px;
  }

  .nerve-item-fill {
    flex: none;
    color: var(--primary);
    font-size: 13px;
    font-weight: 600;
    opacity: 0;
    transition: opacity 100ms ease;
  }

  .nerve-item:hover .nerve-item-fill,
  .nerve-item:focus-visible .nerve-item-fill {
    opacity: 1;
  }

  .nerve-suggest {
    display: flex;
    align-items: center;
    padding-right: 6px;
  }

  .nerve-suggest .nerve-item {
    flex: 1;
    min-width: 0;
  }

  .nerve-suggest .nerve-avatar {
    color: var(--primary);
  }

  .nerve-mono {
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
    letter-spacing: 0.01em;
    color: var(--muted-strong);
  }

  .nerve-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    width: 32px;
    height: 32px;
    padding: 0;
    border: 0;
    border-radius: 0;
    background: transparent;
    color: var(--muted-strong);
    cursor: pointer;
  }

  .nerve-icon-btn:hover {
    background: var(--row-hover);
    color: var(--primary);
  }

  .nerve-icon-btn:focus-visible {
    outline: 1px solid var(--accent);
    outline-offset: -1px;
  }

  .nerve-suggest-note {
    margin: 0;
    padding: 6px 12px 10px;
    border-top: 1px solid var(--bg-muted);
    color: var(--muted);
    font-size: 13px;
  }

  .nerve-foot {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding: 4px 6px;
    border-top: 1px solid var(--bg-muted);
  }

  .nerve-text-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 8px;
    border: 0;
    border-radius: 0;
    background: transparent;
    color: var(--primary);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }

  .nerve-text-btn .nerve-icon {
    width: 14px;
    height: 14px;
  }

  .nerve-text-btn:hover {
    background: var(--row-hover);
    color: var(--primary-strong);
  }

  .nerve-text-btn:focus-visible,
  .nerve-btn:focus-visible,
  .nerve-close:focus-visible {
    outline: 1px solid var(--accent);
    outline-offset: 2px;
  }

  .nerve-state {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 20px 20px 18px;
    text-align: center;
  }

  .nerve-state-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 36px;
    height: 36px;
    margin-bottom: 10px;
    border-radius: 999px;
    background: var(--bg-muted);
    color: var(--muted-strong);
  }

  .nerve-state-icon .nerve-icon {
    width: 18px;
    height: 18px;
  }

  .nerve-state-icon.is-error {
    background: color-mix(in srgb, var(--error) 16%, var(--bg-elevated));
    color: var(--error);
  }

  .nerve-state-icon.is-loading {
    background: transparent;
  }

  .nerve-state-title {
    margin: 0;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
  }

  .nerve-state-text {
    margin: 4px 0 0;
    max-width: 260px;
    color: var(--muted);
    font-size: 13px;
    line-height: 1.5;
    overflow-wrap: anywhere;
  }

  .nerve-state-actions {
    display: flex;
    gap: 8px;
    margin-top: 14px;
  }

  .nerve-spinner {
    width: 18px;
    height: 18px;
    border: 2px solid var(--bg-muted);
    border-top-color: var(--primary);
    border-radius: 999px;
    animation: nerve-spin 700ms linear infinite;
  }

  @keyframes nerve-spin {
    to {
      transform: rotate(360deg);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .nerve-spinner {
      animation-duration: 2s;
    }

    .nerve-button,
    .nerve-item,
    .nerve-item-fill,
    .nerve-btn {
      transition: none;
    }
  }

  /* ---------- Buttons ---------- */

  .nerve-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 34px;
    padding: 0 14px;
    border: 1px solid color-mix(in srgb, var(--text) 18%, transparent);
    border-radius: 0;
    background: color-mix(in srgb, var(--bg-elevated) 68%, var(--bg));
    color: color-mix(in srgb, var(--text) 90%, transparent);
    font-size: 14px;
    font-weight: 500;
    letter-spacing: 0.01em;
    white-space: nowrap;
    cursor: pointer;
    transition:
      background 100ms ease,
      border-color 100ms ease,
      color 100ms ease;
  }

  .nerve-btn:not(:disabled):hover {
    background: color-mix(in srgb, var(--text) 8%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--text) 34%, transparent);
    color: var(--text);
  }

  :host([data-theme="light"]) .nerve-btn:not(.is-primary),
  :host([style*="color-scheme: light"]) .nerve-btn:not(.is-primary) {
    background: var(--bg);
    border-color: color-mix(in srgb, var(--text) 18%, transparent);
  }

  :host([data-theme="light"]) .nerve-btn:not(.is-primary):not(:disabled):hover,
  :host([style*="color-scheme: light"]) .nerve-btn:not(.is-primary):not(:disabled):hover {
    background: color-mix(in srgb, var(--bg-elevated) 80%, var(--text) 4%);
    border-color: color-mix(in srgb, var(--text) 34%, transparent);
  }

  .nerve-btn.is-primary {
    border-color: color-mix(in srgb, var(--primary) 88%, var(--bg));
    background: color-mix(in srgb, var(--primary) 88%, var(--bg));
    color: var(--on-primary);
  }

  .nerve-btn.is-primary:not(:disabled):hover {
    border-color: var(--primary);
    background: var(--primary);
  }

  .nerve-btn.is-primary:not(:disabled):active {
    border-color: color-mix(in srgb, var(--primary) 72%, var(--bg));
    background: color-mix(in srgb, var(--primary) 72%, var(--bg));
  }

  :host([data-theme="light"]) .nerve-btn.is-primary,
  :host([style*="color-scheme: light"]) .nerve-btn.is-primary {
    border-color: var(--primary);
    background: var(--primary);
  }

  :host([data-theme="light"]) .nerve-btn.is-primary:not(:disabled):hover,
  :host([style*="color-scheme: light"]) .nerve-btn.is-primary:not(:disabled):hover {
    border-color: color-mix(in srgb, var(--primary) 86%, var(--bg));
    background: color-mix(in srgb, var(--primary) 86%, var(--bg));
  }

  .nerve-btn:disabled {
    opacity: 1;
    background: color-mix(in srgb, var(--bg) 45%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--text) 11%, transparent);
    color: color-mix(in srgb, var(--text) 38%, transparent);
    cursor: not-allowed;
  }

  :host([data-theme="light"]) .nerve-btn:disabled,
  :host([style*="color-scheme: light"]) .nerve-btn:disabled {
    background: color-mix(in srgb, var(--bg-elevated) 65%, var(--bg));
    border-color: color-mix(in srgb, var(--text) 13%, transparent);
    color: color-mix(in srgb, var(--text) 40%, transparent);
  }

  /* ---------- Save / update banner ---------- */

  .nerve-banner {
    position: fixed;
    inset: auto;
    top: 16px;
    right: 16px;
    z-index: 2147483647;
    display: none;
    width: min(360px, calc(100vw - 32px));
    margin: 0;
    padding: 0;
    overflow: hidden;
    border: 1px solid var(--bg-muted);
    border-radius: 0;
    background: var(--surface);
    box-shadow: var(--shadow);
  }

  .nerve-card-head {
    display: flex;
    align-items: center;
    gap: 8px;
    height: 42px;
    padding: 0 6px 0 12px;
    border-bottom: 1px solid var(--bg-muted);
    background: var(--surface);
  }

  .nerve-card-head .nerve-mark {
    color: var(--text);
  }

  .nerve-card-title {
    flex: 1;
    min-width: 0;
    margin: 0;
    overflow: hidden;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .nerve-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    width: 28px;
    height: 28px;
    padding: 0;
    border: 0;
    border-radius: 0;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
  }

  .nerve-close:hover {
    background: var(--row-hover);
    color: var(--text);
  }

  .nerve-card-body {
    padding: 12px;
  }

  .nerve-site {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }

  .nerve-site-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .nerve-site-host {
    overflow: hidden;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .nerve-site-user {
    overflow: hidden;
    color: var(--muted);
    font-size: 13px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .nerve-card-text {
    margin: 0;
    color: var(--muted);
    font-size: 13px;
    line-height: 1.5;
  }

  .nerve-fields {
    display: grid;
    gap: 10px;
    margin-top: 12px;
  }

  .nerve-field {
    display: grid;
    gap: 4px;
  }

  .nerve-field label {
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
  }

  .nerve-field input {
    width: 100%;
    height: 36px;
    padding: 0 10px;
    border: 1px solid var(--bg-muted);
    border-radius: 0;
    background: var(--input-bg);
    color: var(--text);
    font-size: 14px;
    box-shadow: none;
    outline: none;
  }

  .nerve-field input:focus {
    border-color: color-mix(in srgb, var(--accent) 72%, var(--bg-muted));
    outline: 1px solid color-mix(in srgb, var(--accent) 42%, transparent);
    outline-offset: 0;
  }

  .nerve-card-error {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    margin: 10px 0 0;
    color: var(--error);
    font-size: 13px;
    line-height: 1.45;
  }

  .nerve-card-error .nerve-icon {
    width: 14px;
    height: 14px;
    margin-top: 2px;
  }

  .nerve-card-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 0 12px 12px;
  }

  /* Compact status toast in the banner slot. */

  .nerve-toast {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 11px 12px;
    border-left: 2px solid var(--primary);
  }

  .nerve-toast.is-success {
    border-left-color: var(--success);
  }

  .nerve-toast.is-warning {
    border-left-color: var(--warning);
  }

  .nerve-toast.is-error {
    border-left-color: var(--error);
  }

  .nerve-toast-icon {
    display: inline-flex;
    margin-top: 1px;
    color: var(--primary);
  }

  .nerve-toast.is-success .nerve-toast-icon {
    color: var(--success);
  }

  .nerve-toast.is-warning .nerve-toast-icon {
    color: var(--warning);
  }

  .nerve-toast.is-error .nerve-toast-icon {
    color: var(--error);
  }

  .nerve-toast-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .nerve-toast-title {
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
  }

  .nerve-toast-message {
    margin: 0;
    color: var(--text);
    font-size: 14px;
    line-height: 1.45;
    overflow-wrap: anywhere;
  }

  .nerve-toast .nerve-close {
    margin: -5px -6px -5px auto;
  }

  .nerve-card-actions .nerve-never {
    align-self: center;
    margin-right: auto;
    padding: 0 4px;
    color: var(--muted-strong);
  }
`
