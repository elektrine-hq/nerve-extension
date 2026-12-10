# nerve-extension

Manifest V3 browser extension for Elektrine Nerve: zero-knowledge password, passkey, TOTP, card, identity, and note autofill, Engram page capture, and live frontend code verification for Elektrine web pages.

## Layout

- `manifest.json`: Chrome / Chromium and Firefox (MV3) extension manifest.
- `background.js`: Service worker managing vault session lock/timeout, offline ciphertext cache, autofill routing, Engram capture, and code-verification tab badges.
- `popup.js` / `popup.html`: Toolbar vault UI, generator, TOTP codes, search, and entry editor.
- `options.js` / `options.html`: Connection pairing, vault timeout, theme sync, CSV import/export, and the 1-click independent transparency audit panel (`lib/transparency_audit.js`).
- `content.js` & `content/`: Inline autofill picker, form field detection, save/update prompts, and Engram Markdown page extraction.
- `passkey_page.js`, `passkey_bridge.js`, `passkey.js`: WebAuthn passkey bridge and signing flow.
- `code_verify_content.js` & `lib/code_verify.js`: Verifies Elektrine web assets against signed release manifests (Ed25519 + ML-DSA-65) and Key Transparency checkpoints.
- `lib/continuity.js`: Verifies signed `elektrine-continuity-manifest-v1` sovereign bootstrap manifests (Ed25519 + FIPS 204 ML-DSA-65, monotonic sequence anti-rollback, PQ anti-downgrade), resolves ordered failover origins (`backup_domains` -> `.onion` -> attested SEV-SNP Edge IPs with TLS SPKI pins), and verifies `zero-log-invariants-v1` UKI runtime attestations.
- `lib/`: Vault encryption (`vault.js`, `crypto.js`), RFC 9807 OPAQUE + X-Wing PQ AKE (`opaque_client.js`, `xwing.js`), SRP-6a (`srp_client.js`), pinned release verification keys (`release_key.js`), TOTP, breach checks, and vendored `@noble/*` primitives under `lib/vendor/`.

## Load Unpacked

No build step is required.

- **Chromium / Chrome / Brave:** open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select this directory.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and select `manifest.json`.

## Test

Requires Node.js 22+.

```sh
npm test
```

## License

Apache License 2.0. See `LICENSE`.
