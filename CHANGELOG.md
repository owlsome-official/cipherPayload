# Changelog

## [v2.1.0] - `2026-12-22`

### Breaking Changes

- Middleware now **fails closed** for every method in `AllowMethod` (default `OPTIONS`, `POST`, `PUT`, `DELETE`): missing payload envelope, empty `payload`, undecryptable ciphertext, empty decrypted plaintext, and non-JSON decrypted plaintext return `FailResponse` (400) **before** `c.Next()`. This applies regardless of `Config.StrictMode` (previously only enforced when `StrictMode: true`; with `StrictMode: false` the handler could run with an empty body).
- `Config.StrictMode` is **deprecated** and has no effect.
- **Migration for bodyless routes** (`DELETE /items/:id`, `POST /logout`, `OPTIONS` preflight with no body): set `AllowEmptyBody: true` on the middleware config, skip those routes with `Config.Next`, or remove the method from `AllowMethod`.

### Added

- `Config.AllowEmptyBody` (default `false`). When `true`, a truly empty request body (`len(body) == 0` after `Content-Encoding` decoding) on an allowed method skips request decryption, runs the handler, and still encrypts the response. Non-empty invalid bodies remain rejected.

### Security

- Middleware now fails closed: a request on an allowed method whose payload is missing, empty, cannot be decrypted, or decrypts to empty or non-JSON plaintext is rejected with `FailResponse` (400) before the next handler runs. Previously this happened only with `StrictMode: true`; otherwise the handler ran with an empty body. Non-JSON plaintext (e.g. an unauthenticated forged AES-CBC block) reached the handler with an empty body even in `StrictMode`.
- `Content-Encoding` bodies (`gzip`, `deflate`, `br` / `brotli`, up to three stacked codings) are decompressed with every decoder capped at the app's Fiber `BodyLimit`, and brotli streams may not declare a window larger than that limit. Unsupported codings, over-long chains, and bodies that expand past the limit are rejected as an invalid payload before JSON parsing. The middleware removes `Content-Encoding` before the decrypted body reaches the next handler.

### Deprecated

- `Config.StrictMode` has no effect; strict validation is always on.

## [v2.0.1] - `2026-12-22`

- Updated dependencies version

## [v2.0.0] - `2026-11-23`

### Breaking Changes

- **Default cipher mode is now AES-GCM** (was AES-CBC). Existing consumers must add `Mode: cipherPayload.ModeCBC` to preserve v1 behavior.
- **Module path changed** to `github.com/owlsome-official/cipherPayload/v2`. Update all import paths.
- **IV fields are ignored in GCM mode.** Only `AESKeyForEncrypt` and `AESKeyForDecrypt` are required.
- Middleware no longer panics on empty IV fields when `Mode` is `ModeGCM`.

### Added

- `ModeGCM` / `ModeCBC` cipher mode constants
- `Cipher` interface with `Encrypt(string) (string, error)` and `Decrypt(string) (string, error)`
- `GCMEncryption` struct: AES-GCM with random 12-byte nonce, 128-bit tag, `base64(nonce || ciphertext || tag)` wire format
- `CBCEncryption` struct: renamed from `DefaultAESEncryption`, same AES-CBC + PKCS#7 behavior
- `NewCipher(mode, keys, debugMode...)` factory function
- `Config.Mode` field for cipher mode selection
- New errors: `ErrCiphertextTooShort`, `ErrAuthenticationFailed`, `ErrInvalidCipherMode`, `ErrInvalidKeySize`
- `MIGRATION.md` with step-by-step upgrade guide
- Cross-compatibility with [encrypt-tools](https://encrypt-tools.vercel.app/) AES-GCM mode (no AAD)
- Example project: triple-server demo (plaintext :5000, GCM :8000, CBC :9000)

### Deprecated

- `NewAESEncryption` function (use `NewCipher(ModeCBC, keys)` instead)
- `AES` interface (use `Cipher` interface instead)

### Fixed

- Health URL bypass vulnerability: `ExcludeHealthAPI` config is now respected, path-only matching (merged from PR #5)

---

## [v1.0.12] - `2026-11-20`

- Fixed encryption bypass via "health" substring in request URL

## [v1.0.10] - `2026-09-24`

- Updated dependencies version

## [v1.0.9] - `2026-07-13`

- Updated dependencies version

## [v1.0.8] - `2026-05-20`

- Updated dependencies version

## [v1.0.7] - `2026-02-09`

- Updated dependencies version

## [v1.0.6] - `2025-09-17`

- Updated dependencies version

## [v1.0.5] - `2025-08-28`

- Updated dependencies version

## [v1.0.4] - `2025-08-07`

- Updated dependencies version

## [v1.0.3] - `2025-04-30`

- Updated dependencies version

## [v1.0.2] - `2025-02-17`

- Updated dependencies version

## [v1.0.1] - `2024-11-19`

- Updated dependencies version

## [v1.0.0] - `2024-09-13`

- Updated dependencies version
- Transfer project to `owlsome-official`

## v0 is Legacy version

[v2.1.0]: https://github.com/owlsome-official/cipherPayload/compare/v2.0.1...v2.1.0
[v2.0.1]: https://github.com/owlsome-official/cipherPayload/releases/tag/v2.0.1
[v2.0.0]: https://github.com/owlsome-official/cipherPayload/releases/tag/v2.0.0
[v1.0.12]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.12
[v1.0.10]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.10
[v1.0.9]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.9
[v1.0.8]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.8
[v1.0.7]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.7
[v1.0.6]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.6
[v1.0.5]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.5
[v1.0.4]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.4
[v1.0.3]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.3
[v1.0.2]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.2
[v1.0.1]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.1
[v1.0.0]: https://github.com/owlsome-official/cipherPayload/releases/tag/v1.0.0
