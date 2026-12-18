# Changelog

All notable changes to `airlock` are documented in this file.

## [Unreleased]

### Added
- Configurable TOML policy support (`src/config.ml`) reading user config (`$XDG_CONFIG_HOME/airlock/config.toml` / `~/.config/airlock/config.toml` / `%APPDATA%\airlock\config.toml`), repo `.airlock.toml`, `AIRLOCK_CONFIG`, and `--config` / `--no-config`.
- Custom rule and allowlist options (`forbidden_terms` as `CUST-001`, `forbidden_files` as `CUST-002`, `sdk_files` as `SDK-001`, `sdk_markers` as `SDK-002`, `cleanroom_headers` as `CLEAN-001`, `cleanroom_markers` as `CLEAN-002`, `disable_rules`, `enable_rules`, `ignore_paths`, `allow_email_domains`, `allow_git_email_domains`, and `extra_manifest_files`) plus matching CLI flags (`--disable-rule`, `--enable-rule`, `--forbid-term`, `--forbid-file`, `--allow-email-domain`, `--ignore`).
- `MIT-CMU` license detection and badge parsing (`LIC-*`, classified as OSI-permissive).
- Additional general PII and network detectors: formatted US Social Security Numbers (`PII-002`), formatted NANP and international E.164 phone numbers (`PII-003`), Luhn-valid formatted payment card numbers (`PII-004`), and hardcoded unicast hardware MAC addresses (`NET-002`), with fictional/test/RFC-documentation exclusions and full snippet redaction.
- Additional general secret detectors: `age` secret keys (`SEC-001`), modern API token formats (`SEC-004`: Hugging Face, GitLab, DigitalOcean, Shopify, Square, Linear, Doppler, HashiCorp Vault, Grafana, Groq, Perplexity, xAI, Postman, Docker Hub, SendGrid, Telegram, Discord bot), signed JWTs (`SEC-007`), Discord and Slack webhook secret URLs (`SEC-008`), hardcoded `Authorization: Bearer`/`Basic` headers (`SEC-009`), high-entropy compound secret assignments (`SEC-010`), and extra sensitive credential filenames (`.netrc`, `.pypirc`, `.npmrc`, `id_ed25519_sk`, `id_ecdsa_sk`, `.env.secret`, `.env.staging`, `.env.test.local`).
- Cross-platform helper module (`src/platform.ml`) for Windows/Unix `PATH` (`;` vs `:`) and `PATHEXT` executable lookup, `TMPDIR`/`TEMP`/`TMP` temp directory resolution, forward-slash path/SARIF URI normalization, CRLF/UTF-8 BOM stripping, binary-mode subprocess pipes, and guarded `Unix.chmod` handling.
- One-line CLI installers for Unix (`scripts/install.sh`) and Windows PowerShell (`scripts/install.ps1`).
- FreeBSD home directory path detection (`/usr/home/<user>`) and generalized multi-drive Windows path redaction in `PATH-001`.
- Native Windows OCaml build script (`scripts/build.ps1`) for compiling `build\airlock.exe` and `bin\airlock.exe` and running `self-test`.
- Cross-platform self-tests covering Windows `PATH`/`PATHEXT`, temp dir priority, CRLF `.airlockignore`/`LICENSE`/`README.md`/`git diff`/`commit-msg`, SARIF forward-slash URIs, Windows backslash ZIP traversal rejection, and FreeBSD home path redaction.

### Changed
- Relicensed repository from PolyForm Strict 1.0.0 to `MIT-CMU` and updated `README.md` license badge.
- Renamed the `cleanroom` policy (`CLEAN-001`/`CLEAN-002`) and moved all SDK and clean-room marker lists out of hardcoded defaults into `.airlock.toml` / user config.
- Removed GNU-only `tar` flags (`--no-same-owner`, `--no-same-permissions`) so archive extraction works across GNU `tar`, BusyBox `tar`, and BSD `tar` (FreeBSD, macOS, and Windows `tar.exe`).
- Expanded `.zip` archive inspection fallback chain to support `unzip`, `python3`/`python` (`-m zipfile`), BSD `tar`, and Windows PowerShell `Expand-Archive`.
- Rewrote `Makefile` without GNU-only syntax so it works across GNU `make` (Linux, macOS, MSYS2) and BSD `make` (FreeBSD), with automatic `EXE` detection, `DESTDIR`/`PREFIX` support, and portable symlink installation.

### Fixed
- Fixed multiline HTML `<img>` badge matching in `src/license.ml` where `\t`, `\r`, and `\n` inside a raw string regex literal were previously matched literally.

## [0.1.0] - 2026-12-17

### Added
- Multicore OCaml 5.3 scanner engine using `Domain.spawn` / `Domain.join` and atomic dynamic work distribution (`--jobs N`).
- Policy profiles: `global`, `permissive` (strict OSI-permissive licensing gate), and `cleanroom` (clean-room header and runtime marker checks).
- Pure-OCaml ELF/PE/Mach-O magic detection and ASCII + UTF-16LE string extraction for native binary and Windows PE inspection.
- Safe archive inspection for `.tar.gz`, `.tgz`, `.tar.xz`, `.tar`, and `.zip` with path-traversal validation and recursive member scanning.
- SPDX license detection and `README.md` Markdown/HTML license badge audit (`airlock license`).
- Git staged diff, staged binary blob, author email, commit message validation, and hook installation (`staged`, `commit-msg`, `install-hook`).
- `.airlockignore` glob/rule suppression and inline `airlock:ignore` annotations.
- Redacted `text`, `json`, and `sarif` (2.1.0) report renderers.
- Built-in unit and integration test suite (`airlock self-test`).
