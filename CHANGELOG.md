# Changelog

All notable changes to `airlock` are documented in this file.

## [0.1.0] - 2026-12-18

Initial public release (`MIT-CMU`).

### Added
- Multicore OCaml 5.3 scanner engine using `Domain.spawn` / `Domain.join` with dynamic work distribution (`--jobs N`).
- Built-in policy profiles: `global`, `permissive` (OSI-permissive licensing gate), and `cleanroom` (clean-room header and runtime marker checks configured via `.airlock.toml` / user config).
- Configurable TOML policy support (`src/config.ml`) reading user config (`$XDG_CONFIG_HOME/airlock/config.toml`, `~/.config/airlock/config.toml`, `%APPDATA%\airlock\config.toml`), repo `.airlock.toml`, `AIRLOCK_CONFIG`, and `--config` / `--no-config`.
- Custom rules and allowlists (`CUST-001`, `CUST-002`, `SDK-001`, `SDK-002`, `CLEAN-001`, `CLEAN-002`, `disable_rules`, `enable_rules`, `ignore_paths`, `allow_email_domains`, `allow_git_email_domains`, `extra_manifest_files`) and matching CLI flags (`--disable-rule`, `--enable-rule`, `--forbid-term`, `--forbid-file`, `--allow-email-domain`, `--ignore`).
- PII, network, path, and secret detectors: formatted US SSNs (`PII-002`), NANP/E.164 phone numbers (`PII-003`), Luhn-valid payment cards (`PII-004`), hardcoded unicast MAC addresses (`NET-002`), FreeBSD `/usr/home/<user>` and multi-drive Windows paths (`PATH-001`), `age` keys (`SEC-001`), modern API tokens (`SEC-004`), signed JWTs (`SEC-007`), Discord/Slack webhooks (`SEC-008`), `Authorization: Bearer`/`Basic` headers (`SEC-009`), high-entropy secret assignments (`SEC-010`), and sensitive credential filenames (`.netrc`, `.pypirc`, `.npmrc`, `id_ed25519_sk`, `id_ecdsa_sk`, `.env.secret`, `.env.staging`, `.env.test.local`), with fictional/test/RFC exclusions and snippet redaction.
- Pure-OCaml ELF/PE/Mach-O magic detection and ASCII + UTF-16LE string extraction for binary and Windows PE inspection.
- Safe archive inspection for `.tar.gz`, `.tgz`, `.tar.xz`, `.tar`, and `.zip` (with path-traversal validation, recursive member scanning, portable non-GNU `tar` flags, and `unzip`/`python3`/`python`/BSD `tar`/PowerShell `Expand-Archive` fallback chain).
- SPDX license detection (including `MIT-CMU` as OSI-permissive) and `README.md` Markdown/HTML license badge audit (`airlock license`).
- Git staged diff, staged binary blob, author email, commit message validation, and hook installation (`staged`, `commit-msg`, `install-hook`).
- `.airlockignore` glob/rule suppression and inline `airlock:ignore` annotations.
- Redacted `text`, `json`, and `sarif` (2.1.0) report renderers.
- Cross-platform helper module (`src/platform.ml`) for Windows/Unix `PATH`/`PATHEXT` lookup, temp dir resolution, forward-slash URI normalization, CRLF/UTF-8 BOM stripping, binary subprocess pipes, and guarded `Unix.chmod`.
- Portable BSD/GNU `Makefile`, Windows build script (`scripts/build.ps1`), one-line installers (`scripts/install.sh`, `scripts/install.ps1`), and built-in test suite (`airlock self-test`).
