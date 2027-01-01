# Changelog

All notable changes to `airlock` are documented in this file.

## [Unreleased]

### Changed
- Relicensed `airlock` to **MIT + No Capture License (MITNC-1.1)** (`LicenseRef-MITNC-1.1`, source-available; see [LICENSE](LICENSE)).

### Added
- `airlock pr` subcommand (`src/pr.ml`) supporting GitHub PR numbers (`airlock pr <num> [--repo owner/name]`), offline local commit ranges (`airlock pr <base>..<head>` / `...`), and offline patch files (`airlock pr --patch <file>`), with `PR-001`–`PR-008` checks for bidi/zero-width/control/NUL bytes, shell/exec/eval/dlopen/network additions, download-and-execute/encoded-payload/shellcode indicators, CI/installer/build-file edits, risky GitHub Actions triggers/permissions/event-interpolation, binary/executable/symlink additions, paste/tunnel/opaque-blob indicators, and byte-for-byte replayed-file detection against `base` (plus existing `Rules`, `Artifact.scan_bytes` on local ranges, and commit-message checks).
- First-class `MITNC-1.0` (`LicenseRef-MITNC-1.0`) and `MITNC-1.1` (`LicenseRef-MITNC-1.1`) license detection for `LICENSE` files and `README.md` badges, enforcing `black` badge color for both variants and rejecting MITNC references under `--policy permissive`.

## [1.0.0] - 2026-12-20

### Added
- Named custom policy profiles (`[profiles.<name>]`) in TOML configuration, selectable with `--policy <name>` without modifying built-in policies.
- `0BSD` and `CC0-1.0` OSI-permissive license detection and matching for text licenses and README badges.
- Local SVG license badge parsing for `license-<slug>.svg` badge paths.
- Notice file coverage (`NOTICE`, `NOTICE.txt`, `NOTICE.md`, `THIRD_PARTY_NOTICES`, `THIRD_PARTY_NOTICES.txt`, `THIRD_PARTY_NOTICES.md`) under `LIC-PERM-001`, plus two-line wrap detection across both word boundaries and mid-word splits.
- Release artifact inspection for `.tar.zst` / `.tzst` (via `tar --zstd`) and `.whl` zip archives.
- Pre-extraction symlink and hardlink escape checks on tar archives using `tar -tv`, rejecting links that point outside the archive root with `ART-001`.
- SHA-256 checksum manifest verification (`SHA256SUMS*.txt`, `*.sha256`), warning on CRLF line endings or non-standard spacing and failing on unsafe paths or hash mismatches against sibling files.
- 256 MiB file read cap for direct artifact scanning to avoid unbounded memory use.

### Fixed
- Allow the Apache-2.0 LLVM Exception (`LLVM Exceptions to the Apache 2.0 License` blocks and `Apache-2.0 WITH LLVM-exception` SPDX lines) to reference `GPLv2`/`GPL-2` under `--policy permissive` without suppressing standalone `GPLv2` references outside the exception block or other non-permissive licenses.
- Remove a duplicate `ISC` branch in license text detection.
- Pass the single target directory's repo root when resolving `.airlock.toml` during `airlock artifact`.

## [0.1.0] - 2026-12-18

Initial public release (`MIT-CMU`).

### Added
- Multicore OCaml 5.3 scanner engine using `Domain.spawn` / `Domain.join` with dynamic work distribution (`--jobs N`).
- Built-in policy profiles: `global`, `permissive` (OSI-permissive licensing gate), and `cleanroom` (strict header and runtime marker checks configured via `.airlock.toml` / user config).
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
