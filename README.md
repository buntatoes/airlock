# airlock

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-black.svg)](LICENSE)

Multicore pre-commit and release artifact hygiene gate written in **OCaml 5** with zero external dependencies.

## Features

- **Parallel scanning:** Uses an OCaml 5 `Domain` worker pool with lock-free work stealing (`--jobs N`) for deterministic multicore scanning across repositories, binaries, and release archives.
- **Policy profiles:**
  - `global` (default): checks local home paths, personal email addresses, phone numbers, SSNs, Luhn-valid card numbers, hardcoded private or non-documentation IPv4 addresses, MAC addresses, API tokens, JWTs, webhook secret URLs, auth headers, private key headers, credential URLs, forbidden agent configuration files, and attribution trailers.
  - `permissive`: adds strict OSI-permissive licensing checks on `LICENSE` files and project manifests (such as `Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, and `Makefile`).
  - `cleanroom`: activates configurable strict header and runtime marker rules (`CLEAN-001`, `CLEAN-002`) defined in `.airlock.toml` or your user config.
  - Custom `[profiles.<name>]`: define named profiles in TOML configuration and select them with `--policy <name>`.
- **Native binary and archive inspection:** Extracts ASCII and UTF-16LE wide strings directly in OCaml from ELF, PE, Mach-O, and raw binaries, safely inspects `.tar.gz`, `.tgz`, `.tar.xz`, `.tar.zst`, `.tzst`, `.tar`, `.zip`, and `.whl` archives (with path-traversal, symlink/hardlink escape checks, and recursive binary scanning), and validates `SHA256SUMS*.txt` / `*.sha256` checksum manifests.
- **License and git hygiene:** Verifies `LICENSE` SPDX classification against `README.md` Markdown and HTML badges, audits staged diffs and staged binary blobs, validates commit messages, warns on personal git author emails, and installs `pre-commit` / `commit-msg` hooks.
- **Redacted structured output:** Emits plain text, JSON, or SARIF 2.1.0 reports without printing raw matched secrets.

## Quick Start

Requires OCaml 5.x (`ocamlopt`) with zero opam dependencies.

### Linux / macOS / FreeBSD

```sh
curl -fsSL https://raw.githubusercontent.com/buntatoes/airlock/main/scripts/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/buntatoes/airlock/main/scripts/install.ps1 | iex
```

### From Source

```sh
# Build with system OCaml 5 (zero opam dependencies)
make build

# Run the built-in unit and integration test suite
make test

# Install symlink to ~/.local/bin/airlock
make install
```

## Usage

```sh
# Scan a directory or repository
airlock scan /path/to/repo --policy global --jobs 4 --format text

# Scan staged git changes, binary blobs, and author identity
airlock staged /path/to/repo --strict

# Validate a commit message file
airlock commit-msg .git/COMMIT_EDITMSG

# Inspect compiled binaries and release archives
airlock artifact ./release.tar.gz ./app.exe --format sarif

# Audit LICENSE file vs README.md license badge
airlock license /path/to/repo --policy permissive

# Install pre-commit and commit-msg git hooks
airlock install-hook /path/to/repo
```

## Configuration

`airlock` works out of the box with generic defaults and reads optional TOML configuration files in order of precedence:

1. User config: `$XDG_CONFIG_HOME/airlock/config.toml` (or `~/.config/airlock/config.toml` on Unix, `%APPDATA%\airlock\config.toml` on Windows).
2. Repository config: `.airlock.toml` at the target root (or `--config <path>` / `AIRLOCK_CONFIG`).
3. CLI flags: `--policy`, `--strict`, `--disable-rule`, `--enable-rule`, `--forbid-term`, `--forbid-file`, `--allow-email-domain`, and `--ignore`.

Pass `--no-config` to ignore auto-discovered config files.

```toml
policy = "global"
strict = false

[rules]
disable_rules = []
enable_rules = []

[allow]
allow_email_domains = ["corp.example"]
allow_git_email_domains = []

[ignore]
ignore_paths = ["vendor/**", "NET-001:docs/*.md"]

[custom]
forbidden_terms = []      # CUST-001
forbidden_files = []      # CUST-002

[sdk]
sdk_files = []            # SDK-001
sdk_markers = []          # SDK-002

[cleanroom]
cleanroom_headers = []    # CLEAN-001 (active under --policy cleanroom)
cleanroom_markers = []    # CLEAN-002 (active under --policy cleanroom)

[license]
extra_manifest_files = []
```

## Suppression

- Place a `.airlockignore` file at a repository root to ignore path globs (`vendor/**`, `*.svg`) or specific rules on matching paths (`NET-001:docs/*.md`).
- Add `airlock:ignore` or `airlock:ignore[RULE-ID]` on a line to suppress an intentional match.

## License

MIT + No Capture License (MITNC-1.1) (`LicenseRef-MITNC-1.1`, source-available). Copyright (c) 2026 **buntatoes**. See [LICENSE](LICENSE).
