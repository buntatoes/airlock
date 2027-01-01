#!/usr/bin/env sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
#
# Build and install airlock into PREFIX/bin (default: $HOME/.local/bin).
#
# Remote usage:
#   curl -fsSL https://raw.githubusercontent.com/buntatoes/airlock/main/scripts/install.sh | sh
#
# Local checkout usage:
#   ./scripts/install.sh --local [--prefix DIR] [--skip-test]

set -eu

REPO_URL="${AIRLOCK_REPO:-https://github.com/buntatoes/airlock.git}"
REF="${AIRLOCK_REF:-main}"
TARBALL_URL="${AIRLOCK_TARBALL:-https://github.com/buntatoes/airlock/archive/refs/heads/${REF}.tar.gz}"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="${BINDIR:-}"
LOCAL_MODE=0
SKIP_TEST=0

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      shift
      PREFIX="$1"
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      ;;
    --bindir)
      shift
      BINDIR="$1"
      ;;
    --bindir=*)
      BINDIR="${1#--bindir=}"
      ;;
    --ref)
      shift
      REF="$1"
      TARBALL_URL="https://github.com/buntatoes/airlock/archive/refs/heads/${REF}.tar.gz"
      ;;
    --ref=*)
      REF="${1#--ref=}"
      TARBALL_URL="https://github.com/buntatoes/airlock/archive/refs/heads/${REF}.tar.gz"
      ;;
    --local)
      LOCAL_MODE=1
      ;;
    --skip-test)
      SKIP_TEST=1
      ;;
    -h|--help)
      echo "Usage: install.sh [--local] [--prefix DIR] [--bindir DIR] [--ref REF] [--skip-test]"
      echo "Builds and installs airlock (requires OCaml 5.x native compiler ocamlopt and make)."
      exit 0
      ;;
    *)
      echo "airlock install: unknown option '$1'" >&2
      exit 1
      ;;
  esac
  shift
done

if [ -z "$BINDIR" ]; then
  BINDIR="$PREFIX/bin"
fi

if ! command -v ocamlopt >/dev/null 2>&1; then
  echo "airlock install: 'ocamlopt' (OCaml 5.x native compiler) not found in PATH." >&2
  echo "Install OCaml 5.x via your OS package manager or opam and re-run." >&2
  exit 1
fi

run_make() {
  if [ "$(uname -s)" = "FreeBSD" ] && command -v gmake >/dev/null 2>&1; then
    gmake "$@"
  elif command -v make >/dev/null 2>&1; then
    make "$@"
  elif command -v gmake >/dev/null 2>&1; then
    gmake "$@"
  else
    echo "airlock install: 'make' not found in PATH." >&2
    return 1
  fi
}

fetch_url() {
  url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url"
  elif command -v fetch >/dev/null 2>&1; then
    fetch -qo - "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$url"
  else
    echo "airlock install: curl, fetch, or wget is required." >&2
    return 1
  fi
}

TMP_DIR=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

if [ "$LOCAL_MODE" -eq 1 ]; then
  SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  SRC_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
else
  TMP_DIR="$(mktemp -d)"
  if command -v git >/dev/null 2>&1 && git clone --depth 1 --branch "$REF" "$REPO_URL" "$TMP_DIR/airlock" >/dev/null 2>&1; then
    SRC_DIR="$TMP_DIR/airlock"
  else
    echo "Downloading airlock source archive..."
    fetch_url "$TARBALL_URL" | tar -xz -C "$TMP_DIR"
    SRC_DIR=""
    for d in "$TMP_DIR"/airlock-*; do
      if [ -d "$d" ] && [ -f "$d/Makefile" ] && [ -f "$d/src/main.ml" ]; then
        SRC_DIR="$d"
        break
      fi
    done
    if [ -z "$SRC_DIR" ]; then
      echo "airlock install: failed to locate extracted source directory." >&2
      exit 1
    fi
  fi
fi

echo "Building airlock..."
(cd "$SRC_DIR" && run_make build)

if [ "$SKIP_TEST" -eq 0 ]; then
  echo "Running self-test..."
  (cd "$SRC_DIR" && ./bin/airlock self-test)
fi

mkdir -p "$BINDIR"
cp -f "$SRC_DIR/bin/airlock" "$BINDIR/airlock"
chmod 0755 "$BINDIR/airlock"
echo "Installed airlock to $BINDIR/airlock"

case ":${PATH:-}:" in
  *":$BINDIR:"*) ;;
  *)
    echo "Note: $BINDIR is not currently in your PATH."
    echo "Add it with: export PATH=\"$BINDIR:\$PATH\""
    ;;
esac
