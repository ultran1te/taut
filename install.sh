#!/bin/sh
# taut 3.0 installer for macOS, Linux, and WSL.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ultran1te/taut/main/install.sh | sh
# Optional environment variables:
#   TAUT_VERSION=v3.0.0         (default: latest)
#   TAUT_INSTALL_DIR=/path/bin  (default: $HOME/.local/bin)
#   TAUT_REPO=ultran1te/taut    (default: ultran1te/taut)

set -eu

main() {
  REPO="${TAUT_REPO:-ultran1te/taut}"
  VERSION="${TAUT_VERSION:-latest}"
  INSTALL_DIR="${TAUT_INSTALL_DIR:-${HOME}/.local/bin}"

  # Validate repo and version to prevent URL or path injection.
  if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
    echo "error: invalid TAUT_REPO '${REPO}'" >&2
    exit 1
  fi
  if ! printf '%s' "$VERSION" | grep -Eq '^(latest|v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?)$'; then
    echo "error: invalid TAUT_VERSION '${VERSION}' (expected 'latest' or 'vX.Y.Z')" >&2
    exit 1
  fi

  OS="$(uname -s)"
  ARCH="$(uname -m)"
  case "${OS}:${ARCH}" in
    Linux:x86_64|Linux:amd64)   TARGET="x86_64-unknown-linux-gnu" ;;
    Linux:aarch64|Linux:arm64)  TARGET="aarch64-unknown-linux-gnu" ;;
    Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
    Darwin:x86_64)              TARGET="x86_64-apple-darwin" ;;
    *)
      echo "error: unsupported platform ${OS}/${ARCH}" >&2
      echo "Build from source instead: cargo install --git https://github.com/${REPO}" >&2
      exit 1
      ;;
  esac

  ARCHIVE="taut-${TARGET}.tar.gz"
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  TMPDIR_WORK=""
  trap '[ -n "${TMPDIR_WORK:-}" ] && rm -rf "$TMPDIR_WORK"' EXIT HUP INT TERM
  TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/taut-install.XXXXXX")"

  ARCHIVE_PATH="${TMPDIR_WORK}/${ARCHIVE}"
  SUMS_PATH="${TMPDIR_WORK}/SHA256SUMS.txt"

  echo "Downloading ${ARCHIVE} (${VERSION})..."
  download_https "${BASE_URL}/${ARCHIVE}" "$ARCHIVE_PATH"
  download_https "${BASE_URL}/SHA256SUMS.txt" "$SUMS_PATH"

  verify_sha256 "$ARCHIVE_PATH" "$SUMS_PATH" "$ARCHIVE"

  UNPACK_DIR="${TMPDIR_WORK}/unpack"
  mkdir -p "$UNPACK_DIR"
  tar -xzf "$ARCHIVE_PATH" -C "$UNPACK_DIR"

  BIN_SRC="${UNPACK_DIR}/taut"
  if [ ! -f "$BIN_SRC" ] || [ -L "$BIN_SRC" ]; then
    echo "error: extracted archive did not contain a regular 'taut' binary" >&2
    exit 1
  fi

  mkdir -p "$INSTALL_DIR"
  DEST="${INSTALL_DIR}/taut"
  if [ -L "$DEST" ]; then
    echo "error: refusing to overwrite symlink at ${DEST}" >&2
    exit 1
  fi

  TMP_DEST="$(mktemp "${INSTALL_DIR}/.taut.install.XXXXXX")"
  if ! cp "$BIN_SRC" "$TMP_DEST" || ! chmod 755 "$TMP_DEST" || ! mv -f "$TMP_DEST" "$DEST"; then
    rm -f "$TMP_DEST"
    echo "error: failed to install taut to ${DEST}" >&2
    exit 1
  fi

  echo "Installed: $("${DEST}" --version) -> ${DEST}"
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      echo ""
      echo "Add ${INSTALL_DIR} to your PATH to run 'taut' directly:"
      echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

download_https() {
  URL="$1"
  OUT="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 -o "$OUT" "$URL"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only --secure-protocol=TLSv1_2 -qO "$OUT" "$URL"
  else
    echo "error: either 'curl' or 'wget' is required to download taut" >&2
    exit 1
  fi
}

compute_sha256() {
  FILE="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$FILE" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$FILE" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$FILE" | awk '{print tolower($NF)}'
  else
    echo "error: no SHA-256 tool found (need sha256sum, shasum, or openssl)" >&2
    exit 1
  fi
}

verify_sha256() {
  FILE="$1"
  SUMS="$2"
  NAME="$3"

  EXPECTED="$(awk -v f="$NAME" '{ sub(/\r$/, ""); if ($2 == f || $2 == "*" f) { print tolower($1); exit } }' "$SUMS")"
  if ! printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "error: missing or invalid SHA-256 checksum for ${NAME} in SHA256SUMS.txt" >&2
    exit 1
  fi

  ACTUAL="$(compute_sha256 "$FILE")"
  if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "error: SHA-256 checksum mismatch for ${NAME}" >&2
    echo "  expected: ${EXPECTED}" >&2
    echo "  actual:   ${ACTUAL}" >&2
    exit 1
  fi
  echo "Verified SHA-256: ${ACTUAL}"
}

main "$@"
