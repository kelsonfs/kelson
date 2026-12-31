#!/bin/sh
set -eu

# Kelson installer for macOS and Linux (100% POSIX /bin/sh compatible).
# Env overrides:
#   KELSON_VERSION      Release tag (e.g. v0.1.0; default: latest)
#   KELSON_INSTALL_DIR  Destination bin directory (default: ~/.local/bin)
#   KELSON_REPO         GitHub repository (default: kelsonfs/kelson)
#   KELSON_FROM_ARCHIVE Local .tar.gz archive path for offline/CI verification
#   KELSON_CHECKSUMS    Local SHA256SUMS.txt path paired with KELSON_FROM_ARCHIVE

REPO="${KELSON_REPO:-kelsonfs/kelson}"
INSTALL_DIR="${KELSON_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${KELSON_VERSION:-latest}"

detect_target() {
  _os="$(uname -s)"
  _arch="$(uname -m)"
  case "$_os" in
    Linux) _os_part="unknown-linux-gnu" ;;
    Darwin) _os_part="apple-darwin" ;;
    *) echo "error: unsupported OS '$_os'" >&2; exit 1 ;;
  esac
  case "$_arch" in
    x86_64|amd64) _arch_part="x86_64" ;;
    arm64|aarch64) _arch_part="aarch64" ;;
    *) echo "error: unsupported architecture '$_arch'" >&2; exit 1 ;;
  esac
  printf '%s\n' "${_arch_part}-${_os_part}"
}

validate_tag() {
  _tag="$1"
  if [ -z "$_tag" ]; then
    echo "error: invalid release tag '$_tag'" >&2
    exit 1
  fi
  case "$_tag" in
    *..*)
      echo "error: invalid release tag '$_tag'" >&2
      exit 1
      ;;
    *[!0-9A-Za-z._-]*)
      echo "error: invalid release tag '$_tag'" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: sha256sum or shasum is required for checksum verification" >&2
    exit 1
  fi
}

WORK_DIR="$(mktemp -d)"
STAGE=""
cleanup() {
  if [ -n "${STAGE:-}" ] && [ -e "$STAGE" ]; then
    rm -f "$STAGE"
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

TARGET="$(detect_target)"

if [ -n "${KELSON_FROM_ARCHIVE:-}" ]; then
  ARCHIVE_PATH="$KELSON_FROM_ARCHIVE"
  ARCHIVE_NAME="$(basename "$ARCHIVE_PATH")"
  if [ -z "${KELSON_CHECKSUMS:-}" ]; then
    echo "error: KELSON_CHECKSUMS is required when KELSON_FROM_ARCHIVE is set" >&2
    exit 1
  fi
  CHECKSUMS_PATH="$KELSON_CHECKSUMS"
else
  if [ "$VERSION" = "latest" ]; then
    EFFECTIVE_URL="$(curl --proto '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
    TAG="$(printf '%s\n' "$EFFECTIVE_URL" | sed -n 's#.*/releases/tag/\([^/?#]*\).*#\1#p' | head -n1)"
    if [ -z "$TAG" ]; then
      RELEASE_JSON="${WORK_DIR}/release.json"
      curl --proto '=https' --tlsv1.2 -fsSL "https://api.github.com/repos/${REPO}/releases/latest" -o "$RELEASE_JSON"
      TAG="$(sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' "$RELEASE_JSON" | head -n1)"
    fi
    if [ -z "$TAG" ]; then
      echo "error: failed to resolve latest release tag for ${REPO}" >&2
      exit 1
    fi
  else
    TAG="$VERSION"
    case "$TAG" in
      [0-9]*) TAG="v${TAG}" ;;
    esac
  fi
  validate_tag "$TAG"
  VER_NO_V="${TAG#v}"
  ARCHIVE_NAME="kelson-${VER_NO_V}-${TARGET}.tar.gz"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  ARCHIVE_PATH="${WORK_DIR}/${ARCHIVE_NAME}"
  CHECKSUMS_PATH="${WORK_DIR}/SHA256SUMS.txt"

  echo "Downloading ${ARCHIVE_NAME} (${TAG})..."
  curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "$ARCHIVE_PATH"
  curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "$CHECKSUMS_PATH"
fi

# Exact anchored filename match in SHA256SUMS.txt (supports optional binary '*' prefix).
EXPECTED_HASH="$(awk -v f="${ARCHIVE_NAME}" 'NF >= 2 && ($2 == f || $2 == "*" f) { print tolower($1); exit }' "$CHECKSUMS_PATH")"
case "$EXPECTED_HASH" in
  ""|*[!0-9a-f]*)
    echo "error: no valid checksum entry found for ${ARCHIVE_NAME} in ${CHECKSUMS_PATH}" >&2
    exit 1
    ;;
esac
if [ "${#EXPECTED_HASH}" -ne 64 ]; then
  echo "error: no valid checksum entry found for ${ARCHIVE_NAME} in ${CHECKSUMS_PATH}" >&2
  exit 1
fi

RAW_HASH="$(sha256_file "$ARCHIVE_PATH")"
ACTUAL_HASH="$(printf '%s\n' "$RAW_HASH" | tr '[:upper:]' '[:lower:]')"
if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE_NAME} (expected ${EXPECTED_HASH}, got ${ACTUAL_HASH})" >&2
  exit 1
fi

EXTRACT_DIR="${WORK_DIR}/extract"
mkdir -p "$EXTRACT_DIR" "$INSTALL_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

FOUND_BIN="$(find "$EXTRACT_DIR" -type f -name kelson | head -n1)"
if [ -z "$FOUND_BIN" ]; then
  echo "error: archive did not contain a 'kelson' binary" >&2
  exit 1
fi

BIN_DIR="$(dirname "$FOUND_BIN")"
for bin in kelson kelson-ublkd kelson-guest-agent; do
  if [ -f "${BIN_DIR}/${bin}" ]; then
    STAGE="$(mktemp "${INSTALL_DIR}/.${bin}.tmp.XXXXXX")"
    if cp "${BIN_DIR}/${bin}" "$STAGE" && chmod 0755 "$STAGE" && mv -f "$STAGE" "${INSTALL_DIR}/${bin}"; then
      STAGE=""
    else
      rm -f "$STAGE"
      STAGE=""
      exit 1
    fi
  fi
done

echo "Installed to ${INSTALL_DIR}:"
"${INSTALL_DIR}/kelson" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
