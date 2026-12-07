#!/usr/bin/env bash
set -euo pipefail

readonly REPO="onmux/frontmux-relay"
readonly BIN_NAME="frontmux-relay"
readonly API_BASE="https://api.github.com/repos/${REPO}"

# Colors (disabled automatically when output is not a TTY)
if [[ -t 1 ]]; then
  readonly RED='\033[0;31m'
  readonly GREEN='\033[0;32m'
  readonly YELLOW='\033[0;33m'
  readonly BLUE='\033[0;34m'
  readonly RESET='\033[0m'
else
  readonly RED='' GREEN='' YELLOW='' BLUE='' RESET=''
fi

info()    { echo -e "${BLUE}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[-]${RESET} $*" >&2; }

TMP_DIR=""
cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT INT TERM

is_termux() {
  [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux/files/usr" ]]
}

resolve_paths() {
  if is_termux; then
    readonly PLATFORM="termux"
    readonly PREFIX_DIR="${PREFIX:-/data/data/com.termux/files/usr}"
    readonly INSTALL_DIR="${PREFIX_DIR}/bin"
    readonly META_DIR="${PREFIX_DIR}/etc"
  else
    readonly PLATFORM="unix"
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/usr/local/bin" ]]; then
      readonly INSTALL_DIR="/usr/local/bin"
      readonly META_DIR="/usr/local/etc"
    else
      readonly INSTALL_DIR="${HOME}/.local/bin"
      readonly META_DIR="${HOME}/.local/share/${BIN_NAME}"
    fi
  fi
  readonly INSTALL_PATH="${INSTALL_DIR}/${BIN_NAME}"
  readonly VERSION_FILE="${META_DIR}/${BIN_NAME}.version"
}

check_dependencies() {
  local missing=()
  local deps=("curl" "tar" "grep" "sed" "awk")
  for dep in "${deps[@]}"; do
    command -v "${dep}" >/dev/null 2>&1 || missing+=("${dep}")
  done

  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    missing+=("coreutils")
  fi

  if [[ ${#missing[@]} -gt 0 ]]; then
    if is_termux; then
      info "Installing missing Termux packages: ${missing[*]}"
      pkg update -y >/dev/null
      pkg install -y "${missing[@]}"
    else
      error "Missing required tools: ${missing[*]}. Please install them first."
      exit 1
    fi
  fi
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print tolower($1)}'
  else
    shasum -a 256 "${file}" | awk '{print tolower($1)}'
  fi
}

detect_asset() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  if is_termux; then
    case "${arch}" in
      aarch64|arm64) echo "frontmux-relay-android-arm64.tar.gz" ;;
      armv7l|armv8l|arm) echo "frontmux-relay-android-armv7.tar.gz" ;;
      x86_64|amd64) echo "frontmux-relay-android-x86_64.tar.gz" ;;
      *) echo "unsupported" ;;
    esac
    return
  fi

  case "${os}" in
    Darwin)
      case "${arch}" in
        arm64|aarch64) echo "frontmux-relay-macos-arm64.tar.gz" ;;
        x86_64|amd64)  echo "frontmux-relay-macos-x86_64.tar.gz" ;;
        *) echo "unsupported" ;;
      esac
      ;;
    Linux)
      local libc="gnu"
      if [[ -f /etc/alpine-release ]] || (command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl); then
        libc="musl"
      fi
      case "${arch}" in
        x86_64|amd64)
          [[ "${libc}" == "musl" ]] && echo "frontmux-relay-linux-x86_64-musl.tar.gz" || echo "frontmux-relay-linux-x86_64.tar.gz" ;;
        aarch64|arm64)
          [[ "${libc}" == "musl" ]] && echo "frontmux-relay-linux-arm64-musl.tar.gz" || echo "frontmux-relay-linux-arm64.tar.gz" ;;
        armv7l|armhf|arm)
          echo "frontmux-relay-linux-armv7-musl.tar.gz" ;;
        *) echo "unsupported" ;;
      esac
      ;;
    *)
      echo "unsupported"
      ;;
  esac
}

fetch_release_json() {
  local tag="$1"
  local url
  if [[ "${tag}" == "latest" ]]; then
    url="${API_BASE}/releases/latest"
  else
    url="${API_BASE}/releases/tags/${tag}"
  fi

  local response
  if ! response="$(curl -fsSL --retry 2 --connect-timeout 15 -H "Accept: application/vnd.github+json" "${url}")"; then
    error "Failed to reach GitHub API: ${url}"
    exit 1
  fi
  echo "${response}"
}

extract_tag_name() {
  grep -m1 -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | sed -E 's/.*"([^"]+)"$/\1/'
}

extract_exact_asset_url() {
  local filename="$1"
  local escaped="${filename//./\\.}"
  grep -oE "\"browser_download_url\"[[:space:]]*:[[:space:]]*\"https://[^\"]*/${escaped}\"" \
    | head -n1 \
    | sed -E 's/.*"([^"]+)"$/\1/'
}

do_install() {
  local requested_tag="${1:-latest}"
  local force="${2:-false}"

  check_dependencies

  local asset
  asset="$(detect_asset)"
  if [[ "${asset}" == "unsupported" ]]; then
    error "Unsupported OS/architecture: $(uname -s) / $(uname -m)"
    exit 1
  fi

  info "Platform: ${PLATFORM} ($(uname -s) $(uname -m)) -> ${asset}"
  info "Checking GitHub release (${requested_tag})..."

  local release_json tag_name
  release_json="$(fetch_release_json "${requested_tag}")"
  tag_name="$(printf '%s\n' "${release_json}" | extract_tag_name || true)"
  if [[ -z "${tag_name}" ]]; then
    error "Could not resolve release tag for '${requested_tag}'."
    exit 1
  fi

  if [[ "${force}" != "true" ]] && [[ -x "${INSTALL_PATH}" ]] && [[ -f "${VERSION_FILE}" ]] && [[ "$(cat "${VERSION_FILE}")" == "${tag_name}" ]]; then
    success "${BIN_NAME} ${tag_name} is already installed at ${INSTALL_PATH}."
    return 0
  fi

  local asset_url checksum_url
  asset_url="$(printf '%s\n' "${release_json}" | extract_exact_asset_url "${asset}" || true)"
  checksum_url="$(printf '%s\n' "${release_json}" | extract_exact_asset_url "${asset}.sha256" || true)"

  if [[ -z "${asset_url}" ]]; then
    error "Asset '${asset}' not found in release ${tag_name}."
    exit 1
  fi

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frontmux-install.XXXXXX")"
  local archive_path="${TMP_DIR}/${asset}"

  info "Downloading ${asset} (${tag_name})..."
  curl -fL --retry 2 --progress-bar -o "${archive_path}" "${asset_url}"

  if [[ -n "${checksum_url}" ]]; then
    info "Verifying SHA-256 checksum..."
    local expected_sum actual_sum
    expected_sum="$(curl -fsSL --retry 2 "${checksum_url}" | awk '{print tolower($1)}')"
    actual_sum="$(compute_sha256 "${archive_path}")"
    if [[ -z "${expected_sum}" || "${expected_sum}" != "${actual_sum}" ]]; then
      error "SHA-256 mismatch! Expected ${expected_sum:-<empty>}, got ${actual_sum}."
      exit 1
    fi
    success "SHA-256 checksum verified."
  else
    warn "No .sha256 file found for ${asset}; skipping verification."
  fi

  info "Extracting..."
  tar -xzf "${archive_path}" -C "${TMP_DIR}"

  local binary_path=""
  if [[ -f "${TMP_DIR}/${BIN_NAME}" ]]; then
    binary_path="${TMP_DIR}/${BIN_NAME}"
  elif [[ -f "${TMP_DIR}/lib${BIN_NAME}.so" ]]; then
    binary_path="${TMP_DIR}/lib${BIN_NAME}.so"
  else
    binary_path="$(find "${TMP_DIR}" -maxdepth 3 -type f \( -name "${BIN_NAME}" -o -name "lib${BIN_NAME}.so" \) | head -n1 || true)"
  fi

  if [[ -z "${binary_path}" || ! -f "${binary_path}" ]]; then
    error "Could not find '${BIN_NAME}' or 'lib${BIN_NAME}.so' inside ${asset}."
    exit 1
  fi

  mkdir -p "${INSTALL_DIR}" "${META_DIR}"
  chmod +x "${binary_path}"
  cp -f "${binary_path}" "${INSTALL_PATH}"
  chmod +x "${INSTALL_PATH}"

  if ! "${INSTALL_PATH}" --help >/dev/null 2>&1; then
    warn "Binary installed to ${INSTALL_PATH}, but '--help' self-check returned non-zero."
  fi

  printf '%s\n' "${tag_name}" > "${VERSION_FILE}"
  success "${BIN_NAME} ${tag_name} installed to ${INSTALL_PATH}"

  if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
    warn "${INSTALL_DIR} is not in your PATH. Add: export PATH=\"${INSTALL_DIR}:\$PATH\""
  fi
  if is_termux; then
    info "Tip (Termux): run 'termux-wake-lock' before starting '${BIN_NAME}' so Android keeps it alive."
  fi
}

do_update() {
  if [[ ! -x "${INSTALL_PATH}" ]]; then
    warn "${BIN_NAME} is not installed yet. Installing latest release..."
    do_install "latest" "false"
    return
  fi
  [[ -f "${VERSION_FILE}" ]] && info "Current version: $(cat "${VERSION_FILE}")"
  do_install "latest" "false"
}

do_uninstall() {
  if [[ -f "${INSTALL_PATH}" ]] || [[ -f "${VERSION_FILE}" ]]; then
    rm -f "${INSTALL_PATH}" "${VERSION_FILE}"
    success "${BIN_NAME} has been uninstalled (your config.json was left untouched)."
  else
    warn "${BIN_NAME} is not installed at ${INSTALL_PATH}."
  fi
}

do_status() {
  if [[ -x "${INSTALL_PATH}" ]]; then
    local ver="unknown"
    [[ -f "${VERSION_FILE}" ]] && ver="$(cat "${VERSION_FILE}")"
    success "Installed: ${INSTALL_PATH} (version: ${ver})"
  else
    warn "Not installed (${INSTALL_PATH})."
  fi
}

show_menu() {
  echo -e "${GREEN}=== frontmux-relay Installer (${PLATFORM}) ===${RESET}"
  do_status
  echo ""
  echo "  1) Install / update to latest release"
  echo "  2) Force reinstall latest release"
  echo "  3) Uninstall"
  echo "  4) Status"
  echo "  0) Exit"
  printf "Select option [0-4]: "
  read -r choice
  case "${choice}" in
    1) do_install "latest" "false" ;;
    2) do_install "latest" "true" ;;
    3) do_uninstall ;;
    4) do_status ;;
    0) exit 0 ;;
    *) error "Invalid option."; exit 1 ;;
  esac
}

main() {
  resolve_paths
  local cmd="${1:-}"
  case "${cmd}" in
    install)   do_install "${2:-latest}" "false" ;;
    reinstall) do_install "${2:-latest}" "true" ;;
    update)    do_update ;;
    uninstall) do_uninstall ;;
    status)    do_status ;;
    "")        show_menu ;;
    *)
      error "Unknown command: ${cmd}"
      echo "Usage: $0 [install [tag]|reinstall [tag]|update|uninstall|status]"
      exit 1
      ;;
  esac
}

main "$@"
