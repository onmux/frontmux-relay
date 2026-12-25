#!/usr/bin/env bash
set -euo pipefail

# frontmux-relay v2.0.0 (pure C11) installer
# Supports: Linux (x86_64, arm64, armv7), macOS (arm64, x86_64), Android/Termux (arm64, armv7, x86_64)
# Repository: https://github.com/onmux/frontmux-relay
# License: Apache-2.0

readonly REPO="onmux/frontmux-relay"
readonly REPO_URL="https://github.com/${REPO}"
readonly BIN_NAME="frontmux-relay"

if [[ -t 1 ]]; then
  readonly GREEN='\033[0;32m'
  readonly BLUE='\033[0;34m'
  readonly YELLOW='\033[0;33m'
  readonly RED='\033[0;31m'
  readonly RESET='\033[0m'
else
  readonly GREEN='' BLUE='' YELLOW='' RED='' RESET=''
fi

info()    { echo -e "${BLUE}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[-]${RESET} $*" >&2; }

is_termux() {
  [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux/files/usr" ]]
}

get_install_dir() {
  if is_termux; then
    echo "${PREFIX:-/data/data/com.termux/files/usr}/bin"
  elif [[ -w "/usr/local/bin" ]]; then
    echo "/usr/local/bin"
  else
    echo "${HOME}/.local/bin"
  fi
}

detect_asset() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  if is_termux; then
    case "${arch}" in
      aarch64|arm64) echo "frontmux-relay-android-arm64.tar.gz" ;;
      armv7l|armv8l|arm*) echo "frontmux-relay-android-armv7.tar.gz" ;;
      x86_64|amd64) echo "frontmux-relay-android-x86_64.tar.gz" ;;
      *) echo "" ;;
    esac
    return
  fi

  case "${os}" in
    Linux)
      case "${arch}" in
        x86_64|amd64)
          if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
            echo "frontmux-relay-linux-x86_64-musl.tar.gz"
          else
            echo "frontmux-relay-linux-x86_64-musl.tar.gz"
          fi
          ;;
        aarch64|arm64) echo "frontmux-relay-linux-arm64-musl.tar.gz" ;;
        armv7l|armv8l|arm*) echo "frontmux-relay-linux-armv7-musl.tar.gz" ;;
        *) echo "" ;;
      esac
      ;;
    Darwin)
      case "${arch}" in
        arm64|aarch64) echo "frontmux-relay-macos-arm64.tar.gz" ;;
        x86_64) echo "frontmux-relay-macos-x86_64.tar.gz" ;;
        *) echo "" ;;
      esac
      ;;
    *)
      echo ""
      ;;
  esac
}

download_release() {
  local asset="$1"
  local install_dir="$2"
  local url="${REPO_URL}/releases/latest/download/${asset}"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  info "Downloading prebuilt binary: ${asset}"
  if command -v curl >/dev/null 2>&1; then
    if ! curl -fsSL --retry 2 --connect-timeout 15 "${url}" -o "${tmp_dir}/${asset}"; then
      return 1
    fi
  elif command -v wget >/dev/null 2>&1; then
    if ! wget -qO "${tmp_dir}/${asset}" "${url}"; then
      return 1
    fi
  else
    return 1
  fi

  tar -xzf "${tmp_dir}/${asset}" -C "${tmp_dir}"
  if [[ ! -f "${tmp_dir}/${BIN_NAME}" ]]; then
    return 1
  fi

  cp "${tmp_dir}/${BIN_NAME}" "${install_dir}/${BIN_NAME}"
  chmod +x "${install_dir}/${BIN_NAME}"
  return 0
}

install_deps() {
  if is_termux; then
    info "Installing build dependencies for Termux..."
    pkg update -y && pkg install -y clang make openssl git
  elif command -v apt-get >/dev/null 2>&1; then
    info "Installing build dependencies via apt-get..."
    sudo apt-get update -y && sudo apt-get install -y gcc make libssl-dev git
  elif command -v dnf >/dev/null 2>&1; then
    info "Installing build dependencies via dnf..."
    sudo dnf install -y gcc make openssl-devel git
  elif command -v apk >/dev/null 2>&1; then
    info "Installing build dependencies via apk..."
    apk add --no-cache gcc musl-dev make openssl-dev git
  elif command -v pacman >/dev/null 2>&1; then
    info "Installing build dependencies via pacman..."
    sudo pacman -S --needed gcc make openssl git
  elif command -v brew >/dev/null 2>&1; then
    local ossl_prefix
    ossl_prefix="$(brew --prefix openssl@3 2>/dev/null || true)"
    if [[ -z "${ossl_prefix}" || ! -f "${ossl_prefix}/include/openssl/ssl.h" ]]; then
      info "Installing OpenSSL@3 via Homebrew..."
      HOMEBREW_NO_AUTO_UPDATE=1 brew install openssl@3
    fi
  else
    warn "Unknown package manager. Ensure gcc/clang, make, and OpenSSL dev headers are installed."
  fi
}

build_from_dir() {
  local src_dir="$1"
  local install_dir="$2"
  local make_args=()

  if is_termux; then
    make_args+=("CC=clang" "CFLAGS=-std=c11 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -I${PREFIX}/include" "LDFLAGS=-s -Wl,--gc-sections -L${PREFIX}/lib")
  elif [[ "$(uname -s)" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
    local ossl_prefix
    ossl_prefix="$(brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null || true)"
    if [[ -n "${ossl_prefix}" ]]; then
      make_args+=("CC=clang" "CFLAGS=-std=c11 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -I${ossl_prefix}/include" "LDFLAGS=-Wl,-dead_strip -L${ossl_prefix}/lib")
    fi
  fi

  (
    cd "${src_dir}"
    make clean
    if [[ "${#make_args[@]}" -gt 0 ]]; then
      make "${make_args[@]}"
    else
      make
    fi
    cp "${BIN_NAME}" "${install_dir}/${BIN_NAME}"
  )
  chmod +x "${install_dir}/${BIN_NAME}"
}

uninstall() {
  local target
  target="$(get_install_dir)/${BIN_NAME}"
  if [[ -f "${target}" ]]; then
    rm -f "${target}"
    success "Removed ${target}"
  else
    warn "${BIN_NAME} not found at ${target}"
  fi
}

main() {
  local mode="auto"
  case "${1:-}" in
    --uninstall|-u)
      uninstall
      exit 0
      ;;
    --from-source|--source|-s)
      mode="source"
      ;;
  esac

  local install_dir
  install_dir="$(get_install_dir)"
  mkdir -p "${install_dir}"

  if [[ "${mode}" != "source" ]]; then
    local asset
    asset="$(detect_asset)"
    if [[ -n "${asset}" ]] && download_release "${asset}" "${install_dir}"; then
      success "Installed ${BIN_NAME} to ${install_dir}/${BIN_NAME}"
    else
      warn "Prebuilt binary unavailable; falling back to building from source..."
      mode="source"
    fi
  fi

  if [[ "${mode}" == "source" ]]; then
    if [[ -f "Makefile" && -d "src" ]]; then
      info "Building ${BIN_NAME} from current source directory..."
      build_from_dir "." "${install_dir}"
    else
      install_deps
      local tmp_dir
      tmp_dir="$(mktemp -d)"
      trap 'rm -rf "${tmp_dir}"' EXIT INT TERM
      info "Cloning ${REPO_URL}..."
      git clone --depth 1 "${REPO_URL}.git" "${tmp_dir}/src"
      build_from_dir "${tmp_dir}/src" "${install_dir}"
    fi
    success "Built and installed ${BIN_NAME} to ${install_dir}/${BIN_NAME}"
  fi

  if [[ ":${PATH}:" != *":${install_dir}:"* ]]; then
    warn "${install_dir} is not in your PATH. Add it with:"
    echo "  export PATH=\"${install_dir}:\$PATH\""
  fi
  info "Run '${BIN_NAME} --menu' to open the interactive setup console."
  info "Run '${BIN_NAME}' to start the proxy directly using config.json."
}

main "$@"
