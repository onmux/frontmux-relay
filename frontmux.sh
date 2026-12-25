#!/usr/bin/env bash
set -euo pipefail

# frontmux-relay v2.0.0 (pure C11) installer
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
  elif command -v pacman >/dev/null 2>&1; then
    info "Installing build dependencies via pacman..."
    sudo pacman -S --needed gcc make openssl git
  elif command -v brew >/dev/null 2>&1; then
    info "Installing build dependencies via Homebrew..."
    brew install openssl
  else
    warn "Unknown package manager. Ensure gcc/clang, make, and OpenSSL dev headers are installed."
  fi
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
  if [[ "${1:-}" == "--uninstall" || "${1:-}" == "-u" ]]; then
    uninstall
    exit 0
  fi

  local install_dir
  install_dir="$(get_install_dir)"
  mkdir -p "${install_dir}"

  if [[ -f "Makefile" && -d "src" ]]; then
    info "Building ${BIN_NAME} from current source directory..."
    make clean && make
    cp "${BIN_NAME}" "${install_dir}/${BIN_NAME}"
  else
    install_deps
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT INT TERM
    info "Cloning ${REPO_URL}..."
    git clone --depth 1 "${REPO_URL}.git" "${tmp_dir}/src"
    (cd "${tmp_dir}/src" && make && cp "${BIN_NAME}" "${install_dir}/${BIN_NAME}")
  fi

  chmod +x "${install_dir}/${BIN_NAME}"
  success "Installed ${BIN_NAME} to ${install_dir}/${BIN_NAME}"
  info "Run '${BIN_NAME} --menu' to open the interactive setup console."
  info "Run '${BIN_NAME}' to start the proxy directly using config.json."
}

main "$@"
