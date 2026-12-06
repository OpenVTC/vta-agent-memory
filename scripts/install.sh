#!/usr/bin/env bash
#
# Build the memory binary and place it where the plugin expects it.
#
# The plugin's `.mcp.json` and `hooks.json` both invoke
# `${CLAUDE_PLUGIN_ROOT}/bin/vta-agent-memory`, an absolute path inside the
# plugin directory, rather than relying on `PATH`. That is deliberate: Claude
# Code launches MCP servers and hooks with an environment that need not match an
# interactive shell, and a plugin that works in the terminal but not when
# launched is the worst version of this to debug.
#
# By default this downloads the prebuilt binary for this machine from the GitHub release, checks it against the
# release's SHA256SUMS, and installs it where `cargo install` would have (`${CARGO_HOME:-~/.cargo}/bin`), which is
# where the `bin/` shim looks. If there is no prebuilt binary to be had (unsupported platform, no such release, no
# network), it falls back to building from source with cargo. A checksum mismatch is never a fallback: it stops.
#
# Usage:
#   scripts/install.sh [--from-source] [--debug] [--version vX.Y.Z] [--dry-run]
#
#   --from-source    build with cargo from this checkout; do not download anything
#   --debug          a debug build; implies --from-source
#   --version vX.Y.Z the release to download (default: the version of this checkout, or the latest release when run
#                    outside a checkout, e.g. piped from curl)
#   --dry-run        say what would be downloaded and installed, and do nothing
#
# Environment: VTA_AGENT_MEMORY_REPO (default OpenVTC/vta-agent-memory) picks the GitHub repository to download from;
# VTA_AGENT_MEMORY_BASE_URL replaces the whole download directory URL (used by the tests).

set -euo pipefail

repo="${VTA_AGENT_MEMORY_REPO:-OpenVTC/vta-agent-memory}"
profile="release"
from_source=0
dry_run=0
version=""
work=""
trap 'if [[ -n "${work}" ]]; then rm -rf "${work}"; fi' EXIT

usage() {
  sed -n '/^# Usage:/,/^# Environment/p' "${BASH_SOURCE[0]:-$0}" | sed '$d' | sed 's/^# \{0,1\}//' >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-source) from_source=1 ;;
    --debug) profile="debug"; from_source=1 ;;
    --dry-run) dry_run=1 ;;
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version needs a value like v0.8.3" >&2; exit 2; }
      version="$2"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

# The checkout this script lives in, if it lives in one. Piped from curl there is none, and building from source is
# not possible without one.
root=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  candidate="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  [[ -f "${candidate}/Cargo.toml" ]] && root="${candidate}"
fi

bindir="${CARGO_HOME:-${HOME}/.cargo}/bin"
installed="${bindir}/vta-agent-memory"

# The Rust target triple of a prebuilt binary for this machine, or empty. VTA_AGENT_MEMORY_TARGET overrides it.
detect_target() {
  if [[ -n "${VTA_AGENT_MEMORY_TARGET:-}" ]]; then
    echo "${VTA_AGENT_MEMORY_TARGET}"
    return
  fi
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}/${arch}" in
    Linux/x86_64) echo "x86_64-unknown-linux-gnu" ;;
    Linux/aarch64|Linux/arm64) echo "aarch64-unknown-linux-gnu" ;;
    Darwin/arm64) echo "aarch64-apple-darwin" ;;
    Darwin/x86_64) echo "x86_64-apple-darwin" ;;
    *) echo "" ;;
  esac
}

fetch() { # url, output file
  if command -v curl > /dev/null 2>&1; then
    curl --fail --silent --show-error --location --retry 2 --connect-timeout 15 --output "$2" "$1"
  elif command -v wget > /dev/null 2>&1; then
    wget --quiet --tries=2 --timeout=15 --output-document="$2" "$1"
  else
    echo "neither curl nor wget is installed" >&2
    return 1
  fi
}

sha256_of() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Returns 0 installed, 3 checksum mismatch (never falls back), anything else: no prebuilt binary, fall back.
install_prebuilt() {
  local target asset base expected actual
  target="$(detect_target)"
  if [[ -z "${target}" ]]; then
    echo "No prebuilt binary for $(uname -s)/$(uname -m)." >&2
    return 1
  fi
  asset="vta-agent-memory-${target}.tar.gz"
  if [[ -n "${VTA_AGENT_MEMORY_BASE_URL:-}" ]]; then
    base="${VTA_AGENT_MEMORY_BASE_URL%/}"
  elif [[ -n "${version}" ]]; then
    base="https://github.com/${repo}/releases/download/${version}"
  else
    base="https://github.com/${repo}/releases/latest/download"
  fi

  if [[ "${dry_run}" -eq 1 ]]; then
    echo "Would download ${base}/${asset}"
    echo "Would verify it against ${base}/SHA256SUMS"
    echo "Would install ${installed}"
    return 0
  fi

  work="$(mktemp -d)"
  echo "Downloading ${base}/${asset}"
  if ! fetch "${base}/${asset}" "${work}/${asset}" || ! fetch "${base}/SHA256SUMS" "${work}/SHA256SUMS"; then
    echo "Could not download the prebuilt binary (offline, or no such release)." >&2
    return 1
  fi
  expected="$(awk -v f="${asset}" '$2 == f || $2 == "*" f { print $1 }' "${work}/SHA256SUMS")"
  actual="$(sha256_of "${work}/${asset}")"
  if [[ -z "${expected}" || "${expected}" != "${actual}" ]]; then
    echo "error: checksum mismatch for ${asset}." >&2
    echo "  expected: ${expected:-<not listed in SHA256SUMS>}" >&2
    echo "  actual:   ${actual}" >&2
    echo "Nothing was installed. Do not use this download; re-run later, or build from source with --from-source." >&2
    return 3
  fi
  echo "Checksum ok."
  tar -xzf "${work}/${asset}" -C "${work}" vta-agent-memory
  mkdir -p "${bindir}"
  install -m 755 "${work}/vta-agent-memory" "${installed}"
}

install_from_source() {
  if [[ -z "${root}" ]]; then
    echo "error: building from source needs a checkout. Run:" >&2
    echo "  git clone https://github.com/${repo} && cd vta-agent-memory && scripts/install.sh --from-source" >&2
    exit 1
  fi
  if ! command -v cargo > /dev/null 2>&1; then
    echo "error: cargo is not installed, so there is nothing to build with. Install Rust 1.95+ from https://rustup.rs," >&2
    echo "or retry when a prebuilt release is reachable." >&2
    exit 1
  fi
  if [[ "${dry_run}" -eq 1 ]]; then
    echo "Would build from source (${profile}) with cargo and install ${installed}"
    return
  fi
  echo "Installing vta-agent-memory (${profile}) from source…"
  # `cargo install` rather than a copy into bin/. bin/ holds a committed shim that
  # finds the binary wherever cargo put it — which is what makes the plugin work
  # when Claude Code installs it from a marketplace, where bin/ is a fresh clone
  # with no compiled artifacts in it.
  if [[ "${profile}" == "debug" ]]; then
    cargo install --debug --path "${root}" --force
  else
    cargo install --path "${root}" --force
  fi
}

if [[ "${from_source}" -eq 1 ]]; then
  install_from_source
else
  if [[ -z "${version}" && -n "${root}" ]]; then
    crate_version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "${root}/Cargo.toml" | head -1)"
    [[ -n "${crate_version}" ]] && version="v${crate_version}"
  fi
  rc=0
  install_prebuilt || rc=$?
  if [[ "${rc}" -eq 3 ]]; then
    exit 1
  elif [[ "${rc}" -ne 0 ]]; then
    echo "Falling back to building from source." >&2
    install_from_source
  elif [[ -n "${root}" && "${dry_run}" -eq 0 ]]; then
    # Inside a checkout the release is the one its Cargo.toml names, not this tree: say so, so local changes or a
    # main past the tag are not silently missing from what was installed.
    echo "Installed the prebuilt ${version} release, not this checkout. Pass --from-source to build this tree." >&2
  fi
fi

if [[ "${dry_run}" -eq 1 ]]; then
  exit 0
fi

if [[ ! -x "${installed}" ]]; then
  echo "error: expected a binary at ${installed}" >&2
  exit 1
fi
echo "Installed ${installed}"

config="${VTA_AGENT_MEMORY_CONFIG:-${XDG_CONFIG_HOME:-${HOME}/Library/Application Support}/vta-agent-memory/config.json}"
if [[ ! -f "${config}" ]]; then
  cat <<'EOF'

Enrol this machine. It mints a temporary identity for somebody with VTA admin
to authorize — they do not have to be on this machine:

  vta-agent-memory init --vta-did <did:…> --context agent-memory

…then, once the printed grant has been run:

  vta-agent-memory connect

If you hold admin here, `vta-agent-memory setup` does both at once.
EOF
fi

cat <<'EOF'

Add it to Claude Code (two steps — `install` alone cannot find a plugin whose
marketplace has not been added):

  claude plugin marketplace add OpenVTC/vta-agent-memory
  claude plugin install vta-agent-memory@vta-agent-memory
EOF
