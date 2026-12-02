#!/usr/bin/env bash
#
# Tests for scripts/install.sh. No network and no real build: the "release" is a directory served over file://, and
# `cargo` is a stub. Run: scripts/install_test.sh

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_sh="${here}/install.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

target="x86_64-unknown-linux-gnu"
asset="vta-agent-memory-${target}.tar.gz"
failures=0

sha256_of() {
  if command -v sha256sum > /dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

check() { # description, command...
  local what="$1"
  shift
  if "$@"; then echo "ok   ${what}"; else echo "FAIL ${what}"; failures=$((failures + 1)); fi
}

# A fake release: a tarball holding a script that prints a version, and its SHA256SUMS.
release="${tmp}/release"
mkdir -p "${release}" "${tmp}/pkg"
printf '#!/bin/sh\necho vta-agent-memory 9.9.9\n' > "${tmp}/pkg/vta-agent-memory"
chmod +x "${tmp}/pkg/vta-agent-memory"
tar -C "${tmp}/pkg" -czf "${release}/${asset}" vta-agent-memory
printf '%s  %s\n' "$(sha256_of "${release}/${asset}")" "${asset}" > "${release}/SHA256SUMS"

# A stub cargo that "installs" a marker binary, so the fallback path can be seen without compiling anything.
stubs="${tmp}/stubs"
mkdir -p "${stubs}"
cat > "${stubs}/cargo" <<'STUB'
#!/bin/sh
mkdir -p "${CARGO_HOME}/bin"
printf '#!/bin/sh\necho built-from-source\n' > "${CARGO_HOME}/bin/vta-agent-memory"
chmod +x "${CARGO_HOME}/bin/vta-agent-memory"
echo "$@" > "${CARGO_HOME}/cargo-args"
STUB
chmod +x "${stubs}/cargo"

run() { # cargo home, base url, args...
  local home="$1" base="$2"
  shift 2
  CARGO_HOME="${home}" VTA_AGENT_MEMORY_TARGET="${target}" VTA_AGENT_MEMORY_BASE_URL="${base}" \
    PATH="${stubs}:${PATH}" bash "${install_sh}" "$@"
}

# 1. Good download: verified and installed where cargo install would put it.
home="${tmp}/h1"
out="$(run "${home}" "file://${release}" 2>&1)" || { echo "${out}"; failures=$((failures + 1)); }
check "download installs the binary" test -x "${home}/bin/vta-agent-memory"
check "installed binary is the downloaded one" test "$("${home}/bin/vta-agent-memory")" = "vta-agent-memory 9.9.9"
check "cargo was not used" test ! -e "${home}/cargo-args"

# 2. Wrong checksum: refuses, installs nothing, does not fall back to cargo.
bad="${tmp}/bad"
cp -r "${release}" "${bad}"
printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "${asset}" > "${bad}/SHA256SUMS"
home="${tmp}/h2"
rc=0
out="$(run "${home}" "file://${bad}" 2>&1)" || rc=$?
check "checksum mismatch exits non-zero" test "${rc}" -ne 0
check "checksum mismatch says so" grep -q "checksum mismatch" <<< "${out}"
check "checksum mismatch installs nothing" test ! -e "${home}/bin/vta-agent-memory"

# 3. Asset not listed in SHA256SUMS counts as a mismatch too.
unlisted="${tmp}/unlisted"
cp -r "${release}" "${unlisted}"
: > "${unlisted}/SHA256SUMS"
home="${tmp}/h3"
rc=0
run "${home}" "file://${unlisted}" > /dev/null 2>&1 || rc=$?
check "unlisted asset is refused" test "${rc}" -ne 0
check "unlisted asset installs nothing" test ! -e "${home}/bin/vta-agent-memory"

# 4. No such release (offline or missing): falls back to building from source.
home="${tmp}/h4"
out="$(run "${home}" "file://${tmp}/nowhere" 2>&1)" || { echo "${out}"; failures=$((failures + 1)); }
check "missing release falls back to cargo" test "$("${home}/bin/vta-agent-memory")" = "built-from-source"
check "fallback is announced" grep -q "Falling back to building from source" <<< "${out}"

# 5. --from-source never downloads.
home="${tmp}/h5"
run "${home}" "file://${release}" --from-source > /dev/null 2>&1
check "--from-source uses cargo" test "$("${home}/bin/vta-agent-memory")" = "built-from-source"

# 6. --dry-run changes nothing and names the URL.
home="${tmp}/h6"
out="$(run "${home}" "file://${release}" --dry-run 2>&1)"
check "--dry-run installs nothing" test ! -e "${home}/bin/vta-agent-memory"
check "--dry-run names the download" grep -q "Would download file://${release}/${asset}" <<< "${out}"

# 7. Release URL shape when downloading from GitHub (dry run, no base override).
out="$(CARGO_HOME="${tmp}/h7" VTA_AGENT_MEMORY_TARGET="${target}" bash "${install_sh}" --dry-run --version v1.2.3 2>&1)"
check "versioned release URL" grep -q "https://github.com/OpenVTC/vta-agent-memory/releases/download/v1.2.3/${asset}" <<< "${out}"

# 8. Bad option is refused.
rc=0
bash "${install_sh}" --nope > /dev/null 2>&1 || rc=$?
check "unknown option exits 2" test "${rc}" -eq 2

if [[ "${failures}" -ne 0 ]]; then
  echo "${failures} check(s) failed" >&2
  exit 1
fi
echo "all install.sh checks passed"
