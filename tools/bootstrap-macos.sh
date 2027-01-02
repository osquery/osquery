#!/usr/bin/env bash

# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

# Installs the prerequisites for building osquery on macOS: the Homebrew
# packages, and a check for a full Xcode 16 or newer, which the build needs.
# Homebrew and Xcode themselves must be installed first; Xcode cannot be
# installed by a script.
#
# Usage: tools/bootstrap-macos.sh [--with-tests] [--venv-dir <dir>]

set -euo pipefail

readonly MINIMUM_CMAKE_VERSION="3.25"
readonly MINIMUM_XCODE_MAJOR=16
readonly MINIMUM_RAM_GB=8

# Perl modules used by OpenSSL's Configure script. The system Perl has them;
# a Homebrew Perl shadowing it may not.
readonly PERL_MODULES=(FindBin IPC::Cmd File::Copy File::Path File::Glob
  File::Spec::Functions Getopt::Std Scalar::Util)

readonly BREW_PACKAGES=(ccache git git-lfs cmake python clang-format flex bison)

readonly SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

with_tests=false
venv_dir="${HOME}/.venvs/osquery"

usage() {
  cat <<EOF
Usage: $0 [--with-tests] [--venv-dir <dir>]

  --with-tests              Also install the Python test prerequisites into a
                            virtualenv
  --venv-dir <dir>          Where to create the test virtualenv
                            (default: ~/.venvs/osquery). Don't share one
                            between machines, e.g. in a source tree shared
                            with a VM host.
EOF
}

log() {
  echo "==> $*"
}

fail() {
  echo "error: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-tests) with_tests=true ;;
    --venv-dir)
      [[ $# -ge 2 ]] || fail "--venv-dir requires a directory"
      venv_dir="$2"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 1
      ;;
  esac
  shift
done

[[ "$(uname -s)" == "Darwin" ]] || fail "this script only supports macOS"

# Building osquery needs at least 8 GB of RAM.
mem_total_gb="$(( $(sysctl -n hw.memsize) / 1073741824 ))"
if [[ "${mem_total_gb}" -lt "${MINIMUM_RAM_GB}" ]]; then
  fail "this system has ${mem_total_gb} GB of RAM; building osquery requires" \
    "at least ${MINIMUM_RAM_GB} GB"
fi
log "Found ${mem_total_gb} GB of RAM"

# Homebrew provides the packages below; this script does not install it.
command -v brew >/dev/null || \
  fail "Homebrew is required. Install it from https://brew.sh and re-run this script"

# The build needs a full Xcode, not only the command-line tools. A full Xcode
# may have any name and location, but its developer directory always ends in
# Contents/Developer; when only the tools are installed, xcode-select points
# to /Library/Developer/CommandLineTools.
developer_dir="$(xcode-select -p 2>/dev/null)" || developer_dir=""
if [[ "${developer_dir%/}" != */Contents/Developer ]]; then
  fail "a full Xcode ${MINIMUM_XCODE_MAJOR} or newer is required (the" \
    "command-line tools alone are not enough). Install Xcode from the App" \
    "Store, launch it once to install the additional components, and re-run" \
    "this script"
fi
xcode_version="$(xcodebuild -version | head -n1 | awk '{print $2}')"
xcode_major="${xcode_version%%.*}"
if [[ "${xcode_major}" -lt "${MINIMUM_XCODE_MAJOR}" ]]; then
  fail "Xcode ${xcode_version} is too old; building osquery requires Xcode" \
    "${MINIMUM_XCODE_MAJOR} or newer"
fi
log "Found Xcode ${xcode_version}"

log "Installing packages with Homebrew: ${BREW_PACKAGES[*]}"
# Install only what is missing: don't upgrade what is already installed, and
# don't refresh Homebrew itself.
HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_UPGRADE=1 \
  brew install "${BREW_PACKAGES[@]}"

# Check CMake's version.
cmake_version="$(cmake --version | head -n1 | awk '{print $3}')"
if [[ "$(printf '%s\n%s\n' "${MINIMUM_CMAKE_VERSION}" "${cmake_version}" |
  sort -V | head -n1)" != "${MINIMUM_CMAKE_VERSION}" ]]; then
  fail "CMake ${cmake_version} is too old; osquery needs" \
    "${MINIMUM_CMAKE_VERSION} or newer. Put a newer one first on your PATH."
fi
log "Found CMake ${cmake_version}"

# Check that the perl first on PATH, which the OpenSSL build uses, has the
# modules it needs.
missing_modules=()
for module in "${PERL_MODULES[@]}"; do
  if ! perl -M"${module}" -e1 >/dev/null 2>&1; then
    missing_modules+=("${module}")
  fi
done
if [[ ${#missing_modules[@]} -gt 0 ]]; then
  fail "$(command -v perl) is missing Perl modules needed to build OpenSSL:" \
    "${missing_modules[*]}. If this is not the system Perl, put" \
    "/usr/bin first on your PATH."
fi
log "Found $(command -v perl) with the required modules"

# Optionally set up the Python test prerequisites in a virtualenv.
if [[ "${with_tests}" == true ]]; then
  log "Installing Python test prerequisites into ${venv_dir}"
  mkdir -p "$(dirname "${venv_dir}")"
  if ! python3 -m venv "${venv_dir}" || [[ ! -x "${venv_dir}/bin/python3" ]]; then
    fail "could not create a virtualenv at ${venv_dir}. If that directory" \
      "holds a virtualenv from another machine (for example, a source tree" \
      "shared with a VM host), use --venv-dir to choose another location."
  fi
  "${venv_dir}/bin/pip" install --upgrade pip
  "${venv_dir}/bin/pip" install -r "${SOURCE_DIR}/tools/tests/requirements.txt"
fi

log "Done. To build osquery:"
echo "  make build"
if [[ "${with_tests}" == true ]]; then
  echo "Run the tests with: make test"
  echo "Activate the test virtualenv with: source ${venv_dir}/bin/activate"
fi
