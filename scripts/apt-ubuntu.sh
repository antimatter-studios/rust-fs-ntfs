#!/usr/bin/env bash
# apt-ubuntu.sh PACKAGE...
#
# Install the packages this machine does not have yet; with none missing, apt
# does not run. `apt-get update` and `apt-get install` read Ubuntu's own source
# list and no other, on hosted and self-hosted runners. A runner image carries third-party
# lists too, and one of them refusing a request fails a plain update before any
# project code runs: packages.microsoft.com answered 403 (#1427).
#
# Sourced, it only defines its functions, for a caller that runs apt-get
# its own way (scripts/install-user-tools.sh, which has no root).
#
# APT_UBUNTU_SOURCES names another source list, for the guard test.

# ubuntu_apt_options DIR: set UBUNTU_APT_OPTIONS to the apt-get options that
# read Ubuntu's list alone, through a copy written into DIR. Fails, naming the
# file, where there is no such list.
ubuntu_apt_options() {
    local source_list="${APT_UBUNTU_SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}"
    # apt takes a source list's format from its suffix.
    local copy="$1/ubuntu.sources"
    if [ ! -f "$source_list" ]; then
        echo "apt-ubuntu: $source_list is missing; there is no Ubuntu source list to read" >&2
        return 1
    fi
    # The self-hosted runners reach Ubuntu's mirrors over https.
    if [ "${RUNNER_ENVIRONMENT:-}" = self-hosted ]; then
        sed -E 's@http://(archive|security|ports)[.]ubuntu[.]com/@https://\1.ubuntu.com/@g' \
            "$source_list" > "$copy" || return 1
    else
        cp "$source_list" "$copy" || return 1
    fi
    UBUNTU_APT_OPTIONS=(
        -o "Dir::Etc::sourcelist=$copy"
        -o Dir::Etc::sourceparts=-
        -o Acquire::Retries=3
    )
}

package_installed() {
    local status
    status="$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" &&
        [ "$status" = installed ]
}

# ubuntu_apt_update ARG...: `apt-get update` through the command given. One
# unreachable mirror is not a failed job. The install decides: it fails when a
# needed package cannot be had from the sources that answered.
ubuntu_apt_update() {
    "$@" update ||
        echo "::warning::apt-get update failed; installing from the sources that answered" >&2
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    set -euo pipefail
    if [ "$#" -eq 0 ]; then
        echo "usage: apt-ubuntu.sh PACKAGE..." >&2
        exit 2
    fi
    missing=()
    for package in "$@"; do
        package_installed "$package" && continue
        # A runner can have the whole toolchain without the metapackage.
        if [ "$package" = build-essential ] && package_installed gcc &&
            package_installed g++ && package_installed make && package_installed libc6-dev; then
            continue
        fi
        missing+=("$package")
    done
    [ "${#missing[@]}" -gt 0 ] || exit 0
    scratch=$(mktemp -d)
    trap 'rm -rf "$scratch"' EXIT
    ubuntu_apt_options "$scratch"
    ubuntu_apt_update sudo apt-get "${UBUNTU_APT_OPTIONS[@]}"
    sudo apt-get "${UBUNTU_APT_OPTIONS[@]}" install -y "${missing[@]}"
fi
