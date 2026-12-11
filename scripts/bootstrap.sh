#!/bin/sh
set -eu

installer_url=https://raw.githubusercontent.com/it-nsk/logban/dev/scripts/install.sh
installer=$(mktemp)
trap 'rm -f -- "$installer"' 0

if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$installer_url" -o "$installer"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "$installer" "$installer_url"
else
    printf '%s\n' 'Install curl or wget to download the LogBan installer.' >&2
    exit 1
fi

if [ ! -s "$installer" ]; then
    printf '%s\n' 'The LogBan installer download was empty.' >&2
    exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
    bash "$installer" "$@"
else
    sudo bash "$installer" "$@"
fi
