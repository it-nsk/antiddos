#!/bin/sh
set -eu

release_tag='@LOGBAN_RELEASE_TAG@'
explicit_version=
explicit_version_set=0
expect_version=0
for arg do
    if [ "$expect_version" -eq 1 ]; then
        explicit_version=$arg
        explicit_version_set=1
        expect_version=0
    elif [ "$arg" = '--version' ]; then
        expect_version=1
    fi
done

if [ "$expect_version" -eq 1 ]; then
    printf '%s\n' '--version requires a release tag.' >&2
    exit 1
fi

if [ "$explicit_version_set" -eq 1 ]; then
    installer_ref=$explicit_version
    if ! printf '%s\n' "$installer_ref" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
        printf 'Invalid release tag for --version: %s\n' "$installer_ref" >&2
        exit 1
    fi
elif [ "$release_tag" = '@LOGBAN_RELEASE_TAG@' ]; then
    # Keep raw/dev README commands working until they move to the release asset.
    installer_ref=dev
else
    installer_ref=$release_tag
    if ! printf '%s\n' "$installer_ref" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
        printf 'Invalid embedded release tag: %s\n' "$installer_ref" >&2
        exit 1
    fi
    # Pass the embedded tag as install.sh's default when the CLI omitted it.
    set -- --version "$release_tag" "$@"
fi

installer_url="https://raw.githubusercontent.com/it-nsk/logban/${installer_ref}/scripts/install.sh"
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
