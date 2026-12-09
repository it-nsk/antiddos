#!/usr/bin/env bash
set -euo pipefail

# One-time migration helper for hosts installed before the LogBan rename.
# It deliberately keeps the old paths as symlinks so an interrupted upgrade
# cannot strand a configuration, database, or CAPTCHA credential.

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    printf 'run as root: sudo %s\n' "$0" >&2
    exit 1
fi

readonly old_bin=/usr/local/bin/antiddos
readonly new_bin=/usr/local/bin/logban
readonly old_cfg=/etc/antiddos
readonly new_cfg=/etc/logban
readonly old_state=/var/lib/antiddos
readonly new_state=/var/lib/logban
readonly old_env=/etc/default/antiddos
readonly new_env=/etc/default/logban
readonly old_web_env=/etc/default/antiddos-web
readonly new_web_env=/etc/default/logban-web
readonly old_web_state=/var/lib/antiddos-web
readonly new_web_state=/var/lib/logban-web
readonly old_challenge_cfg=/etc/antiddos-challenge
readonly new_challenge_cfg=/etc/logban-challenge
readonly old_dropin=/etc/systemd/system/antiddos.service.d
readonly new_dropin=/etc/systemd/system/logban.service.d
readonly stamp=$(date +%Y%m%d%H%M%S)

say() { printf '%s\n' "$*"; }

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ensure_group() {
    getent group "$1" >/dev/null 2>&1 || groupadd --system "$1"
}

ensure_user() {
    local user=$1 group=$2 home=$3
    getent passwd "$user" >/dev/null 2>&1 ||
        useradd --system --gid "$group" --home-dir "$home" --shell /usr/sbin/nologin "$user"
}

copy_if_absent() {
    local old=$1 new=$2 mode=$3
    [[ -e "$old" || -L "$old" ]] || return 0
    [[ -L "$old" && $(readlink -- "$old") == "$new" ]] && return 0
    if [[ -e "$new" || -L "$new" ]]; then
        fail "both ${old} and ${new} exist; reconcile them manually before migration"
    fi
    if [[ -d "$old" ]]; then
        install -d -m "$mode" "$new"
        cp -a -- "$old/." "$new/"
    else
        install -D -m "$mode" "$old" "$new"
    fi
    say "copied ${old} to ${new}"
}

link_legacy_path() {
    local old=$1 new=$2
    [[ -e "$new" || -L "$new" ]] || return 0
    [[ -L "$old" ]] && [[ $(readlink -- "$old") == "$new" ]] && return 0
    if [[ -e "$old" || -L "$old" ]]; then
        mv -- "$old" "${old}.legacy-${stamp}"
        say "moved ${old} to ${old}.legacy-${stamp}"
    fi
    ln -s -- "$new" "$old"
}

for pair in \
    "$old_bin:$new_bin" "$old_cfg:$new_cfg" "$old_state:$new_state" \
    "$old_env:$new_env" "$old_web_env:$new_web_env" \
    "$old_web_state:$new_web_state" "$old_challenge_cfg:$new_challenge_cfg" \
    "$old_dropin:$new_dropin"; do
    old_path=${pair%%:*}; new_path=${pair#*:}
    [[ -e "$old_path" || -L "$old_path" ]] || continue
    [[ -e "$new_path" || -L "$new_path" ]] || continue
    [[ -L "$old_path" && $(readlink -- "$old_path") == "$new_path" ]] ||
        fail "both ${old_path} and ${new_path} exist; reconcile them manually before migration"
done

legacy_install=0
for legacy_path in "$old_bin" "$old_cfg" "$old_state" "$old_env" "$old_web_env" \
    "$old_web_state" "$old_challenge_cfg" "$old_dropin" \
    /etc/systemd/system/antiddos.service /etc/systemd/system/antiddos-web.service \
    /etc/systemd/system/antiddos-challenge.service /etc/systemd/system/antiddos-legacy.service; do
    if [[ -e "$legacy_path" || -L "$legacy_path" ]]; then
        if [[ ! -L "$legacy_path" || ! $(readlink -- "$legacy_path") =~ ^/.*logban ]]; then
            legacy_install=1
            break
        fi
    fi
done
if (( ! legacy_install )); then
    say 'no legacy antiddos installation found; nothing to migrate'
    exit 0
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop logban-web.service logban-challenge.service logban.service \
        antiddos-web.service antiddos-challenge.service antiddos.service 2>/dev/null || true
    for old_unit in antiddos-web.service antiddos-challenge.service \
        antiddos-legacy.service antiddos.service; do
        old_unit_file="/etc/systemd/system/${old_unit}"
        if [[ -e "$old_unit_file" || -L "$old_unit_file" ]]; then
            systemctl disable --now "$old_unit" || fail "could not disable legacy unit ${old_unit}; stopping migration"
        fi
    done
fi

# New units use these accounts. Keep the old accounts in place for rollback;
# only create missing canonical accounts and transfer ownership of copied data.
ensure_group logban
ensure_group logban-web
ensure_group logban-check
ensure_group logban-soft-feed
ensure_group logban-challenge-read
ensure_user logban logban /var/lib/logban
ensure_user logban-web logban-web /var/lib/logban-web
ensure_user logban-challenge logban-check /var/lib/logban-challenge

if [[ -x "$old_bin" && ! -e "$new_bin" ]]; then
    install -o root -g root -m 0755 "$old_bin" "$new_bin"
    say "installed ${new_bin} from ${old_bin}"
fi
if [[ -e "$new_bin" ]]; then
    link_legacy_path "$old_bin" "$new_bin"
fi

copy_if_absent "$old_cfg" "$new_cfg" 0750
copy_if_absent "$old_state" "$new_state" 0770
copy_if_absent "$old_env" "$new_env" 0640
copy_if_absent "$old_web_env" "$new_web_env" 0640
copy_if_absent "$old_web_state" "$new_web_state" 0700
copy_if_absent "$old_challenge_cfg" "$new_challenge_cfg" 0700
copy_if_absent "$old_dropin" "$new_dropin" 0755

for env_file in "$new_env" "$new_web_env"; do
    [[ -f "$env_file" ]] || continue
    if grep -q 'ANTIDDOS_' "$env_file"; then
        cp -a -- "$env_file" "${env_file}.legacy-${stamp}"
        sed -i 's/ANTIDDOS_/LOGBAN_/g' "$env_file"
        say "renamed legacy environment keys in ${env_file}; backup is ${env_file}.legacy-${stamp}"
    fi
done

# Move the standard SQLite filename and its sidecars before rewriting the
# config. The daemon is stopped above, so SQLite has no open WAL handles.
if [[ -e "$new_state/antiddos.sqlite" || -L "$new_state/antiddos.sqlite" ]]; then
    [[ ! -e "$new_state/logban.sqlite" && ! -L "$new_state/logban.sqlite" ]] ||
        fail "both legacy and LogBan SQLite databases exist in ${new_state}; reconcile them before migration"
    mv -- "$new_state/antiddos.sqlite" "$new_state/logban.sqlite"
    for suffix in -wal -shm; do
        if [[ -e "$new_state/antiddos.sqlite${suffix}" || -L "$new_state/antiddos.sqlite${suffix}" ]]; then
            [[ ! -e "$new_state/logban.sqlite${suffix}" && ! -L "$new_state/logban.sqlite${suffix}" ]] ||
                fail "both legacy and LogBan SQLite sidecars exist in ${new_state}; reconcile them before migration"
            mv -- "$new_state/antiddos.sqlite${suffix}" "$new_state/logban.sqlite${suffix}"
        fi
    done
fi
if [[ -f "$new_cfg/config.json" ]] && grep -Fq '/var/lib/antiddos/antiddos.sqlite' "$new_cfg/config.json"; then
    sed -i 's#/var/lib/antiddos/antiddos\.sqlite#/var/lib/logban/logban.sqlite#g' "$new_cfg/config.json"
    say "updated the standard database path in ${new_cfg}/config.json"
fi

[[ -e "$new_cfg" ]] && chown -R logban:logban "$new_cfg"
[[ -e "$new_state" ]] && chown -R logban:logban "$new_state"
[[ -e "$new_web_state" ]] && chown -R logban-web:logban-web "$new_web_state"
[[ -e "$new_challenge_cfg" ]] && chown -R root:root "$new_challenge_cfg"

for snippet in /etc/nginx/snippets/antiddos-*; do
    [[ -e "$snippet" ]] || continue
    [[ -d "$snippet" ]] || continue
    for generated_conf in "$snippet"/*.conf; do
        [[ -f "$generated_conf" ]] || continue
        if grep -qE '/run/antiddos(-soft-feed|-challenge-check|-challenge-admin)/' "$generated_conf"; then
            cp -a -- "$generated_conf" "${generated_conf}.legacy-${stamp}"
            sed -i \
                -e 's#/run/antiddos-soft-feed/#/run/logban-soft-feed/#g' \
                -e 's#/run/antiddos-challenge-check/#/run/logban-challenge-check/#g' \
                -e 's#/run/antiddos-challenge-admin/#/run/logban-challenge-admin/#g' \
                "$generated_conf"
            say "updated generated Nginx socket paths in ${generated_conf}; backup is ${generated_conf}.legacy-${stamp}"
        fi
    done
done

link_legacy_path "$old_cfg" "$new_cfg"
link_legacy_path "$old_state" "$new_state"
link_legacy_path "$old_env" "$new_env"
link_legacy_path "$old_web_env" "$new_web_env"
link_legacy_path "$old_web_state" "$new_web_state"
link_legacy_path "$old_challenge_cfg" "$new_challenge_cfg"
link_legacy_path "$old_dropin" "$new_dropin"

for unit_suffix in '' '-web' '-challenge' '-legacy'; do
    old_service="/etc/systemd/system/antiddos${unit_suffix}.service"
    if [[ -e "$old_service" && ! -L "$old_service" ]]; then
        mv -- "$old_service" "${old_service}.legacy-${stamp}"
        say "disabled and backed up ${old_service} as ${old_service}.legacy-${stamp}"
    fi
done

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    say "migration data is ready; install/enable logban.service and restart the related web/challenge units"
fi
