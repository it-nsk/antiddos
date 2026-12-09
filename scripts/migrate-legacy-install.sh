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
readonly old_challenge_state=/var/lib/antiddos-challenge
readonly new_challenge_state=/var/lib/logban-challenge
readonly old_dropin=/etc/systemd/system/antiddos.service.d
readonly new_dropin=/etc/systemd/system/logban.service.d
readonly old_web_dropin=/etc/systemd/system/antiddos-web.service.d
readonly new_web_dropin=/etc/systemd/system/logban-web.service.d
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

add_legacy_groups() {
    local group
    local legacy_groups
    legacy_groups=$(id -Gn antiddos 2>/dev/null || true)
    for group in $legacy_groups; do
        [[ "$group" == "logban" ]] && continue
        ensure_group "$group"
        usermod -a -G "$group" logban
    done
}

# ACLs name users, so supplementary groups from the old account are not enough
# when a custom log tree grants access specifically to antiddos.  Migrate only
# ACL entries on paths declared by the existing configuration; never recurse
# through an operator-managed tree.
migrate_log_acls() {
    [[ -f "$new_cfg/config.json" ]] || return 0
    local old_uid
    old_uid=$(id -u antiddos 2>/dev/null || true)
    [[ -n "$old_uid" ]] || return 0
    command -v getfacl >/dev/null 2>&1 || fail "getfacl is required to migrate legacy log ACLs"
    command -v setfacl >/dev/null 2>&1 || fail "setfacl is required to migrate legacy log ACLs"
    command -v python3 >/dev/null 2>&1 || fail "python3 is required to migrate legacy log ACLs"
    local logban_uid
    logban_uid=$(id -u logban 2>/dev/null || true)
    [[ -n "$logban_uid" ]] || fail "could not determine the LogBan service account UID"
    local path parent acl perms dperms raw has_access has_default paths
    paths=$(python3 - "$new_cfg/config.json" "$old_env" <<'PY'
import json, os, shlex, sys
with open(sys.argv[1], encoding="utf-8") as source:
    cfg = json.load(source)
paths = []
value = cfg.get("log_file")
if isinstance(value, str): paths.append(value)
for source in (cfg.get("log_sources") or {}).values():
    if isinstance(source, str): paths.append(source)
    elif isinstance(source, dict):
        if isinstance(source.get("path"), str): paths.append(source["path"])
        paths.extend(x for x in source.get("paths", []) if isinstance(x, str))
if os.path.isfile(sys.argv[2]):
    for line in open(sys.argv[2], encoding="utf-8"):
        if line.lstrip().startswith(("ANTIDDOS_LOG_FILE=", "LOGBAN_LOG_FILE=")):
            value = line.split("=", 1)[1].strip()
            fields = shlex.split(value)
            if fields: paths.append(fields[0])
for path in paths:
    if os.path.isabs(path): print(path)
PY
) || fail "could not read log paths from the legacy configuration"
    while IFS= read -r path; do
        [[ "$path" == /* && -e "$path" ]] || continue
        parent="$path"
        while [[ "$parent" == /* && -e "$parent" ]]; do
            acl=$(getfacl -p -n -- "$parent" 2>/dev/null) ||
                fail "could not read ACL on ${parent}"
            has_access=$(printf '%s\n' "$acl" | sed -n "s/^user:${logban_uid}:\([^#]*\).*/\1/p" | head -n 1)
            if [[ -z "$has_access" ]]; then
                raw=$(printf '%s\n' "$acl" | sed -n "s/^user:${old_uid}:\(.*\)$/\1/p" | head -n 1)
                perms=${raw%%#*}
                perms=${perms//[[:space:]]/}
                if [[ -n "$perms" ]]; then
                    setfacl -n -m "u:logban:${perms}" -- "$parent" ||
                        fail "could not migrate ACL on ${parent}"
                fi
            fi
            has_default=$(printf '%s\n' "$acl" | sed -n "s/^default:user:${logban_uid}:\([^#]*\).*/\1/p" | head -n 1)
            if [[ -z "$has_default" && -d "$parent" ]]; then
                raw=$(printf '%s\n' "$acl" | sed -n "s/^default:user:${old_uid}:\(.*\)$/\1/p" | head -n 1)
                dperms=${raw%%#*}
                dperms=${dperms//[[:space:]]/}
                if [[ -n "$dperms" ]]; then
                    setfacl -n -m "d:u:logban:${dperms}" -- "$parent" ||
                        fail "could not migrate default ACL on ${parent}"
                fi
            fi
            [[ "$parent" == / ]] && break
            parent=$(dirname -- "$parent")
        done
    done <<< "$paths"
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
    "$old_challenge_state:$new_challenge_state" \
    "$old_dropin:$new_dropin" "$old_web_dropin:$new_web_dropin"; do
    old_path=${pair%%:*}; new_path=${pair#*:}
    [[ -e "$old_path" || -L "$old_path" ]] || continue
    [[ -e "$new_path" || -L "$new_path" ]] || continue
    [[ -L "$old_path" && $(readlink -- "$old_path") == "$new_path" ]] ||
        fail "both ${old_path} and ${new_path} exist; reconcile them manually before migration"
done

legacy_install=0
for legacy_path in "$old_bin" "$old_cfg" "$old_state" "$old_env" "$old_web_env" \
    "$old_web_state" "$old_challenge_cfg" "$old_dropin" "$old_web_dropin" \
    "$old_challenge_state" \
    /etc/systemd/system/antiddos.service /etc/systemd/system/antiddos-web.service \
    /etc/systemd/system/antiddos-challenge.service /etc/systemd/system/antiddos-legacy.service; do
    if [[ -e "$legacy_path" || -L "$legacy_path" ]]; then
        if [[ ! -L "$legacy_path" || ! $(readlink -- "$legacy_path") =~ ^/.*logban ]]; then
            legacy_install=1
            break
        fi
    fi
done
if [[ -d "$new_web_dropin" ]]; then
    for override in "$new_web_dropin"/*.conf; do
        [[ -f "$override" ]] || continue
        if grep -qE 'ANTIDDOS_WEB_|/usr/local/bin/antiddos|/var/lib/antiddos(/|$)|/var/lib/antiddos-web|/etc/antiddos|/run/antiddos' "$override"; then
            legacy_install=1
            break
        fi
    done
fi
if (( ! legacy_install )); then
    say 'no legacy antiddos installation found; nothing to migrate'
    if [[ ! -d "$new_web_env" || -L "$new_web_env" ]]; then
        exit 0
    fi
    say 'found a web environment directory left by an interrupted migration; repairing it'
fi

# systemd ignores an EnvironmentFile path that is a directory. Preserve such
# paths before installing the regular LogBan environment file, keeping the
# failed/legacy contents available for manual recovery.
for environment_path in "$old_web_env" "$new_web_env"; do
    if [[ -d "$environment_path" && ! -L "$environment_path" ]]; then
        mv -- "$environment_path" "${environment_path}.legacy-${stamp}"
        say "moved web environment directory ${environment_path} to ${environment_path}.legacy-${stamp}"
    fi
done

# Check ACL migration prerequisites before stopping any service. This keeps a
# standalone invocation from taking down the daemon and then discovering that
# it cannot preserve custom log permissions.
if [[ -f "$old_cfg/config.json" ]] && id -u antiddos >/dev/null 2>&1; then
    command -v python3 >/dev/null 2>&1 || fail "python3 is required to migrate legacy log ACLs"
    command -v getfacl >/dev/null 2>&1 || fail "getfacl is required to migrate legacy log ACLs"
    command -v setfacl >/dev/null 2>&1 || fail "setfacl is required to migrate legacy log ACLs"
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop logban-web.service logban-challenge.service logban.service \
        antiddos-web.service antiddos-challenge.service antiddos-legacy.service antiddos.service 2>/dev/null || true
    # A failed stop is harmless when all units are absent, but never proceed
    # while any old or new writer is still active: copying its SQLite database
    # can leave a live writer behind and corrupt the migration snapshot.
    for old_unit in logban-web.service logban-challenge.service logban.service \
        antiddos-web.service antiddos-challenge.service antiddos-legacy.service antiddos.service; do
        if systemctl is-active --quiet "$old_unit" 2>/dev/null; then
            fail "could not stop active unit ${old_unit}; stopping migration"
        fi
    done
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
add_legacy_groups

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
copy_if_absent "$old_challenge_state" "$new_challenge_state" 0700
copy_if_absent "$old_dropin" "$new_dropin" 0755
copy_if_absent "$old_web_dropin" "$new_web_dropin" 0755

# Environment files are read by the corresponding unprivileged services.
# `install` creates them as root-owned, so restore the service group explicitly.
[[ -f "$new_env" ]] && chown root:logban "$new_env"
[[ -f "$new_web_env" ]] && chown root:logban-web "$new_web_env"

for env_file in "$new_env" "$new_web_env"; do
    [[ -f "$env_file" ]] || continue
    if grep -q 'ANTIDDOS_' "$env_file"; then
        cp -a -- "$env_file" "${env_file}.legacy-${stamp}"
        sed -i 's/ANTIDDOS_/LOGBAN_/g' "$env_file"
        say "renamed legacy environment keys in ${env_file}; backup is ${env_file}.legacy-${stamp}"
    fi
done

# Drop-ins can override the listener or run the web process with legacy paths.
# Rewrite those references and retain a per-file backup for rollback.
if [[ -d "$new_web_dropin" ]]; then
    for override in "$new_web_dropin"/*.conf; do
        [[ -f "$override" ]] || continue
        if grep -qE 'ANTIDDOS_WEB_|/usr/local/bin/antiddos|/var/lib/antiddos(/|$)|/var/lib/antiddos-web|/etc/antiddos|/run/antiddos' "$override"; then
            cp -a -- "$override" "${override}.legacy-${stamp}"
            sed -i \
                -e 's/ANTIDDOS_WEB_/LOGBAN_WEB_/g' \
                -e 's#/usr/local/bin/antiddos#/usr/local/bin/logban#g' \
                -e 's#/var/lib/antiddos-web#/var/lib/logban-web#g' \
                -e 's#/var/lib/antiddos/#/var/lib/logban/#g' \
                -e 's#/var/lib/antiddos\([[:space:]]\|$\)#/var/lib/logban\1#g' \
                -e 's#/etc/antiddos#/etc/logban#g' \
                -e 's#/run/antiddos-soft-feed/#/run/logban-soft-feed/#g' \
                -e 's#/run/antiddos-challenge-check/#/run/logban-challenge-check/#g' \
                -e 's#/run/antiddos-challenge-admin/#/run/logban-challenge-admin/#g' \
                -e 's#/run/antiddos/#/run/logban/#g' \
                "$override"
            say "renamed legacy web unit references in ${override}; backup is ${override}.legacy-${stamp}"
        fi
    done
fi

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
[[ -e "$new_challenge_state" ]] && chown -R logban-challenge:logban-check "$new_challenge_state"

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
link_legacy_path "$old_challenge_state" "$new_challenge_state"
link_legacy_path "$old_dropin" "$new_dropin"
link_legacy_path "$old_web_dropin" "$new_web_dropin"

migrate_log_acls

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
