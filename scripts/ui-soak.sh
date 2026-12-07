#!/usr/bin/env bash
set -Eeuo pipefail

# Populate the existing development dashboard without changing its configuration.
# The script appends synthetic records to configured log sources and only asks
# the daemon to unblock the documentation IPs that it generated.

duration_seconds=${1:-600}
config_file=/etc/antiddos/config.json
binary=/usr/local/bin/antiddos

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail 'run through sudo'
[[ $duration_seconds =~ ^[0-9]+$ ]] && ((duration_seconds > 0 )) || fail 'duration must be a positive number of seconds'
command -v jq >/dev/null || fail 'jq is required'
[[ -r $config_file ]] || fail "cannot read $config_file"
[[ -x $binary ]] || fail "binary not found: $binary"

# Use the real enabled firewall rule instead of changing block_mode or rules.
rule=$(jq -r '
  [. as $config | .engine.rules[]
   | select(.enabled != false)
   | select(.group_by == "ip")
   | select(.action == "iptables" or .action == "nftables")
   | select(($config.log_sources[.log_source].format // "") == "nginx_combined" or ($config.log_sources[.log_source].format // "") == "nginx_custom")
   | @base64] | first // empty
' "$config_file")
[[ -n $rule ]] || fail 'no enabled iptables/nftables rule with group_by=ip using an Nginx access log'
decode_rule() { printf '%s' "$rule" | base64 -d; }
source_id=$(decode_rule | jq -r '.log_source')
threshold=$(decode_rule | jq -r '.threshold')
source_path=$(jq -r --arg id "$source_id" '.log_sources[$id].path // empty' "$config_file")
source_format=$(jq -r --arg id "$source_id" '.log_sources[$id].format // empty' "$config_file")
[[ $source_format == nginx_combined || $source_format == nginx_custom ]] || fail "firewall rule source $source_id is not an Nginx access log"
[[ -n $source_path && -w $source_path ]] || fail "cannot append to source $source_id: $source_path"
[[ $threshold =~ ^[0-9]+$ ]] && ((threshold > 0)) || fail "invalid threshold on rule for $source_id"

ssh_path=$(jq -r '.log_sources.ssh_auth.path // empty' "$config_file")
netfilter_path=$(jq -r '.log_sources.netfilter.path // empty' "$config_file")
[[ -z $ssh_path || -w $ssh_path ]] || fail "cannot append to ssh_auth: $ssh_path"
[[ -z $netfilter_path || -w $netfilter_path ]] || fail "cannot append to netfilter: $netfilter_path"

test_ips=()
cleanup() {
  local ip
  trap - EXIT INT TERM
  for ip in "${test_ips[@]:-}"; do
    "$binary" unblock "$ip" >/dev/null 2>&1 || true
  done
  printf 'UI soak finished; removed %d test block(s).\n' "${#test_ips[@]}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

access_line() {
  local ip=$1 path=$2 stamp
  stamp=$(date '+%d/%b/%Y:%H:%M:%S %z')
  printf '%s - - [%s] "GET %s HTTP/1.1" 200 512 "-" "antiddos-ui-soak/1.0"\n' "$ip" "$stamp" "$path" >>"$source_path"
}
security_lines() {
  local stamp=$1 tick=$2
  [[ -z $ssh_path ]] || {
    printf '%s antiddos-ui-soak sshd[1]: Failed password for root from 198.18.252.10 port 42022 ssh2\n' "$stamp" >>"$ssh_path"
    printf '%s antiddos-ui-soak sshd[1]: Failed password for invalid user admin from 198.18.252.11 port 42023 ssh2\n' "$stamp" >>"$ssh_path"
  }
  [[ -z $netfilter_path ]] || for port in 22 80 443 8080; do
    printf '%s antiddos-ui-soak kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.18.252.20 DST=192.0.2.10 PROTO=TCP SPT=42%02d DPT=%s\n' "$stamp" "$((tick % 90 + 10))" "$port" >>"$netfilter_path"
  done
}

printf 'UI soak: %ss; HTTP source=%s (%s); firewall threshold=%s.\n' "$duration_seconds" "$source_id" "$source_path" "$threshold"
printf 'Reload the UI, select «Сейчас», and watch traffic, detections and blocks. Stop with Ctrl+C.\n'

end=$((SECONDS + duration_seconds))
tick=0
burst_every=30
while ((SECONDS < end)); do
  tick=$((tick + 1))
  # Normal traffic keeps the traffic charts moving even between attack bursts.
  access_line "198.18.251.$((tick % 200 + 1))" '/__antiddos-ui-soak/normal'
  access_line "198.18.251.$(((tick + 37) % 200 + 1))" '/__antiddos-ui-soak/normal'
  security_lines "$(date '+%b %e %H:%M:%S')" "$tick"
  if ((tick % burst_every == 1)); then
    ip="198.18.250.$(((tick / burst_every) % 200 + 1))"
    test_ips+=("$ip")
    # One extra event covers rules whose comparison is strictly greater than
    # the configured threshold; all records share the same second.
    for _ in $(seq 1 $((threshold + 1))); do access_line "$ip" '/__antiddos-ui-soak/burst'; done
    printf '%s burst ip=%s requests=%s\n' "$(date --iso-8601=seconds)" "$ip" "$((threshold + 1))"
  fi
  sleep 1
done
