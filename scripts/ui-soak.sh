#!/usr/bin/env bash
set -Eeuo pipefail

# Populate the existing development dashboard without changing its configuration.
# The script appends synthetic records to configured log sources and only asks
# the daemon to unblock the documentation IPs that it generated.

duration_seconds=${1:-600}
requests_per_second=${2:-2}
config_file=/etc/logban/config.json
binary=/usr/local/bin/logban

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail 'run through sudo'
[[ $duration_seconds =~ ^[0-9]+$ ]] && ((duration_seconds > 0 )) || fail 'duration must be a positive number of seconds'
[[ $requests_per_second =~ ^[0-9]+$ ]] && ((requests_per_second > 0 && requests_per_second <= 10000)) || fail 'requests per second must be between 1 and 10000'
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

load_ip=198.18.251.250
test_ips=($load_ip)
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

exec 3>>"$source_path"
access_line() {
  local ip=$1 path=$2 stamp=$3
  printf '%s - - [%s] "GET %s HTTP/1.1" 200 512 "-" "logban-ui-soak/1.0"\n' "$ip" "$stamp" "$path" >&3
}
security_lines() {
  local stamp=$1 tick=$2
  [[ -z $ssh_path ]] || {
    printf '%s logban-ui-soak sshd[1]: Failed password for root from 198.18.252.10 port 42022 ssh2\n' "$stamp" >>"$ssh_path"
    printf '%s logban-ui-soak sshd[1]: Failed password for invalid user admin from 198.18.252.11 port 42023 ssh2\n' "$stamp" >>"$ssh_path"
  }
  [[ -z $netfilter_path ]] || for port in 22 80 443 8080; do
    printf '%s logban-ui-soak kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.18.252.20 DST=192.0.2.10 PROTO=TCP SPT=42%02d DPT=%s\n' "$stamp" "$((tick % 90 + 10))" "$port" >>"$netfilter_path"
  done
}

printf 'UI soak: %ss; target=%s HTTP log lines/s; source=%s (%s); firewall threshold=%s.\n' "$duration_seconds" "$requests_per_second" "$source_id" "$source_path" "$threshold"
printf 'Load records are appended in one-second batches from reserved test IP %s. Reload the UI, select «Сейчас», and watch traffic, detections and blocks. Stop with Ctrl+C.\n' "$load_ip"

end=$((SECONDS + duration_seconds))
tick=0
burst_every=30
while ((SECONDS < end)); do
  tick=$((tick + 1))
  now_access=$(date '+%d/%b/%Y:%H:%M:%S %z')
  # Normal traffic keeps the traffic charts moving even between attack bursts.
  access_line "198.18.251.$((tick % 200 + 1))" '/__logban-ui-soak/normal' "$now_access"
  access_line "198.18.251.$(((tick + 37) % 200 + 1))" '/__logban-ui-soak/normal' "$now_access"
  for ((request = 0; request < requests_per_second; request++)); do
    access_line "$load_ip" '/__logban-ui-soak/load' "$now_access"
  done
  security_lines "$(date '+%b %e %H:%M:%S')" "$tick"
  if ((tick % burst_every == 1)); then
    ip="198.18.250.$(((tick / burst_every) % 200 + 1))"
    test_ips+=("$ip")
    # One extra event covers rules whose comparison is strictly greater than
    # the configured threshold; all records share the same second.
    for _ in $(seq 1 $((threshold + 1))); do access_line "$ip" '/__logban-ui-soak/burst' "$now_access"; done
    printf '%s burst ip=%s requests=%s\n' "$(date --iso-8601=seconds)" "$ip" "$((threshold + 1))"
  fi
  sleep 1
done
