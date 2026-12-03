#!/usr/bin/env bash
# bench.sh — start the fake upstream and the kixdns binary under test, drive a
# closed-loop UDP load, then print a title line and the kxload result.
#
# usage: tools/bench/bench.sh <kixdns-binary> [options]
#   --config plain|regex   config under tools/bench/configs/ (default: plain)
#   --seconds N            measured load seconds (default: 10)
#   --sockets N            client sockets (= threads) (default: 4)
#   --window N             queries in flight per socket (default: 100)
#   --names N              0 = every query a new name (all misses);
#                          N = cycle N fixed names (hits once warm) (default: 0)
#   --cpu LIST             pin kixdns with `taskset -c LIST` (default: unpinned)
#   --port N               kixdns UDP/TCP listen port (default: 5400)
#   --upstream-port N      fake upstream UDP port (default: 5305)
#
# Ports already in use are a hard error. Every child process is killed on exit.
# The kxload result line is: answered=... qps=... failed=... timed_out=... p50=...us p99=...us
set -u -o pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
kxload="$script_dir/kxload/target/release/kxload"
config_name=plain
seconds=10
sockets=4
window=100
names=0
cpu=
port=5400
upstream_port=5305

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

die() {
  echo "bench: $*" >&2
  exit 1
}

is_uint() {
  case ${1-} in
    '' | *[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

port_busy() { # proto port
  command -v lsof >/dev/null 2>&1 || return 1
  case $1 in
    udp) proto=UDP ;;
    tcp) proto=TCP ;;
    *) return 1 ;;
  esac
  lsof -nP -i"$proto:$2" >/dev/null 2>&1
}

pid_alive() { # pid
  [ -n "${1-}" ] || return 1
  kill -0 "$1" 2>/dev/null
}

show_log() { # label path
  echo "--- $1 (last 20 lines) ---" >&2
  tail -n 20 "$2" >&2 2>/dev/null || true
  echo '---' >&2
}

stop_pid() { # pid
  [ -n "${1-}" ] || return 0
  # kixdns and kxload both exit on SIGTERM; wait reaps them and keeps no zombie.
  kill "$1" 2>/dev/null || return 0
  wait "$1" 2>/dev/null || true
}

work=
kernel_pid=
upstream_pid=
cleanup() {
  stop_pid "${kernel_pid-}"
  stop_pid "${upstream_pid-}"
  [ -n "${work-}" ] && rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

[ $# -ge 1 ] || { usage >&2; exit 2; }
case $1 in
  -h | --help) usage; exit 0 ;;
  -*) die "first argument must be the kixdns binary; see --help" ;;
esac
bin=$1
shift

while [ $# -gt 0 ]; do
  case $1 in
    --config) config_name=${2-}; shift 2 ;;
    --seconds) seconds=${2-}; shift 2 ;;
    --sockets) sockets=${2-}; shift 2 ;;
    --window) window=${2-}; shift 2 ;;
    --names) names=${2-}; shift 2 ;;
    --cpu) cpu=${2-}; shift 2 ;;
    --port) port=${2-}; shift 2 ;;
    --upstream-port) upstream_port=${2-}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

case $config_name in
  plain | regex) ;;
  *) die "--config must be plain or regex, got: $config_name" ;;
esac
is_uint "$seconds" || die "--seconds must be a non-negative integer, got: $seconds"
is_uint "$sockets" || die "--sockets must be a non-negative integer, got: $sockets"
is_uint "$window" || die "--window must be a non-negative integer, got: $window"
is_uint "$names" || die "--names must be a non-negative integer, got: $names"
[ "$seconds" -gt 0 ] || die "--seconds must be greater than 0"
[ "$sockets" -gt 0 ] || die "--sockets must be greater than 0"
[ "$window" -gt 0 ] || die "--window must be greater than 0"
is_uint "$port" || die "--port must be a port number, got: $port"
is_uint "$upstream_port" || die "--upstream-port must be a port number, got: $upstream_port"
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "--port must be between 1 and 65535, got: $port"
[ "$upstream_port" -ge 1 ] && [ "$upstream_port" -le 65535 ] || die "--upstream-port must be between 1 and 65535, got: $upstream_port"
[ "$port" != "$upstream_port" ] || die "--port and --upstream-port must differ"

[ -f "$bin" ] && [ -x "$bin" ] || die "kixdns binary is missing or not executable: $bin"
bin_dir=$(cd "$(dirname "$bin")" && pwd) || die "cannot resolve the binary's directory"
bin="$bin_dir/$(basename "$bin")"

config_file="$script_dir/configs/$config_name.json"
[ -f "$config_file" ] || die "config not found: $config_file"
[ -x "$kxload" ] || die "kxload not built; run: cargo build --release --manifest-path $script_dir/kxload/Cargo.toml"

port_busy udp "$upstream_port" && die "upstream port 127.0.0.1:$upstream_port/udp is already in use (choose --upstream-port)"
port_busy udp "$port" && die "kixdns port 127.0.0.1:$port/udp is already in use (choose --port)"
port_busy tcp "$port" && die "kixdns port 127.0.0.1:$port/tcp is already in use (choose --port)"

work=$(mktemp -d "${TMPDIR:-/tmp}/kixdns-bench.XXXXXX") || die "cannot create a temporary directory"

if [ "$port" != 5400 ] || [ "$upstream_port" != 5305 ]; then
  sed -e "s/127\.0\.0\.1:5400/127.0.0.1:$port/g" \
    -e "s/127\.0\.0\.1:5305/127.0.0.1:$upstream_port/g" \
    "$config_file" >"$work/config.json" || die "cannot render the config with the requested ports"
  grep -q "127\.0\.0\.1:$port" "$work/config.json" || die "could not rewrite the listen port in $config_file"
  grep -q "127\.0\.0\.1:$upstream_port" "$work/config.json" || die "could not rewrite the upstream port in $config_file"
  config_file="$work/config.json"
fi

"$kxload" serve "127.0.0.1:$upstream_port" >"$work/upstream.log" 2>&1 &
upstream_pid=$!
sleep 0.2
pid_alive "$upstream_pid" || {
  show_log "kxload serve" "$work/upstream.log"
  die "kxload serve failed to bind 127.0.0.1:$upstream_port/udp (port in use?)"
}

if [ -n "$cpu" ]; then
  if command -v taskset >/dev/null 2>&1; then
    taskset -c "$cpu" "$bin" run -c "$config_file" >"$work/kixdns.log" 2>&1 &
  else
    echo "bench: warning: taskset not found; ignoring --cpu $cpu" >&2
    "$bin" run -c "$config_file" >"$work/kixdns.log" 2>&1 &
  fi
else
  "$bin" run -c "$config_file" >"$work/kixdns.log" 2>&1 &
fi
kernel_pid=$!

if command -v lsof >/dev/null 2>&1; then
  tries=0
  while [ "$tries" -lt 50 ]; do
    pid_alive "$kernel_pid" || break
    lsof -nP -iUDP:"$port" >/dev/null 2>&1 && break
    sleep 0.1
    tries=$((tries + 1))
  done
  if [ "$tries" -ge 50 ] || ! pid_alive "$kernel_pid"; then
    show_log "kixdns" "$work/kixdns.log"
    die "kixdns did not start listening on 127.0.0.1:$port/udp (port in use? bad config?)"
  fi
else
  sleep 1
  pid_alive "$kernel_pid" || {
    show_log "kixdns" "$work/kixdns.log"
    die "kixdns exited during startup"
  }
fi

if [ "$names" -ne 0 ]; then
  # A short warm load fills the cache for the fixed names, so the measured run
  # is hits rather than a hit/miss mix.
  "$kxload" "127.0.0.1:$port" 1 "$sockets" "$window" "$names" >/dev/null 2>&1 ||
    die "warmup load failed"
  pid_alive "$kernel_pid" || {
    show_log "kixdns" "$work/kixdns.log"
    die "kixdns exited during the warmup"
  }
fi

if [ "$names" -eq 0 ]; then
  mode="miss"
else
  mode="hit($names names)"
fi
echo "bench: config=$config_name mode=$mode seconds=$seconds sockets=$sockets window=$window cpu=${cpu:-none} listen=127.0.0.1:$port upstream=127.0.0.1:$upstream_port"
echo "bench: binary=$bin"

if ! load_out=$("$kxload" "127.0.0.1:$port" "$seconds" "$sockets" "$window" "$names"); then
  die "kxload failed"
fi
[ -n "$load_out" ] || die "kxload printed nothing"
printf '%s\n' "$load_out"

qps=$(printf '%s\n' "$load_out" | sed -n 's/.*qps=\([0-9][0-9]*\).*/\1/p')
[ -n "$qps" ] || die "could not parse qps from kxload output: $load_out"
if [ "$qps" -eq 0 ]; then
  show_log "kixdns" "$work/kixdns.log"
  die "no queries were answered (qps=0); check the log above"
fi
