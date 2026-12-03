#!/usr/bin/env bash
# profile.sh — run kixdns under closed-loop misses and sample its stacks with perf (Linux).
#
# usage: tools/bench/profile.sh <kixdns-binary> [--config plain|regex] [--seconds 12] [--cpu N]
#   --config plain|regex   config under tools/bench/configs/ (default: plain)
#   --seconds N            load and sampling seconds (default: 12)
#   --cpu N                pin kixdns to one CPU with taskset (default: unpinned)
#
# The report (top of `perf report --stdio`) is written under $TMPDIR and its path
# is printed at the end. perf needs permission to sample another process: see
# /proc/sys/kernel/perf_event_paranoid (<= 1, CAP_PERFMON, or root).
# The load is all misses (names=0), the hit path is profiled by editing the
# kxload call below only if you know you need it.
set -u -o pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
kxload="$script_dir/kxload/target/release/kxload"
config=plain
seconds=12
cpu=

die() {
  echo "profile: $*" >&2
  exit 1
}

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

is_uint() {
  case ${1-} in
    '' | *[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

[ $# -ge 1 ] || { usage >&2; exit 2; }
case $1 in
  -h | --help) usage; exit 0 ;;
  -*) die "first argument must be the kixdns binary; see --help" ;;
esac
bin=$1
shift

while [ $# -gt 0 ]; do
  case $1 in
    --config) config=${2-}; shift 2 ;;
    --seconds) seconds=${2-}; shift 2 ;;
    --cpu) cpu=${2-}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

case $config in
  plain | regex) ;;
  *) die "--config must be plain or regex, got: $config" ;;
esac
is_uint "$seconds" || die "--seconds must be a non-negative integer, got: $seconds"
[ "$seconds" -gt 0 ] || die "--seconds must be greater than 0"
[ -f "$bin" ] && [ -x "$bin" ] || die "kixdns binary is missing or not executable: $bin"
bin_dir=$(cd "$(dirname "$bin")" && pwd) || die "cannot resolve the binary's directory"
bin="$bin_dir/$(basename "$bin")"
config_file="$script_dir/configs/$config.json"
[ -f "$config_file" ] || die "config not found: $config_file"

case $(uname -s) in
  Linux) ;;
  Darwin)
    sample_secs=$((seconds - 2))
    [ "$sample_secs" -gt 0 ] || sample_secs=1
    cat >&2 <<EOF
profile: perf is Linux-only; on macOS use sample(1) as the equivalent. For example:

  # fake upstream
  $kxload serve 127.0.0.1:5305 &
  # kernel under test
  $bin run -c $config_file &
  # closed-loop load, then sample the kernel pid
  $kxload 127.0.0.1:5400 $seconds 4 100 0 &
  sample <kixdns-pid> $sample_secs 1 -file perf-$config.txt
  # kill the kernel and the fake upstream afterwards
EOF
    exit 0
    ;;
  *) die "unsupported platform $(uname -s); this script needs Linux perf" ;;
esac

command -v perf >/dev/null 2>&1 || die "perf not found; install linux-perf/linux-tools for this kernel, or build the binary elsewhere"
[ -x "$kxload" ] || die "kxload not built; run: cargo build --release --manifest-path $script_dir/kxload/Cargo.toml"

paranoid=
[ -r /proc/sys/kernel/perf_event_paranoid ] && paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)
case $paranoid in
  '' | *[!0-9]*) ;;
  *)
    if [ "$paranoid" -gt 1 ]; then
      echo "profile: warning: kernel.perf_event_paranoid=$paranoid; perf record -p may fail without root/CAP_PERFMON (try: sudo sysctl -w kernel.perf_event_paranoid=1)" >&2
    fi
    ;;
esac

port_busy() { # proto port
  command -v lsof >/dev/null 2>&1 || return 1
  case $1 in
    udp) proto=UDP ;;
    tcp) proto=TCP ;;
    *) return 1 ;;
  esac
  lsof -nP -i"$proto:$2" >/dev/null 2>&1
}

pid_alive() {
  [ -n "${1-}" ] || return 1
  kill -0 "$1" 2>/dev/null
}

show_log() {
  echo "--- $1 (last 20 lines) ---" >&2
  tail -n 20 "$2" >&2 2>/dev/null || true
  echo '---' >&2
}

stop_pid() {
  [ -n "${1-}" ] || return 0
  # kixdns and kxload both exit on SIGTERM; wait reaps them and keeps no zombie.
  kill "$1" 2>/dev/null || return 0
  wait "$1" 2>/dev/null || true
}

work=
kernel_pid=
upstream_pid=
load_pid=
perf_pid=
cleanup() {
  stop_pid "${load_pid-}"
  stop_pid "${perf_pid-}"
  stop_pid "${kernel_pid-}"
  stop_pid "${upstream_pid-}"
  [ -n "${work-}" ] && rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

port_busy udp 5305 && die "upstream port 127.0.0.1:5305/udp is already in use"
port_busy udp 5400 && die "kixdns port 127.0.0.1:5400/udp is already in use"
port_busy tcp 5400 && die "kixdns port 127.0.0.1:5400/tcp is already in use"

tmpdir=${TMPDIR:-/tmp}
tmpdir=${tmpdir%/}
work=$(mktemp -d "$tmpdir/kixdns-profile.XXXXXX") || die "cannot create a temporary directory"
report="$tmpdir/kixdns-perf-$config-$(date +%Y%m%d-%H%M%S).txt"

"$kxload" serve 127.0.0.1:5305 >"$work/upstream.log" 2>&1 &
upstream_pid=$!
sleep 0.2
pid_alive "$upstream_pid" || {
  show_log "kxload serve" "$work/upstream.log"
  die "kxload serve failed to bind 127.0.0.1:5305/udp (port in use?)"
}

if [ -n "$cpu" ]; then
  if command -v taskset >/dev/null 2>&1; then
    taskset -c "$cpu" "$bin" run -c "$config_file" >"$work/kixdns.log" 2>&1 &
  else
    echo "profile: warning: taskset not found; ignoring --cpu $cpu" >&2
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
    lsof -nP -iUDP:5400 >/dev/null 2>&1 && break
    sleep 0.1
    tries=$((tries + 1))
  done
  if [ "$tries" -ge 50 ] || ! pid_alive "$kernel_pid"; then
    show_log "kixdns" "$work/kixdns.log"
    die "kixdns did not start listening on 127.0.0.1:5400/udp (port in use? bad config?)"
  fi
else
  sleep 1
  pid_alive "$kernel_pid" || {
    show_log "kixdns" "$work/kixdns.log"
    die "kixdns exited during startup"
  }
fi

echo "profile: sampling pid $kernel_pid for ${seconds}s (config=$config cpu=${cpu:-none})" >&2
perf record -g -p "$kernel_pid" -o "$work/perf.data" -- sleep "$seconds" >"$work/perf.log" 2>&1 &
perf_pid=$!
sleep 0.3
pid_alive "$perf_pid" || {
  show_log "perf record" "$work/perf.log"
  die "perf record exited at once; if it is a permission error, lower kernel.perf_event_paranoid or use root/CAP_PERFMON"
}

"$kxload" 127.0.0.1:5400 "$seconds" 4 100 0 >"$work/load.log" 2>&1 &
load_pid=$!

wait "$perf_pid"
perf_rc=$?
perf_pid=
wait "$load_pid" 2>/dev/null || true
load_pid=
if [ "$perf_rc" -ne 0 ]; then
  show_log "perf record" "$work/perf.log"
  die "perf record failed; if it is a permission error, lower kernel.perf_event_paranoid or use root/CAP_PERFMON"
fi

if ! perf report --stdio --no-children -i "$work/perf.data" >"$report" 2>"$work/report.err"; then
  show_log "perf report" "$work/report.err"
  die "perf report failed"
fi

echo "profile: report written to $report"
head -n 30 "$report"
