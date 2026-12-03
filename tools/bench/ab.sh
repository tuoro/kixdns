#!/bin/sh
# ab.sh — loopback A/B for kixdns binaries: closed-loop UDP load, the program
# order rotated one place every round, one fake upstream for the whole run.
# POSIX sh, so busybox ash on OpenWrt runs it as is.
#
# usage: ab.sh <kxload> <config> <rounds> <seconds> <sockets> <window> <names> <program>...
#   kxload    path to the kxload binary (no artifact directory is guessed)
#   config    config JSON listening on 127.0.0.1:5400, upstream 127.0.0.1:5305
#   rounds    rounds; the first program moves to the end before the next round
#   seconds   measured load seconds per program per round
#   sockets   client sockets (= threads)
#   window    queries in flight per socket
#   names     0 = all misses; 1..50 = hits once warm
#   program   one or more kixdns binaries; one is a solo run, several an A/B
#
# KERNEL_CPU / LOAD_CPU / UPSTREAM_CPU pin the kernel, the load generator and
# the fake upstream with `taskset -c <value>`; unset means unpinned. With any of
# them set, a missing taskset is an error. Every round restarts the kernel.
# Prints one line per run and one summary line per program. Exit code 2 means the
# arguments are missing or not positive integers.
set -u

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }
die() { echo "ab: $*" >&2; exit 1; }
bad() { echo "ab: $*" >&2; usage >&2; exit 2; }
is_uint() { case ${1-} in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }

[ $# -ge 8 ] || { usage >&2; exit 2; }
kxload=$1 config=$2 rounds=$3 seconds=$4 sockets=$5 window=$6 names=$7
shift 7
programs=$#
if ! is_uint "$rounds" || [ "$rounds" -eq 0 ]; then bad "rounds must be a positive integer, got: $rounds"; fi
if ! is_uint "$seconds" || [ "$seconds" -eq 0 ]; then bad "seconds must be a positive integer, got: $seconds"; fi
if ! is_uint "$sockets" || [ "$sockets" -eq 0 ]; then bad "sockets must be a positive integer, got: $sockets"; fi
if ! is_uint "$window" || [ "$window" -eq 0 ]; then bad "window must be a positive integer, got: $window"; fi
if ! is_uint "$names"; then bad "names must be a non-negative integer, got: $names"; fi
[ -f "$kxload" ] && [ -x "$kxload" ] || die "kxload is missing or not executable: $kxload"
[ -f "$config" ] && [ -r "$config" ] || die "config is missing or not readable: $config"
for prog in "$@"; do
  [ -f "$prog" ] && [ -x "$prog" ] || die "program is missing or not executable: $prog"
done
if [ -n "${KERNEL_CPU-}${LOAD_CPU-}${UPSTREAM_CPU-}" ] && ! command -v taskset >/dev/null 2>&1; then
  die "KERNEL_CPU/LOAD_CPU/UPSTREAM_CPU need taskset, which is not installed"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/kixdns-ab.XXXXXX") || die "cannot create a temporary directory"
kernel_pid=
upstream_pid=
stop() { # pid
  [ -n "${1-}" ] || return 0
  kill "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}
cleanup() {
  stop "${kernel_pid-}"
  stop "${upstream_pid-}"
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

digest() { # file
  if command -v md5sum >/dev/null 2>&1; then md5sum "$1" | awk '{ print $1 }'
  elif command -v md5 >/dev/null 2>&1; then md5 -q "$1"
  else return 1
  fi
}
command -v md5sum >/dev/null 2>&1 || command -v md5 >/dev/null 2>&1 || die "need md5sum or md5 to compare the programs"
: >"$work/order"
: >"$work/md5"
i=0
for prog in "$@"; do
  i=$((i + 1))
  printf '%s\n' "$prog" >"$work/prog.$i"
  printf '%s\n' "$i" >>"$work/order"
  d=$(digest "$prog") || die "cannot hash $prog"
  echo "ab: program $i: $prog md5=$d"
  printf '%s %s\n' "$d" "$prog" >>"$work/md5"
done
dup=$(awk '{ print $1 }' "$work/md5" | sort | uniq -d)
[ -z "$dup" ] || die "two of the programs are the same file content (md5 $dup); A/B cannot compare a binary with itself"

linux=0
if [ -r /proc/self/stat ]; then
  linux=1
  rmem=$(cat /proc/sys/net/core/rmem_max 2>/dev/null)
  case $rmem in
    '' | *[!0-9]*) ;;
    *) [ "$rmem" -ge 4194304 ] || echo "ab: warning: net.core.rmem_max=$rmem < 4194304: small socket buffers drop packets; run: sysctl -w net.core.rmem_max=4194304" >&2 ;;
  esac
fi
tck=$(getconf CLK_TCK 2>/dev/null) || tck=100
case $tck in '' | *[!0-9]*) tck=100 ;; esac

kernel_addr=127.0.0.1:5400
upstream_addr=127.0.0.1:5305

start_kernel() { # program log
  if [ -n "${KERNEL_CPU-}" ]; then
    taskset -c "$KERNEL_CPU" "$1" run -c "$config" >"$2" 2>&1 &
  else
    "$1" run -c "$config" >"$2" 2>&1 &
  fi
  kernel_pid=$!
}
load() { # seconds
  if [ -n "${LOAD_CPU-}" ]; then
    taskset -c "$LOAD_CPU" "$kxload" "$kernel_addr" "$1" "$sockets" "$window" "$names"
  else
    "$kxload" "$kernel_addr" "$1" "$sockets" "$window" "$names"
  fi
}
ticks() { # pid: utime+stime
  [ -r "/proc/$1/stat" ] || return 1
  sed 's/^[^)]*) //' "/proc/$1/stat" | awk '{ print $12 + $13 }'
}
field() { # name output
  printf '%s\n' "$2" | sed -n "s/.*$1=\([0-9][0-9]*\).*/\1/p"
}
median() { # file format
  if [ -s "$1" ]; then
    sort -n "$1" | awk -v fmt="$2" '{ v[NR] = $1 } END { n = NR; if (n % 2) m = v[(n + 1) / 2]; else m = (v[n / 2] + v[n / 2 + 1]) / 2; printf fmt "\n", m }'
  else
    echo -
  fi
}

run_one() { # round index program
  r=$1 i=$2 prog=$3
  log=$work/kernel.log
  start_kernel "$prog" "$log"
  sleep 1
  if ! kill -0 "$kernel_pid" 2>/dev/null; then
    echo "ab: kernel exited during startup: $prog" >&2
    tail -n 20 "$log" >&2
    exit 1
  fi
  if [ "$names" -ne 0 ]; then
    load 1 >/dev/null 2>&1 || die "warmup load failed for $prog"
    if ! kill -0 "$kernel_pid" 2>/dev/null; then
      echo "ab: kernel exited during the warmup: $prog" >&2
      tail -n 20 "$log" >&2
      exit 1
    fi
  fi
  base=$(ticks "$kernel_pid") || base=
  out=$(load "$seconds") || die "kxload failed for $prog"
  after=$(ticks "$kernel_pid") || after=
  stop "$kernel_pid"
  kernel_pid=
  answered=$(field answered "$out")
  qps=$(field qps "$out")
  failed=$(field failed "$out")
  timed=$(field timed_out "$out")
  p99=$(field p99 "$out")
  if [ -z "$qps" ] || [ -z "$answered" ] || [ "$answered" -eq 0 ]; then
    echo "ab: no answers from $prog (kxload: $out)" >&2
    echo "--- kernel log ---" >&2
    tail -n 20 "$log" >&2
    echo "--- upstream log ---" >&2
    tail -n 5 "$work/upstream.log" >&2
    exit 1
  fi
  cpu=- kern=-
  if [ "$linux" = 1 ] && [ -n "$base" ] && [ -n "$after" ]; then
    d=$((after - base))
    cpu=$(awk -v d="$d" -v t="$tck" -v n="$answered" 'BEGIN { printf "%.1f", d * 1000000 / (t * n) }')
    kern=$(awk -v d="$d" -v t="$tck" -v s="$seconds" 'BEGIN { printf "%.1f", d * 100 / (t * s) }')
  fi
  cpu_show=$cpu kern_show=$kern
  [ "$cpu" = - ] || cpu_show="${cpu}us"
  [ "$kern" = - ] || kern_show="${kern}%"
  printf 'ab: round %s/%s program %s/%s cpu/query=%s kernel=%s | %s\n' "$r" "$rounds" "$i" "$programs" "$cpu_show" "$kern_show" "$out"
  printf '%s\n' "$qps" >>"$work/qps.$i"
  printf '%s\n' "$p99" >>"$work/p99.$i"
  printf '%s\n' "$failed" >>"$work/failed.$i"
  printf '%s\n' "$timed" >>"$work/timed.$i"
  [ "$cpu" = - ] || printf '%s\n' "$cpu" >>"$work/cpu.$i"
}

printf 'ab: config=%s rounds=%s seconds=%s sockets=%s window=%s names=%s programs=%s pin(kernel/load/upstream)=%s/%s/%s\n' \
  "$config" "$rounds" "$seconds" "$sockets" "$window" "$names" "$programs" \
  "${KERNEL_CPU:-none}" "${LOAD_CPU:-none}" "${UPSTREAM_CPU:-none}"
if [ -n "${UPSTREAM_CPU-}" ]; then
  taskset -c "$UPSTREAM_CPU" "$kxload" serve "$upstream_addr" >"$work/upstream.log" 2>&1 &
else
  "$kxload" serve "$upstream_addr" >"$work/upstream.log" 2>&1 &
fi
upstream_pid=$!

round=1
while [ "$round" -le "$rounds" ]; do
  while IFS= read -r idx <&3; do
    prog=$(cat "$work/prog.$idx")
    run_one "$round" "$idx" "$prog"
  done 3<"$work/order"
  first=$(sed -n 1p "$work/order")
  { sed -n '2,$p' "$work/order"; printf '%s\n' "$first"; } >"$work/order.new"
  mv "$work/order.new" "$work/order"
  round=$((round + 1))
done

echo
first_med=
i=1
while [ "$i" -le "$programs" ]; do
  prog=$(cat "$work/prog.$i")
  med=$(median "$work/qps.$i" '%.0f')
  [ -n "$first_med" ] || first_med=$med
  rel=$(awk -v m="$med" -v f="$first_med" 'BEGIN { if (f <= 0) printf "n/a"; else printf "%+.1f%%", (m - f) * 100 / f }')
  cpu_med=$(median "$work/cpu.$i" '%.1f')
  if [ "$cpu_med" = - ]; then cpu_show=-; else cpu_show="${cpu_med}us"; fi
  p99_med=$(median "$work/p99.$i" '%.0f')
  if [ "$p99_med" = - ]; then p99_show=-; else p99_show="${p99_med}us"; fi
  failed_total=$(awk '{ s += $1 } END { print s + 0 }' "$work/failed.$i")
  timed_total=$(awk '{ s += $1 } END { print s + 0 }' "$work/timed.$i")
  mark=
  if [ "$failed_total" -ne 0 ] || [ "$timed_total" -ne 0 ]; then mark=' !! failed/timed_out not zero: see README, fix the drops first'; fi
  printf 'ab: summary program %s: %s qps_median=%s rel=%s cpu/query_median=%s p99_median=%s failed_total=%s timed_out_total=%s%s\n' \
    "$i" "$prog" "$med" "$rel" "$cpu_show" "$p99_show" "$failed_total" "$timed_total" "$mark"
  i=$((i + 1))
done
