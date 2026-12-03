#!/usr/bin/env bash
# compare.sh — run A and B in alternating order (A,B then B,A) and report the
# QPS of every round plus the median, to cancel machine warm-up and drift.
#
# usage: tools/bench/compare.sh <rounds> <seconds> <hit|miss> <binary-A> <binary-B> [options]
#   --config plain|regex   config under tools/bench/configs/ (default: plain)
#   --sockets N            client sockets per run (default: 4)
#   --window N             queries in flight per socket (default: 100)
#   --names N              only for hit: fixed name count (default: 50; miss is always 0)
#   --cpu LIST             pin each kernel with `taskset -c LIST` (default: unpinned)
#   --port N               kixdns UDP/TCP listen port (default: 5400)
#   --upstream-port N      fake upstream UDP port (default: 5305)
#
# Each round starts fresh processes; the QPS is kxload's answered / measured seconds.
# A difference within +/-1% is noise, not a result.
set -u -o pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
bench="$script_dir/bench.sh"
config=plain
sockets=4
window=100
cpu=
port=5400
upstream_port=5305
names=

die() {
  echo "compare: $*" >&2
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

case ${1-} in
  -h | --help) usage; exit 0 ;;
esac
[ $# -ge 5 ] || { usage >&2; exit 2; }
rounds=$1
seconds=$2
mode=$3
bin_a=$4
bin_b=$5
shift 5

case $rounds in '' | *[!0-9]*) die "rounds must be a positive integer, got: $rounds" ;; esac
case $seconds in '' | *[!0-9]*) die "seconds must be a positive integer, got: $seconds" ;; esac
[ "$rounds" -gt 0 ] || die "rounds must be greater than 0"
[ "$seconds" -gt 0 ] || die "seconds must be greater than 0"
case $mode in
  hit) names=50 ;;
  miss) names=0 ;;
  *) die "mode must be hit or miss, got: $mode" ;;
esac
[ -f "$bin_a" ] || die "binary-A not found: $bin_a"
[ -f "$bin_b" ] || die "binary-B not found: $bin_b"

while [ $# -gt 0 ]; do
  case $1 in
    --config) config=${2-}; shift 2 ;;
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

is_uint "$names" || die "--names must be a non-negative integer, got: $names"
case $mode in
  miss) [ "$names" -eq 0 ] || die "miss mode needs --names 0, got: $names" ;;
  hit) [ "$names" -gt 0 ] || die "hit mode needs a positive --names, got: $names" ;;
esac

[ -x "$bench" ] || die "bench.sh not found or not executable: $bench"

work=$(mktemp -d "${TMPDIR:-/tmp}/kixdns-compare.XXXXXX") || die "cannot create a temporary directory"
trap 'rm -rf "$work"' EXIT
: >"$work/a.qps"
: >"$work/b.qps"

bench_args=(--config "$config" --seconds "$seconds" --sockets "$sockets" --window "$window" --names "$names" --port "$port" --upstream-port "$upstream_port")
[ -n "$cpu" ] && bench_args+=(--cpu "$cpu")

echo "compare: config=$config mode=$mode names=$names rounds=$rounds seconds=$seconds sockets=$sockets window=$window cpu=${cpu:-none}"

run_one() { # label binary outfile round order
  label=$1
  binary=$2
  outfile=$3
  round=$4
  order=$5
  printf 'compare: round %d (%s) %s ...\n' "$round" "$order" "$label" >&2
  if ! out=$("$bench" "$binary" "${bench_args[@]}"); then
    echo "compare: $label failed in round $round:" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  qps=$(printf '%s\n' "$out" | sed -n 's/.*qps=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
  [ -n "$qps" ] || {
    echo "compare: could not parse qps from $label in round $round:" >&2
    printf '%s\n' "$out" >&2
    exit 1
  }
  printf '%s\n' "$qps" >>"$outfile"
  printf 'compare: round %d (%s) %s qps=%s\n' "$round" "$order" "$label" "$qps" >&2
}

round=1
while [ "$round" -le "$rounds" ]; do
  if [ $((round % 2)) -eq 1 ]; then
    order="A,B"
    run_one A "$bin_a" "$work/a.qps" "$round" "$order"
    run_one B "$bin_b" "$work/b.qps" "$round" "$order"
  else
    order="B,A"
    run_one B "$bin_b" "$work/b.qps" "$round" "$order"
    run_one A "$bin_a" "$work/a.qps" "$round" "$order"
  fi
  round=$((round + 1))
done

median() { # file
  sort -n "$1" | awk '{ a[NR] = $1 } END { if (NR == 0) exit 1; if (NR % 2) printf "%.0f\n", a[(NR + 1) / 2]; else printf "%.0f\n", (a[NR / 2] + a[NR / 2 + 1]) / 2 }'
}

median_a=$(median "$work/a.qps") || die "cannot compute the median for A"
median_b=$(median "$work/b.qps") || die "cannot compute the median for B"
vals_a=$(awk '{ printf "%s%s", sep, $1; sep = "," }' "$work/a.qps")
vals_b=$(awk '{ printf "%s%s", sep, $1; sep = "," }' "$work/b.qps")

echo
printf '%-6s %-6s %10s %10s\n' round order A_qps B_qps
round=1
while [ "$round" -le "$rounds" ]; do
  a=$(sed -n "${round}p" "$work/a.qps")
  b=$(sed -n "${round}p" "$work/b.qps")
  if [ $((round % 2)) -eq 1 ]; then order="A,B"; else order="B,A"; fi
  printf '%-6d %-6s %10s %10s\n' "$round" "$order" "$a" "$b"
  round=$((round + 1))
done

printf 'A: %s median=%s qps (rounds: %s)\n' "$bin_a" "$median_a" "$vals_a"
printf 'B: %s median=%s qps (rounds: %s)\n' "$bin_b" "$median_b" "$vals_b"
delta=$(awk -v a="$median_a" -v b="$median_b" 'BEGIN { if (a <= 0) { print "n/a"; exit } d = (b - a) * 100 / a; printf "%+.1f%%", d; if (d >= -1 && d <= 1) printf " (within +/-1%% noise)" }')
printf 'delta (B vs A, median): %s\n' "$delta"
