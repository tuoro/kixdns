# Running

[简体中文](usage.md) | **English**

## Build and run

The repository uses Rust edition 2024. The project does not declare an MSRV; use a toolchain that supports edition 2024.

~~~bash
cargo build --release

# No subcommand: uses config/pipeline.json and the default listener label
./target/release/kixdns

# Explicit run command
./target/release/kixdns run -c config/pipeline.json
~~~

The default listener addresses are UDP and TCP on 0.0.0.0:5533. The default upstream is 1.1.1.1:53. All paths are passed to the filesystem as written; relative paths are relative to the process working directory.

The release profile sets opt-level = 3, lto = fat, codegen-units = 1, panic = abort, and strip = true.

The main dependencies include tokio, hickory-proto, serde, dashmap, reqwest, tokio-rustls, quinn, maxminddb, notify, clap, and tracing. The exact versions are defined by Cargo.toml and Cargo.lock.

## Command line

~~~text
kixdns [COMMAND]

COMMANDS:
  run              Run the DNS server
  convert-geo-ip   Convert a GeoIP .dat file to MMDB
  help             Print help

OPTIONS:
  -h, --help       Show help
  -V, --version    Show version
~~~

Run options:

~~~text
-c, --config <FILE>             Configuration path (default: config/pipeline.json)
    --listener-label <LABEL>    Listener label used by pipeline selectors (default: default)
    --debug                     Enable debug-level logging
    --udp-workers <NUM>         UDP worker count (0 selects available CPU parallelism)
    --admin-socket <PATH>       Local control socket (Unix socket) for the panel; off when omitted, not an option on Windows
-h, --help                      Show help
~~~

GeoIP conversion options:

~~~text
-i, --input <FILE>              Input V2Ray GeoIP .dat file
-o, --output <FILE>             Output MMDB file
-f, --filter <CODES>            Comma-separated country codes, for example CN,US,JP
~~~

Conversion parses the data file as the runtime reads it: host bits in an address are cleared, a prefix wider than the address is one address, and a country's networks are merged. The input may also be a V2Ray JSON data file (anything not named `.dat` is read as JSON). An MMDB holds one country per address, so only two-letter country codes are converted; tags like PRIVATE or CLOUDFLARE overlap countries' networks and are left out, matched at runtime from the data file geoip_dat_path names. Such a tag in --filter is an error, and so is converting no network at all (none of the filter's countries in the data): no MMDB is written, as one without networks cannot be read.

On Linux and FreeBSD each UDP worker has a socket of its own and the kernel spreads the datagrams over them (SO_REUSEPORT on Linux, SO_REUSEPORT_LB on FreeBSD); the kernels of other systems (macOS, OpenBSD, NetBSD, Windows) do not, only one of several sockets would receive anything, so the workers share one. On Linux and FreeBSD each worker also runs on a thread of its own: the queries it receives, their wait for an upstream and the UDP sockets they go out on all stay on that thread and do not move between cores. On Linux the queries normally go to a single worker: kept together, each waking handles more of them, and a query costs the CPU it does on a single core; when that worker cannot keep up (a thousand queries in a row without emptying its socket) one more worker takes queries, up to all of them, and they drop out again one by one as the load falls. Among the workers taking them the queries are spread one by one at random, those from a single source port as well. On FreeBSD the kernel spreads over all workers by source, so queries from one source port reach one worker, and use one core. With the UDP port taken by another program, starting fails rather than sharing the port with it. This is an implementation detail, not a throughput guarantee.

The UDP sockets ask for 4 MiB send and receive buffers, where queries arriving in bursts wait their turn. Linux does not refuse the size and quietly cuts it to `net.core.rmem_max` and `net.core.wmem_max`, both 212992 by default (about 208 KiB, the receive buffer then holding four hundred odd small queries); when it is cut, one info line in the startup log gives the bytes really granted. Usually nothing needs changing: as measured, datagrams drop only with over a hundred thousand misses a second arriving in bursts (0.03% at 150,000 a second). For a benchmark, or bursts really that large, raise both to 4194304: `sysctl -w net.core.rmem_max=4194304 net.core.wmem_max=4194304`, kept across reboots by a file under `/etc/sysctl.d/`, then restart KixDNS. The kernel does not go past the limit itself (SO_RCVBUFFORCE): that takes CAP_NET_ADMIN, which neither the systemd unit nor Docker grants by default, leaving only routers running as root, where memory is tightest and the need least.

## Logs and response statistics

The logging subscriber is text formatted by default. Without journald (a terminal, or the log file procd writes on OpenWrt) each line is an RFC 3339 time in UTC (ending in Z), the level and the message; under journald, which records the time and priority itself, the time in the line follows the system's local timezone. The line breaks a log record holds (the reason a reload fails over a regex written wrong runs over several lines, say) are written as `\n` without journald, so a record takes one line alone, and under journald every line starts with the record's priority. A fatal error that stops the kernel from starting (a configuration that cannot be read, a regex written wrong, a port that cannot be bound, say) and a panic are written the same way, as one record: starting `fatal:` or `panicked at`, at ERROR (a panic is crit under journald); only when stderr is a terminal do they keep the way Rust writes them, over several lines with neither time nor level. The default filter is error unless --debug or the RUST_LOG environment variable changes it. The code does not configure JSON log output.

When a DoH upstream answers 429 Too Many Requests, one warning is logged as its pause starts, naming the upstream, the seconds and whether Retry-After set them (see the configuration document); further 429s during the pause, and the forwards that leave it out meanwhile, log at debug level only.

Warnings that every query or packet may run into, such as an upstream failing, a request timing out, a jump past the limit (by a request-phase rule or an answer action alike), an upstream answer that does not answer the query or an inbound DoH TLS handshake failing, and the TCP and DoH listeners and the control socket failing to accept a connection (met every 100 ms while file descriptors run out), are logged once in 10 seconds per place, the rest only counted: each carries a `skipped` field, how many went unlogged at that place since the one before, 0 meaning none were missed. Where a warning names an upstream (an upstream failing, an upstream answer that does not answer the query), each upstream counts on its own, so one that stays down keeps the failures of no other from showing; request timeouts count per listener (UDP, TCP, DoH), each warning naming the query that timed out and its client's address. When the log level does not reach warn (the default error, say), these warnings are neither logged nor counted.

For response statistics, enable `RUST_LOG=warn,kixdns::engine::phases=info`.
`event="dns_response"` records one answer produced by the engine,
including fast-path, fresh/stale cache, static and singleflight answers. It is
not proof of network delivery. Overload SERVFAILs sent directly by the listener
when its concurrency permits run out bypass the engine and are not recorded.
Internal background refreshes and intermediate forwarding attempts are excluded.
`cache_hit` is true only when the response cache supplied the answer. The old
`cache` field is removed: it meant "cacheable", and reusing the name would have
silently flipped its meaning. RCODE is read from the answer and omitted when the
answer does not parse as DNS. A request cancelled
without an answer uses `event="dns_request_finished"` and `status`, with no
inferred RCODE (one ending in an error is answered SERVFAIL and logged as
`dns_response`). Singleflight followers use `upstream="inflight"` because the
shared result does not carry the leader's upstream identity.

Older logs lack `cache_hit`: their `cache=true` can mean a cacheable forwarded
answer, and some response paths were not logged. Do not combine them with new
logs to claim an accurate historical hit rate or complete request count.

## systemd

Create /etc/systemd/system/kixdns.service:

~~~ini
[Unit]
Description=KixDNS
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/kixdns run -c /etc/kixdns/pipeline.json
Restart=on-failure
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
~~~

~~~bash
sudo install -m 0755 target/release/kixdns /usr/local/bin/kixdns
sudo mkdir -p /etc/kixdns
sudo cp config/pipeline.json /etc/kixdns/
sudo systemctl daemon-reload
sudo systemctl enable --now kixdns
~~~

## Tests

~~~bash
cargo test
cargo clippy --all-targets --all-features -- -D warnings
~~~
