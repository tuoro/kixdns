# 回环压测 / Loopback benchmark

只做压测编排，不改产品代码；没有基线数字，也没有验收线。数字必须在目标机用同一组参数现测。

## 目录

| 路径 | 用途 |
| --- | --- |
| `ab.sh` | POSIX sh 的 A/B 脚本：一个假上游，轮换顺序跑一个或多个被测程序 |
| `kxload/` | 闭环 UDP 压测器 + 假上游（独立 crate，不进根 workspace；源自内部 scratch harness，去掉了脚本不用的子命令） |
| `configs/plain.json` | 纯转发：`any` → `forward`，监听 `127.0.0.1:5400`，上游 `127.0.0.1:5305` |
| `configs/regex.json` | 同 plain，多一条永不命中测试名的 `domain_regex` 规则 |

## 构建

```bash
# 本机
cargo build --release --manifest-path tools/bench/kxload/Cargo.toml
# musl 静态（架构按目标机替换）
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl --manifest-path tools/bench/kxload/Cargo.toml
```

`kxload` 的测试名形如 `n<序号>.<hitN|runNwN>.perf.test`，结果行是
`answered=<N> qps=<N> failed=<N> timed_out=<N> p50=<us>us p99=<us>us`。

## 用法

```sh
ab.sh <kxload> <config> <rounds> <seconds> <sockets> <window> <names> <程序>...
```

| 参数 | 含义 |
| --- | --- |
| `kxload` | kxload 二进制的路径，脚本不猜产物目录 |
| `config` | 配置 JSON，必须监听 `127.0.0.1:5400`、上游 `127.0.0.1:5305`（见 `configs/`） |
| `rounds` | 轮数；每轮把第一个程序挪到最后，轮换顺序 |
| `seconds` | 每次测量的秒数 |
| `sockets` | 客户端 socket 数（= 线程数，各自一个源端口） |
| `window` | 每个 socket 的在途查询数；`sockets × window` 为总在途量 |
| `names` | `0` = 每次新名字（全未命中）；`1`–`50` = 循环固定名字（预热 1 秒后命中） |
| `程序...` | 一个或多个 kixdns 二进制；一个为单测，多个为 A/B |

`KERNEL_CPU`、`LOAD_CPU`、`UPSTREAM_CPU` 分别用 `taskset -c <值>` 钉内核、压测和假上游；
不设就不钉，设了而没有 `taskset` 会报错。两个程序内容相同（MD5 相同）时直接报错；每个程序
都重新起内核，假上游只起一次。退出码 2 表示参数缺失或不是正整数。

```sh
# 全未命中，单程序
tools/bench/ab.sh tools/bench/kxload/target/release/kxload tools/bench/configs/plain.json 1 10 4 100 0 target/debug/kixdns
```

## OpenWrt

不需要 bash、Rust 工具链或 perf：拷 `ab.sh`（`chmod +x`）、musl 版 `kxload`、`configs/` 和被测程序
到同一目录即可。

```sh
/root/bench/ab.sh /root/bench/kxload /root/bench/configs/plain.json 1 10 4 100 0 /root/bench/kixdns
```

没有 `taskset` 就不要设 `KERNEL_CPU` / `LOAD_CPU` / `UPSTREAM_CPU`。

## 怎么看结果

1. 先看 `kernel=`：接近 100% ×（`KERNEL_CPU` 给的核数）才说明内核打满，QPS 才有比较意义；没打满就不要比 QPS。
2. `failed`、`timed_out` 不为 0 时先解决丢包（看开头 `rmem_max` 提示），否则数字不可信。
3. 再看 `cpu/query_median`（每查询 CPU）、`qps_median`、`p99_median`；`rel` 以第一个程序为基线。
4. 测量期间别编译、别跑其它吃 CPU 的程序；回环数字只能同机相对比较，不代表产品容量。

Linux 上每查询 CPU 和内核占用取 `/proc/<pid>/stat` 的 utime+stime（减去预热后的起点），非 Linux 显示 `-`。
