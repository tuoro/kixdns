# 回环压测与 profile harness / Loopback benchmark harness

本目录只放**压测、对比、采样**工具，不改产品代码，也不产生任何“未实测的数字结论”。所有数字都必须在
目标机器上用同一组参数现测；这里只提供可复现的流程、场景语义和验收口径。

The scripts here only orchestrate load, A/B runs and profiling. They do not change
product code and they do not ship baseline numbers: measure on the target machine,
with the same parameters, before claiming a result.

## 目录 / Layout

| 路径 | 用途 |
| --- | --- |
| `kxload/` | 闭环 UDP 压测器 + 本机假上游（独立 crate，来源见 `kxload/README.md`） |
| `configs/plain.json` | 纯转发：`any` → `forward`，`bind 127.0.0.1:5400`，上游 `127.0.0.1:5305` |
| `configs/regex.json` | 同 `plain`，另加一条永不命中测试名的 `domain_regex` 转发规则 |
| `bench.sh` | 起假上游和被测二进制，打指定时长负载，打印标题行 + kxload 结果 |
| `compare.sh` | A/B 交替顺序多轮对比，输出每轮与中位数 QPS |
| `profile.sh` | Linux 上用 `perf record -g` 采样被测进程（macOS 打印 `sample` 等价提示） |
| `.gitignore` | 忽略 `kxload/target/` 与 `*.log` |

## 构建 kxload / Build

```bash
cargo build --release --manifest-path tools/bench/kxload/Cargo.toml
```

产物：`tools/bench/kxload/target/release/kxload`。这是独立 crate，**没有**并入根 workspace；
根目录的 `cargo fmt` / `clippy` / `test` 不会把它算进来。

`bench.sh` / `compare.sh` / `profile.sh` 只认 release 版 `kxload`，找不到时会打印上面这条构建命令。

## 快速开始 / Quick start

```bash
# 被测程序，按仓库平时的方式构建
cargo build                     # 调试版：target/debug/kixdns

# 全未命中：每次查询都是新名字（names=0）
tools/bench/bench.sh target/debug/kixdns --seconds 5 --sockets 4 --window 100 --names 0

# 命中：循环 50 个固定名字，先预热 1 秒再测
tools/bench/bench.sh target/debug/kixdns --seconds 5 --sockets 4 --window 100 --names 50

# 带正则规则的配置
tools/bench/bench.sh target/debug/kixdns --config regex --seconds 5 --sockets 4 --window 100 --names 0
```

`bench.sh` 做的事：先占端口检查 → 起 `kxload serve 127.0.0.1:5305` 假上游 → 起
`kixdns run -c tools/bench/configs/<config>.json` → （hit 时）预热 1 秒 → 打 `--seconds` 秒负载 →
打印标题行和 kxload 结果 → `trap` 清掉全部子进程。

- 端口被占用会**直接报错**（UDP 5400、TCP 5400、UDP 5305 都检查）；换端口用 `--port` / `--upstream-port`，
  脚本会把配置里的端口替换到临时文件再用。
- 退出码非 0 表示链路失败（进程没起来、qps=0 等），日志尾部会一并打印。
- 所有子进程由脚本清理，不会留在后台。

kxload 结果行格式（原始输出，不做二次加工）：

```text
answered=<N> qps=<QPS> failed=<N> timed_out=<N> p50=<us>us p99=<us>us
```

## 场景语义 / What the knobs mean

| 参数 | 含义 |
| --- | --- |
| `--names 0` | 每次查询换一个新名字（全未命中，miss 路径）。结果里的 `timed_out` 应接近 0；持续偏高说明排队/丢包严重，此时 QPS 不可直接比较 |
| `--names 1..50` | 循环 N 个固定名字（预热后命中，hit 路径）。名字越多缓存越分散，建议 1–50 |
| `--sockets` | 客户端 socket 数（= 线程数）；每个 socket 独立源端口 |
| `--window` | 每个 socket 的在途查询数；`sockets × window` 即总在途量。大 window 偏吞吐，小 window 偏延迟 |
| `--config plain` | 纯转发规则，测转发主路径 |
| `--config regex` | 多一条 `^regex\.test$` 的 `domain_regex` 规则，它不会命中测试名，用来观察规则匹配/正则索引在转发路径上的开销 |

kxload 的测试名形如 `n<序号>.<hitN|runNwN>.perf.test`，假上游固定回 A `192.0.2.1`、TTL 60；
`configs/*.json` 的 `min_ttl` 为 30、`flow_control_enabled` 为 false，两者与饱和测试配置一致。

回环压测里 kxload、假上游和 kixdns 抢同一台机器的 CPU，所以这里的数字是**同机相对值**，不是产品容量。
跨机器、跨内核版本、跨 CPU 调频状态的 QPS 不要直接比。

## CPU 与核数 / One core vs two

- **2 核及以上（推荐）**：把内核钉在一个核，负载和假上游放到另一个核。`bench.sh` 的 `--cpu` 只钉 kixdns；
  可以用 `taskset` 把整个脚本钉到另一个核，例如：

  ```bash
  taskset -c 1 tools/bench/bench.sh target/release/kixdns --cpu 0 \
    --seconds 10 --sockets 4 --window 100 --names 0
  ```

- **1 核**：不要加 `--cpu`。内核和负载共用一个核，QPS 绝对值明显偏低，但同一台机器、同一参数下的
  A/B 相对比较仍可用（`compare.sh` 的交替顺序就是为这种场景准备的）。1 核机器上优先看“每查询 CPU”和
  p99 的变化，不要拿绝对 QPS 和别的机器比。
- `taskset` 不存在时（例如 OpenWrt 精简系统），`--cpu` 会打印 warning 后继续，不钉核。
- 测之前关掉其它占 CPU/网络的程序；VM 里固定 vCPU、关掉动态调频和后台服务，否则抖动会吃掉 5% 量级的差异。

## A/B 对比 / Alternating rounds and median

```bash
tools/bench/compare.sh 5 10 hit target/release/kixdns-a target/release/kixdns-b \
  --config plain --cpu 0
```

- 每轮交替顺序：第 1 轮 A,B；第 2 轮 B,A；第 3 轮 A,B……每轮都重新起进程，避免热机顺序偏置。
- 每个二进制各收集每轮 `qps=`，最后给出每轮明细、中位数和 `delta (B vs A, median)`。
- 建议 `rounds >= 5`、`seconds >= 10`；轮数越多，中位数越稳。
- **±1% 以内当噪声**。中位数差 ≥5% 才值得当结论；p99 退化则不看 QPS 提升。
- `compare.sh` 只汇总 QPS。需要 p99 对比时，用同样的参数单独跑 `bench.sh`（或跑多轮取中位数），
  不要用单次 p99 下结论。
- `hit` 默认 50 个固定名字，`miss` 固定 0 个；`--names` 只用于调整 hit 的名字数。

## 验收建议 / Acceptance

命中、未命中各测一组，每组都看 QPS、每查询 CPU 和 p50/p99：

1. 同机、同内核参数、同负载参数，A/B 交替跑 ≥5 轮，取中位数。
2. 改动目标：QPS **≥ +5%**，且 p99 **不退化**（同组参数、中位数口径）。
3. ±1% 当噪声；只有一轮的数据不算结果。
4. 每查询 CPU 的测法（与饱和测试同一口径）：记下 kixdns PID，前后读两次
   `/proc/<pid>/stat` 的 utime+stime（单位 tick，通常 100 tick/秒），除以 kxload 的 `answered`：

   ```bash
   awk '{print $14+$15}' /proc/<pid>/stat   # 负载前后各读一次
   # CPU/query(µs) = Δticks * 10000 / answered
   ```

   也可以对运行中的 kixdns 用 `perf stat -p <pid> sleep <seconds>` 看整体 CPU，但要以同口径对比。

`bench.sh` 会在结束时清掉进程，所以需要读 `/proc` 时请按脚本里的命令手动起假上游和 kixdns，或另开终端
在负载期间采样；`profile.sh` 给了完整的启动顺序参考。

## 在 OpenWrt VM 上只用二进制跑 / OpenWrt with binaries only

目标机不需要 Rust 工具链，只需要 bash、kxload、kixdns 和这几个脚本：

1. 构建 musl 静态版（以 aarch64 为例，按 VM 架构替换 target）：

   ```bash
   rustup target add aarch64-unknown-linux-musl
   cargo build --release --target aarch64-unknown-linux-musl \
     --manifest-path tools/bench/kxload/Cargo.toml
   # kixdns 本体的 musl 构建见 .github/workflows/build.yml 的 aarch64-unknown-linux-musl 目标
   # （本 harness 不改产品构建）
   ```

2. 保持目录结构拷贝到 VM，例如 `/root/bench/`（脚本按自己所在目录找 `kxload/` 和 `configs/`）：

   ```text
   /root/bench/{bench.sh,compare.sh,profile.sh,configs/,kxload}
   /root/kixdns
   ```

3. 安装 bash（脚本用了数组，busybox ash 不够）：`opkg install bash`。`taskset` 没有时不要加 `--cpu`。
4. `configs/*.json` 绑定 `127.0.0.1`，负载必须和 kixdns 在同一个 VM/netns 里跑；确认 5400/5305 没被别的服务占用。
5. 直接跑二进制：

   ```bash
   /root/bench/bench.sh /root/kixdns --config plain --seconds 10 --sockets 4 --window 100 --names 0
   ```

VM 里建议 2 个以上 vCPU：一个给内核（`--cpu 0`），一个给负载/假上游（整个脚本 `taskset -c 1`）。

## perf 采样 / Profiling

Linux 上 `profile.sh` 的顺序是：起假上游 → 起 kixdns → `perf record -g -p <pid>` → 同时打 miss 负载 →
结束后 `perf report --stdio --no-children`，把 top 行存到 `$TMPDIR/kixdns-perf-<config>-<timestamp>.txt`
并打印路径。

```bash
# 需要 perf 能采样别的进程：paranoid <= 1，或 root / CAP_PERFMON
sudo sysctl -w kernel.perf_event_paranoid=1
tools/bench/profile.sh target/release/kixdns --config plain --seconds 12 --cpu 0
```

注意：

- 根 `Cargo.toml` 的 release profile 带 `strip = true`，直接用 `--release` 产物采出来没有符号。
  要可读的栈就先关闭 strip 再构建：`CARGO_PROFILE_RELEASE_STRIP=false cargo build --release`；
  栈不完整时再加 `RUSTFLAGS='-C force-frame-pointers=yes'`。
- `perf.data` 在脚本的临时目录里，退出即删；需要交互式 `perf report -i` 就按脚本里的命令手动保留。
- 报告先看 self% 顶部的函数；改动前后用同样的采样频率、同样的负载参数、同样的 CPU 钉法。
- macOS 没有 perf，`profile.sh` 会打印 `sample <pid> <seconds> 1 -file ...` 的等价步骤后退出；
  本 harness 不实现 macOS 采样（只提示）。

## 声明 / Scope

- 这些脚本只做编排：不改 `src/`、根 `Cargo.toml`、docs，也不把 kxload 并入根 workspace。
- README 和脚本里**没有**基线数字；任何“提升 x%”都必须在目标机用上面的流程实测，并保留原始输出。
- 回环数字受机器、核数、调度、VM 影响；±1% 当噪声，结论看多轮中位数和 p99。
