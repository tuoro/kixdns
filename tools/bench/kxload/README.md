# kxload

Closed-loop UDP DNS load generator used by the scripts in `tools/bench/`.

来源：从一个内部回环压测 scratch harness 原样复制（`kxload <addr> <seconds> <sockets> <window> <names>`，
`names=0` 为全未命中、`names=N` 为循环 N 个固定名字；另有 `serve` 子命令做本机假上游）。除本 README 外
未做改动；Linux 上额外有 `count`/`prof` 子命令。用法与语义见 `src/main.rs` 顶部注释。
