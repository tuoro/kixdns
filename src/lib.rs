pub mod cache;
pub mod cache_store;
pub mod config;
pub mod doh_server;
pub mod ecs;
pub mod ecs_scope;
pub mod engine;
pub mod listeners;
// 只服务本地客户端的判断（`settings.local_clients_only`）：三个监听口的入口都在本包里用，模块不对外
// The decision to serve local clients only (`settings.local_clients_only`): the entry of every
// listener uses it within this crate, and the module is not public
mod local_clients;
pub mod matcher;
pub mod neighbor;
pub mod notice;
pub mod observe;
// 面板只经控制通道读统计、跑诊断，控制通道是 Unix socket：别的系统上没有谁读它们，这三个模块不编进去 / The panel reads
// statistics and runs diagnostics over the control channel alone, a Unix socket: on other systems
// nothing reads them, and these three modules are not built
#[cfg(unix)]
pub mod panel;
#[cfg(unix)]
mod panel_querylog;
#[cfg(unix)]
pub mod panel_trace;
pub mod proto_utils;
pub mod socket_utils;
pub mod sparse_log;
pub mod tls;
pub mod watcher;
