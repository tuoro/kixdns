use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use parking_lot::Mutex;
use rustc_hash::FxBuildHasher;

use super::geo::{GeoSources, GeoStatus};
use crate::cache::{CacheEntry, CacheSlot, CachedQuestion, DnsCache, new_cache};
use crate::cache_store::{CacheStore, Op};
use crate::ecs_scope::EcsView;
use crate::engine::refresh::RefreshTarget;
use crate::matcher::RuntimePipelineConfig;
use crate::neighbor::{Mac, NeighborTable};
use crate::observe::{ClientTransport, ConfigLoaded, ConfigReloadFailed, EngineObserver};

use super::bootstrap::Bootstrap;
use super::concurrency::{FlowControlState, PermitManager};
use super::rules::RuleCacheRecord;
use super::transport::{DohClient, DoqClient, DotMultiplexer, TcpMultiplexer, UdpClient};
use super::types::{EngineInner, InflightMap};
use crate::local_clients::LocalClients;

#[derive(Clone)]
pub struct Engine {
    pub(crate) state: Arc<ArcSwap<EngineInner>>,
    pub(crate) cache: DnsCache,
    /// 应答带的 TTL 的上限，只在启动时读 / The cap on the TTLs answers carry, read at startup only
    pub(crate) cache_max_ttl: u64,
    pub(crate) udp_client: Arc<UdpClient>,
    pub(crate) tcp_mux: Arc<TcpMultiplexer>,
    pub(crate) doh_client: Arc<DohClient>,
    pub(crate) dot_mux: Arc<DotMultiplexer>,
    pub(crate) doq_client: Arc<DoqClient>,
    pub listener_label: Arc<str>,
    // Transport this handle's requests arrive over, set by the listener that owns the handle.
    // 本句柄的请求经由的传输，由持有该句柄的监听器设置。
    pub(crate) client_transport: Option<ClientTransport>,
    // Optional event sink; None keeps the request path free of event construction.
    // 可选事件接收器；None 时请求路径不构造任何事件。
    pub(crate) observer: Option<Arc<dyn EngineObserver>>,
    // Active configuration generation: 1 at startup, +1 per reload / 当前配置代数：启动为 1，每次重载 +1
    pub(crate) config_generation: Arc<AtomicU64>,
    // The settings the process started with: those read only at startup keep
    // these values until a restart / 进程启动时的设置：只在启动时读取的那些，到重启前一直是这些值
    pub(crate) running_settings: Arc<crate::config::GlobalSettings>,
    // Serialises reloads so the stored state, the generation and the
    // config_loaded event of one reload cannot interleave with another's. It
    // also keeps where the Geo data in the state came from, which only a reload
    // changes.
    // 串行化重载，使一次重载的状态存储、代数分配与 config_loaded 事件不与另一次交错；
    // 同时保管状态里的 Geo 数据的来源，只有重载会改它。
    pub(crate) reload_lock: Arc<Mutex<GeoSources>>,
    // Geo 数据眼下的问题（见 `Engine::geo_data_warnings`）/ What is wrong with the Geo data right
    // now (see `Engine::geo_data_warnings`)
    pub(crate) geo_status: Arc<GeoStatus>,
    // Rule execution result cache: Hash -> (Key, Decision) / 规则执行结果缓存：哈希 -> (键, 决策)
    // Key is stored to verify collisions / 存储键以验证冲突
    /// 一条记录一个 `Arc`：取一次只动一个引用计数，几个核反复读同一条时不用轮流抢好几个
    /// One `Arc` per record: taking one touches a single reference count, so cores reading the same record
    /// over and over do not take turns on several
    pub(crate) rule_cache: Arc<CacheStore<Arc<RuleCacheRecord>>>,
    /// In-flight request deduplication map using tokio::watch for lock-free concurrent waiting
    /// 使用 tokio::watch 实现无锁并发等待的进行中请求去重 map
    /// Key: the hash of the question asked (see `KeyedQuestion::keys`)
    /// Value: watch sender that will be notified when upstream query completes
    /// 键：所问问题的哈希（见 `KeyedQuestion::keys`）；值：上游查询结束时通知的 watch sender
    pub inflight: Arc<InflightMap>,
    /// 正在刷新的条目的刷新标记（见 `RefreshingGuard`）：同一条同时只刷新一次
    /// The refresh marks of the entries being refreshed (see `RefreshingGuard`): one
    /// refresh of an entry at a time
    pub refreshing: Arc<super::utils::Refreshing>,
    /// 最近刷新失败的应答（见 `RefreshFailures`）/ The answers whose refresh failed lately (see `RefreshFailures`)
    pub(crate) refresh_failures: Arc<super::refresh::RefreshFailures>,
    /// 在途的查询和开着的连接按设备分份记账：要等上游的查询、TCP 和 DoH 的新连接先在这里领许可（见
    /// `Engine::query_permit`、`Engine::connection_permit`），开了流控时上游回答得多快、每台设备卡住了多少也记在这里
    /// The accounts of queries in flight and connections open, kept by slots of devices: a query
    /// that waits on an upstream and a new TCP or DoH connection take a permit here first (see
    /// `Engine::query_permit`, `Engine::connection_permit`), and with flow control on, how fast
    /// upstreams answer and how many of each device's queries are stuck are kept here too
    pub permit_manager: Arc<PermitManager>,
    // Adaptive flow control state (None when flow control is disabled) / 自适应流控状态（禁用流控时为None）
    pub flow_control_state: Option<Arc<FlowControlState>>,
    /// 只服务本地客户端（见 [`LocalClients`]）：三个监听口收下报文或连接时先问它，开着时不是本地客户端的什么都不回
    /// Only serve local clients (see [`LocalClients`]): the three listeners ask it before taking a
    /// datagram or a connection, and with it on a client that is not local is answered nothing
    pub(crate) local_clients: Arc<LocalClients>,
    /// 本机的邻居表，client_mac 按它认出客户端（见 [`Engine::client_mac`]）；配置换了也还是这一个
    /// The host's neighbor table, by which client_mac knows a client (see
    /// [`Engine::client_mac`]); the same one whatever the configuration
    pub(crate) neighbors: Arc<NeighborTable>,
}

/// Configures and constructs an [`Engine`]. Obtain one via [`Engine::builder`].
pub struct EngineBuilder {
    cfg: RuntimePipelineConfig,
    listener_label: String,
    observer: Option<Arc<dyn EngineObserver>>,
    config_source: Option<(PathBuf, String)>,
    udp_pool_sharers: usize,
}

impl EngineBuilder {
    /// 上游 UDP socket 池由几处平分（默认 1，不分）：引擎自己一处，在自己线程上跑的 UDP worker 各一处（见
    /// `Engine::with_own_udp_sockets`）。每处是 `udp_pool_size` 的这么多分之一，至少一个 socket，合起来不超过原来
    /// 那一池：句柄和端口够开一池的地方照样起得来
    /// How many share out the upstream UDP socket pool (1 by default, nobody): the engine itself
    /// and each UDP worker running on a thread of its own (see `Engine::with_own_udp_sockets`).
    /// Each gets that fraction of `udp_pool_size`, a socket at least, together no more than the
    /// one pool: where descriptors and ports allow one pool, starting still works
    pub fn udp_pool_sharers(mut self, sharers: usize) -> Self {
        self.udp_pool_sharers = sharers.max(1);
        self
    }

    /// Listener label used for `listener_label` pipeline selectors (default: `"default"`).
    pub fn listener_label(mut self, label: impl Into<String>) -> Self {
        self.listener_label = label.into();
        self
    }

    /// Install an [`EngineObserver`] that receives engine events.
    pub fn observer(mut self, observer: Arc<dyn EngineObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Record where the initial configuration came from, so the
    /// `config_loaded` event reported by [`build`] carries the path and text.
    ///
    /// [`build`]: EngineBuilder::build
    pub fn config_source(mut self, path: impl Into<PathBuf>, source: impl Into<String>) -> Self {
        self.config_source = Some((path.into(), source.into()));
        self
    }

    /// Build the engine, initialising transports, caches and GeoIP/GeoSite
    /// data, and report the initial configuration (generation `1`) to the
    /// observer.
    pub fn build(self) -> anyhow::Result<Engine> {
        let engine = Engine::build(
            self.cfg,
            self.listener_label,
            self.observer,
            self.udp_pool_sharers,
        )?;
        let source = self.config_source.as_ref();
        engine.report_config_loaded(
            1,
            source.map(|(path, _)| path.as_path()),
            source.map(|(_, text)| text.as_str()),
        );
        Ok(engine)
    }
}

impl Engine {
    /// 应答带的、缓存用的 TTL 最长多少：`cache_max_ttl`
    /// The longest TTL an answer may carry or be cached with: `cache_max_ttl`
    pub(crate) fn ttl_cap(&self) -> u32 {
        crate::proto_utils::saturating_u64_to_u32(self.cache_max_ttl)
    }

    /// Start configuring an engine for `cfg`.
    pub fn builder(cfg: RuntimePipelineConfig) -> EngineBuilder {
        EngineBuilder {
            cfg,
            listener_label: "default".to_string(),
            observer: None,
            config_source: None,
            udp_pool_sharers: 1,
        }
    }

    /// Build an engine without an observer. Equivalent to
    /// `Engine::builder(cfg).listener_label(listener_label).build()`.
    pub fn new(cfg: RuntimePipelineConfig, listener_label: String) -> anyhow::Result<Self> {
        Self::builder(cfg).listener_label(listener_label).build()
    }

    /// Tag this handle with the transport its requests arrive over, reported
    /// to observers as [`RequestContext::transport`]. Each listener tags a
    /// handle of its own; the engine behind it (configuration, caches,
    /// metrics, observer) stays shared, and pipeline selection is unaffected.
    ///
    /// The tag travels with [`Clone`], and tagging again replaces it: clone
    /// the untagged engine for each listener, or re-tag the clone, rather
    /// than serving one transport with a handle tagged for another.
    ///
    /// [`RequestContext::transport`]: crate::observe::RequestContext::transport
    pub fn with_client_transport(mut self, transport: ClientTransport) -> Self {
        self.client_transport = Some(transport);
        self
    }

    /// 上游的 UDP socket 换成自己的一份，和原来那份一样大，建在调用它的运行时里：给在自己线程上跑的 UDP worker 用
    /// （见 `listeners::spawn_udp_thread`），查询发出去和回答收回来就都在这个线程上。别的照样共用
    /// Swaps the upstream UDP sockets for a set of its own, as large as the one it had and made
    /// in the runtime calling this: for a UDP worker running on its own thread (see
    /// `listeners::spawn_udp_thread`), so that sending a query and receiving its reply both
    /// happen on that thread. Everything else stays shared
    pub(crate) fn with_own_udp_sockets(mut self) -> anyhow::Result<Self> {
        self.udp_client = Arc::new(self.udp_client.another()?);
        Ok(self)
    }

    fn build(
        cfg: RuntimePipelineConfig,
        listener_label: String,
        observer: Option<Arc<dyn EngineObserver>>,
        udp_pool_sharers: usize,
    ) -> anyhow::Result<Self> {
        // 响应缓存：容量由配置控制（默认 10000 份，见 `new_cache`），应答留到没用为止（见 `phases::kept_past_ttl`）
        // Response cache: capacity from the settings, answers kept until of no use (see
        // `phases::kept_past_ttl`)
        let running_settings = Arc::new(cfg.settings.clone());
        let settings = Arc::clone(&running_settings);
        let cache = new_cache(
            settings.cache_capacity,
            super::phases::kept_past_ttl(&settings),
        );
        // 规则缓存：1 万条，每条按自己的 expires_at 过期（见 `RULE_CACHE_MAX_AGE`），过期以后不再多留：它的
        // `Cached::outlived` 不看存储的 kept
        // Rule cache: 10k entries, each expiring at its own expires_at (see `RULE_CACHE_MAX_AGE`)
        // and kept no longer: its `Cached::outlived` does not look at the store's kept
        let rule_cache = Arc::new(CacheStore::new(10_000, std::time::Duration::ZERO));

        // 状态带着配置用到的 Geo 数据开始 / The state starts with the Geo data the configuration uses
        let geo_sources = GeoSources::load(cfg);
        let state = geo_sources.state();

        let permit_manager = Arc::new(PermitManager::new());
        let flow_control_state = settings.flow_control_enabled.then(|| {
            Arc::new(FlowControlState::new(
                super::memory_watermark::MemoryWatermark::of_this_machine(),
            ))
        });

        // TCP pool size is per upstream: each upstream keeps up to that many connections
        // TCP 连接池大小按每个 upstream 算：每个 upstream 最多保留这么多条连接

        // Collect TCP upstreams for warmup / 收集 TCP upstream 用于预热
        let tcp_upstreams = super::upstream::tcp_upstreams(&state.load().pipeline);

        let udp_client = Arc::new(
            UdpClient::new(settings.udp_pool_size / udp_pool_sharers)
                .context("initialize UDP client")?,
        );
        // 上游的主机名经 bootstrap 的服务器解析，用的是上面这个 UDP 客户端 / Upstream host names are
        // resolved through the bootstrap servers, by the UDP client above
        let bootstrap = Bootstrap::new(&settings.bootstrap, Arc::clone(&udp_client));

        let tcp_mux = Arc::new(TcpMultiplexer::new(
            settings.tcp_pool_size,
            settings.tcp_connection_max_age_seconds,
            settings.tcp_connection_idle_timeout_seconds,
            Arc::clone(&bootstrap),
        ));

        let dot_mux = Arc::new(
            DotMultiplexer::new(
                settings.dot_pool_size,
                settings.tcp_connection_max_age_seconds,
                settings.tcp_connection_idle_timeout_seconds,
                Arc::clone(&bootstrap),
            )
            .context("initialize DoT multiplexer")?,
        );

        let doh_client = Arc::new(
            DohClient::new(
                settings.doh_pool_size,
                settings.doh_health_check_error_threshold,
                Arc::clone(&bootstrap),
            )
            .context("initialize DoH client")?,
        );
        let doq_client = Arc::new(
            DoqClient::new(
                settings.doq_pool_size,
                settings.doq_connection_idle_timeout_seconds,
                settings.doq_keepalive_interval_ms,
                settings.doq_enable_0rtt,
                bootstrap,
            )
            .context("initialize DoQ client")?,
        );

        // Warm up TCP connection pools (see `TcpMultiplexer::warm_up_pools`)
        // 预热 TCP 连接池（见 `TcpMultiplexer::warm_up_pools`）
        tcp_mux.warm_up_pools(&tcp_upstreams);

        Ok(Self {
            state,
            cache_max_ttl: settings.cache_max_ttl,
            cache,
            udp_client,
            tcp_mux,
            doh_client,
            dot_mux,
            doq_client,
            listener_label: Arc::from(listener_label),
            client_transport: None,
            observer,
            config_generation: Arc::new(AtomicU64::new(1)),
            running_settings,
            geo_status: geo_sources.status(),
            reload_lock: Arc::new(Mutex::new(geo_sources)),
            rule_cache,
            // DashMap configuration: shard count and initial capacity
            // If dashmap_shards is 0, use DashMap default (num_cpus * 4)
            // More shards = less lock contention but more memory overhead
            inflight: if settings.dashmap_shards == 0 {
                Arc::new(DashMap::with_capacity_and_hasher(128, FxBuildHasher))
            } else {
                Arc::new(DashMap::with_capacity_and_hasher_and_shard_amount(
                    128,
                    FxBuildHasher,
                    settings.dashmap_shards,
                ))
            },
            refreshing: Arc::default(),
            refresh_failures: Arc::default(),
            permit_manager,
            flow_control_state,
            local_clients: Arc::new(LocalClients::new(settings.local_clients_only)),
            neighbors: Arc::new(NeighborTable::host()),
        })
    }

    /// 只服务本地客户端的判断（见 [`LocalClients`]）/ The decision to serve local clients only (see [`LocalClients`])
    pub(crate) fn local_clients(&self) -> &LocalClients {
        self.local_clients.as_ref()
    }

    /// 换一个只服务本地客户端的判断：测试注入自己的 / With another decision on serving local clients in
    /// place: tests put in their own
    #[cfg(test)]
    pub(crate) fn with_local_clients(mut self, local_clients: Arc<LocalClients>) -> Self {
        self.local_clients = local_clients;
        self
    }

    /// 换上另一张邻居表：测试用它照假的表认客户端 / With another neighbor table in place: tests
    /// know clients by a fake table this way
    #[cfg(test)]
    pub(crate) fn with_neighbors(mut self, neighbors: NeighborTable) -> Self {
        self.neighbors = Arc::new(neighbors);
        self
    }

    /// 客户端地址 `address` 在本机邻居表里的 MAC（见 [`NeighborTable::mac_of`]）。配置 `state` 写了 client_mac 才查，
    /// 不然一次也不读表、为 None。每个请求在开头查这一次，选 pipeline、算键、求值规则都按查到的这一个（见
    /// `Requester::mac`）：中途表换了样子，一个请求的键和它的规则也不会各说各的
    /// The MAC of client address `address` in the host's neighbor table (see
    /// [`NeighborTable::mac_of`]). Looked up only when the configuration `state` writes
    /// client_mac, the table otherwise never read and None given. Each request looks it up once,
    /// at its start, and choosing the pipeline, the keys and the rules all go by it (see
    /// `Requester::mac`): the table changing on the way, a request's keys and its rules still
    /// agree
    pub(crate) fn client_mac(&self, state: &EngineInner, address: IpAddr) -> Option<Mac> {
        if !state.pipeline.reads_client_mac {
            return None;
        }
        self.neighbors.mac_of(address)
    }

    /// 槽位 `slot` 里 `question` 的、适用于 `view` 的那份应答（见 `CacheSlot::select`）
    /// The answer to `question` in slot `slot` that applies to `view` (see
    /// `CacheSlot::select`)
    pub(crate) fn cache_get(
        &self,
        slot: u64,
        view: &EcsView,
        question: &CachedQuestion<'_>,
    ) -> Option<Arc<CacheEntry>> {
        self.cache
            .get_with(slot, |cached| {
                cached.select(view, |entry| question.matches(entry))
            })
            .flatten()
    }

    /// 从槽位 `slot` 去掉 `remove` 选中的应答 / Remove from slot `slot` the answers `remove` picks
    pub(crate) fn cache_remove(&self, slot: u64, remove: impl Fn(&CacheEntry) -> bool) {
        self.cache.compute(slot, |current| match current {
            None => Op::Nop,
            Some(current) => match current.without(&remove) {
                None => Op::Nop,
                Some(rest) if rest.is_empty() => Op::Remove,
                Some(rest) => Op::Put(Arc::new(rest)),
            },
        });
    }

    /// 把槽位 `slot` 里的 `old` 这一份换成 `new`；`old` 已经不在（被取代或去掉）时什么都不做。
    /// 过期应答续期用它，不碰槽位里的其他应答。
    /// Replace `old` itself in slot `slot` with `new`; nothing happens when `old` is
    /// gone (replaced or removed). Renewing a stale answer uses it, leaving the
    /// slot's other answers alone.
    pub(crate) fn cache_replace(&self, slot: u64, old: &Arc<CacheEntry>, new: CacheEntry) {
        let new = Arc::new(new);
        self.cache.compute(slot, |current| match current {
            None => Op::Nop,
            Some(current) => match current.replacing(old, new) {
                None => Op::Nop,
                Some(slot) => Op::Put(Arc::new(slot)),
            },
        });
    }

    /// 从后台刷新要更新的槽位里去掉被刷新的那份应答（见 `RefreshTarget`），不论之后被续用或复制过；已经被取代、
    /// 不在了的什么都不做。刷新成功时多半已经照同一个问题、同一个适用范围写回了新应答，取代了它：先在读锁下看它还在不在，
    /// 还在才拿写锁去掉，不必每次刷新都多拿一次写锁、顺带清扫
    /// Drop the answer a background refresh renews from its slot (see `RefreshTarget`),
    /// whatever renewed or copied it since; nothing happens when it was replaced and is gone. A
    /// refresh that succeeds has mostly written a new answer back under the same question and
    /// reach, which took its place: it is looked for under the read lock first and the write
    /// lock taken only while it is still there, rather than one more write lock, sweep and all,
    /// on every refresh
    pub(crate) fn drop_refreshed(&self, question: &CachedQuestion<'_>, target: &RefreshTarget) {
        let refreshed = |entry: &CacheEntry| {
            question.matches(entry)
                && entry.reach == target.reach
                && entry.fetched_at == target.fetched_at
        };
        // 读到也算一次访问（见 `CacheStore::get_with`）：这个槽位刚被命中、发起了这次刷新，访问计数又有上限，多数这一次
        // 不改变它被留下还是挤出，不必为此另开一个不计访问的读法
        // The read counts as an access too (see `CacheStore::get_with`): the slot was just hit,
        // starting this refresh, and the count is capped, so one more hardly changes whether it
        // stays or is pushed out, and is not worth a read of its own that counts nothing
        let still_there = self
            .cache
            .get_with(target.slot, |slot| {
                slot.entries().any(|entry| refreshed(entry))
            })
            .unwrap_or(false);
        if still_there {
            self.cache_remove(target.slot, refreshed);
        }
    }

    /// 把一份应答存进槽位 `slot`（见 `CacheSlot::with`）。新应答只经过这里写入，先过
    /// `insert_dns_cache_entry` 那一关；已有的应答由 `cache_replace` 续期、由 `cache_remove` 去掉。
    /// Store an answer in slot `slot` (see `CacheSlot::with`). New answers are written through
    /// here alone, past `insert_dns_cache_entry` first; answers already there are renewed by
    /// `cache_replace` and removed by `cache_remove`.
    pub(crate) fn cache_insert(&self, slot: u64, entry: Arc<CacheEntry>) {
        let kept = self.cache.kept();
        let heaviest = self.cache.heaviest_value();
        self.cache.compute(slot, |current| {
            let slot = match current {
                Some(current) => current.with(entry, kept),
                None => CacheSlot::default().with(entry, kept),
            };
            Op::Put(Arc::new(slot.fitting(heaviest)))
        });
    }

    /// 测试用：槽位 `slot` 里的所有应答 / For tests: every answer in slot `slot`
    #[cfg(test)]
    pub(crate) fn cached_entries(&self, slot: u64) -> Vec<Arc<CacheEntry>> {
        self.cache
            .get(slot)
            .map(|slot| slot.entries().cloned().collect())
            .unwrap_or_default()
    }

    /// 测试用：刷新槽位 `slot` 里唯一那份应答的目标；槽位为空时是一个什么都不指的目标
    /// For tests: the target of a refresh of the one answer in slot `slot`; one
    /// naming nothing when the slot is empty
    #[cfg(test)]
    pub(crate) fn refresh_of(&self, slot: u64) -> RefreshTarget {
        match self.cached(slot) {
            Some(entry) => RefreshTarget::new(
                slot,
                entry.pipeline_id.clone(),
                entry.reach.clone(),
                entry.fetched_at,
            ),
            None => RefreshTarget::new(
                slot,
                Arc::from(""),
                Default::default(),
                std::time::Instant::now(),
            ),
        }
    }

    /// 测试用：槽位 `slot` 里唯一的那份应答；不止一份时 panic
    /// For tests: the one answer in slot `slot`; panics when it holds more
    #[cfg(test)]
    pub(crate) fn cached(&self, slot: u64) -> Option<Arc<CacheEntry>> {
        let entries = self.cached_entries(slot);
        assert!(entries.len() <= 1, "slot holds {} answers", entries.len());
        entries.into_iter().next()
    }

    /// The observer installed via [`EngineBuilder::observer`], if any.
    pub fn observer(&self) -> Option<&dyn EngineObserver> {
        self.observer.as_deref()
    }

    /// Generation of the active configuration: `1` for the configuration the
    /// engine was built with, incremented by every [`Engine::reload`].
    pub fn config_generation(&self) -> u64 {
        self.config_generation.load(Ordering::Relaxed)
    }

    /// Report a configuration that just became active under `generation`.
    /// 上报刚以 `generation` 生效的配置。
    pub(crate) fn report_config_loaded(
        &self,
        generation: u64,
        path: Option<&Path>,
        source: Option<&str>,
    ) {
        let state = self.state.load();
        // 照样生效、值得知道的写法（见 `config::warnings`），配置每生效一次各记一条
        // What takes effect all the same yet is worth knowing (see `config::warnings`), each
        // logged every time a configuration takes effect
        for warning in &state.pipeline.warnings {
            tracing::warn!(%warning, "configuration warning");
        }
        // 改了只在启动时读的设置，要重启才生效（见 `GlobalSettings::restart_pending`）：面板之外也记一条 error，没开面板、
        // 默认日志级别下也看得见
        // Settings read at startup alone were changed, taking a restart to apply (see
        // `GlobalSettings::restart_pending`): an error is logged besides the panel, to be seen
        // without one at the default log level too
        let restart_pending = state
            .pipeline
            .settings
            .restart_pending(&self.running_settings);
        if !restart_pending.is_empty() {
            tracing::error!(
                settings = %restart_pending.join(", "),
                "configuration settings changed, taking effect only after a restart"
            );
        }
        if let Some(observer) = &self.observer {
            let config = &state.pipeline;
            // 没有 pipeline 时请求报的是 `NO_PIPELINE` / With no pipelines requests report `NO_PIPELINE`
            let pipelines: Vec<&str> = if config.pipelines.is_empty() {
                vec![super::pipeline::NO_PIPELINE]
            } else {
                config
                    .pipelines
                    .iter()
                    .map(|pipeline| &*pipeline.id)
                    .collect()
            };
            let rules: Vec<(&str, &str)> = config
                .pipelines
                .iter()
                .flat_map(|pipeline| {
                    pipeline
                        .rules
                        .iter()
                        .map(|rule| (&*pipeline.id, &*rule.name))
                })
                .collect();
            let upstreams: Vec<_> = super::upstream::upstreams(config).into_iter().collect();
            observer.config_loaded(&ConfigLoaded {
                path,
                generation,
                source,
                restart_pending: &restart_pending,
                warnings: &config.warnings,
                pipelines: &pipelines,
                rules: &rules,
                upstreams: &upstreams,
            });
        }
    }

    /// Report to the observer that reloading `path` failed with `error` and
    /// the previous configuration stays active: the error with its cause chain
    /// and, when it refused the configuration for its problems, each of them
    /// (see `config::Problems`).
    /// 告诉观察者重载 `path` 因为 `error` 失败、之前的配置还在用：错误连同原因链，因为配置有问题被拒时还有逐条的问题
    /// （见 `config::Problems`）。
    pub fn notify_config_reload_failed(&self, path: &Path, error: &anyhow::Error) {
        if let Some(observer) = &self.observer {
            observer.config_reload_failed(&ConfigReloadFailed {
                path,
                error: &format!("{error:#}"),
                problems: crate::config::Problems::coded(error),
            });
        }
    }
}
