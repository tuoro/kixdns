//! 只服务本地客户端（`settings.local_clients_only`，默认关）：三个监听口收下报文或连接时先看来源地址在不在本机网段里，
//! 不在就什么都不回——UDP 直接丢掉，TCP 和入站 DoH 在接受连接以后、读到任何数据（DoH 还要 TLS 握手）之前就关掉。来源先把
//! IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）还原成 IPv4 再判。
//!
//! 「本地」是这些：IPv4 的环回 127.0.0.0/8、链路本地 169.254.0.0/16、私有地址 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16
//! 和运营商级 NAT 共享地址 100.64.0.0/10（Tailscale 用它），IPv6 的环回 ::1、链路本地 fe80::/10 和唯一本地 fc00::/7，
//! 再加上本机各个网卡上配着的网段（IPv4 按地址和子网掩码算；IPv6 按地址和前缀长度算，比 /64 还细的按它所在的 /64 算，
//! 见 `socket_utils::local_networks`：有状态 DHCPv6 给本机的是 /128，局域网里别的主机用的是同一个 /64 里的地址；
//! 局域网里用公网 IPv6 地址的主机、本机网卡上的公网 IPv4 子网也算本地）。未指定地址（0.0.0.0、::）、组播和其他一律不算。
//!
//! 本机网段在启动时读一次（见 `socket_utils::local_networks`）；碰到一个不在里面的来源、距上次读取又过了 10 秒以上，就再读
//! 一次重判：运营商换了 IPv6 前缀也跟得上，公网上的扫描最多每 10 秒让它读一次。读到的网段在各 worker 之间共享，判断时只
//! load 一次，不加锁也不分配（见 [`LocalClients::accepts`]）。被拒的查询记一条告警，最多每分钟一条（见 `sparse_log`）。
//!
//! It only serves local clients (`settings.local_clients_only`, off by default): each of the three
//! listeners looks at where a message or a connection comes from before taking it, and nothing is
//! answered to what is not on this machine's networks -- a UDP datagram is dropped, and a TCP or
//! inbound DoH connection is closed after being accepted and before any data is read (or, for DoH,
//! the TLS handshake begins). A source that is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is
//! taken as the IPv4 address first.
//!
//! Local is: IPv4 loopback 127.0.0.0/8, link-local 169.254.0.0/16, private 10.0.0.0/8, 172.16.0.0/12
//! and 192.168.0.0/16, and carrier-grade NAT's shared 100.64.0.0/10 (Tailscale uses it); IPv6
//! loopback ::1, link-local fe80::/10 and unique local fc00::/7; and the networks configured on this
//! machine's interfaces (IPv4 by its address and netmask; IPv6 by its address and prefix length,
//! anything finer than a /64 taken as its /64, see `socket_utils::local_networks`: stateful DHCPv6
//! gives this machine a /128 while the other hosts of the local network use addresses of that same
//! /64; hosts of the local network on public IPv6 addresses and public IPv4 subnets of a local
//! interface count too). Unspecified addresses (0.0.0.0, ::), multicast and everything else do not.
//!
//! The networks are read once at startup (see `socket_utils::local_networks`), and again when a
//! source is not among them and 10 s have passed since the last read: an operator changing the IPv6
//! prefix is followed, and a scan from the Internet makes it read once per 10 s at most. What was
//! read is shared by every worker, and deciding takes one load, no lock and no allocation (see
//! [`LocalClients::accepts`]). A refused query is logged as a warning, at most one a minute (see
//! `sparse_log`).

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use tracing::warn;

use crate::sparse_log::Sparse;

/// 距上次读取多久才再读一次本机网卡上的网段 / How long since the last read before the machine's networks are read again
const REREAD_EVERY_MS: u64 = 10_000;

/// 被拒查询的告警最多这么久一条 / At most one warning this far apart for the queries refused
const WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// 只服务本地客户端的开关和它按的判断（见模块文档）/ The switch for serving local clients alone, and what
/// it decides by (see the module documentation)
pub(crate) struct LocalClients {
    /// 开关，重载即生效（见 `Engine::apply_config`）/ The switch, applied on a reload (see `Engine::apply_config`)
    enabled: AtomicBool,
    /// 本机网卡上的网段，启动时读、之后隔一阵重读（见 [`Self::reread_networks_if_due`]）
    /// The networks on this machine's interfaces, read at startup and again now and then (see
    /// [`Self::reread_networks_if_due`])
    networks: ArcSwap<Vec<IpNet>>,
    /// 上次读的时刻，进程启动以来的毫秒数 / When they were last read, in milliseconds since the process started
    read_at: AtomicU64,
    /// 上次记一条告警以来拒了几个 / How many were refused since the last warning
    refused: AtomicU64,
    /// 告警的节流：每分钟最多一条 / The warning's throttle: one a minute at most
    warnings: Sparse,
    /// 读网段的办法，测试能换成自己的 / How the networks are read, which the tests replace with their own
    read: fn() -> Vec<IpNet>,
    /// 测试注入的判断，生产里是 None / A decision the tests put in, None in production
    #[cfg(test)]
    classify: Option<Box<dyn Fn(IpAddr) -> bool + Send + Sync>>,
}

impl LocalClients {
    /// 按启动时的开关建，本机网卡上的网段现在读一次 / Built with the switch as it starts, reading the machine's networks now
    pub(crate) fn new(enabled: bool) -> Self {
        Self::with_reader(enabled, crate::socket_utils::local_networks)
    }

    fn with_reader(enabled: bool, read: fn() -> Vec<IpNet>) -> Self {
        let networks = read();
        Self {
            enabled: AtomicBool::new(enabled),
            networks: ArcSwap::from_pointee(networks),
            read_at: AtomicU64::new(crate::sparse_log::since_start()),
            refused: AtomicU64::new(0),
            warnings: Sparse::every(WARN_EVERY),
            read,
            #[cfg(test)]
            classify: None,
        }
    }

    /// 开关换成 `enabled`：重载改了设置时跟着走 / The switch set to `enabled`, following a reload that changes the setting
    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// `client` 能不能接：开关关着时总能（只多这一次布尔判断）；开着时只有本地客户端能。不是本地的什么都不回，只记一条
    /// 告警（见 [`Self::refused`]），`transport` 是查询经由的传输，写进告警里
    /// Whether `client` is taken: always with the switch off (one boolean check and no more), and
    /// only for a local client with it on. What is not local is answered nothing, only a warning
    /// logged (see [`Self::refused`]), `transport` being the transport the query came over, named
    /// in the warning
    #[inline]
    pub(crate) fn accepts(&self, client: IpAddr, transport: &'static str) -> bool {
        if !self.enabled.load(Ordering::Relaxed) || self.is_local(client) {
            return true;
        }
        self.refused(client, transport);
        false
    }

    /// `client` 是不是本地客户端：固定的那些地址段，或者本机网卡上配着的网段。IPv4 映射的 IPv6 地址先还原成 IPv4。
    /// 本地来源不读钟：判断只有几次前缀比较，钟只在不是本地、要看该不该重读网段时才读
    /// Whether `client` is a local client: one of the fixed address ranges, or a network configured on
    /// this machine's interfaces. An IPv4-mapped IPv6 address is taken as its IPv4 address first. A
    /// local source reads no clock: deciding is a few prefix comparisons, and the clock is read only
    /// for what is not local, to tell whether the networks are due to be read again
    #[inline]
    fn is_local(&self, client: IpAddr) -> bool {
        self.judge(client, crate::sparse_log::since_start)
    }

    /// 同 [`Self::is_local`]，时刻由调用者给（测试能往前拨）/ As [`Self::is_local`] with the moment given by
    /// the caller (which tests move forward)
    #[cfg(test)]
    fn is_local_at(&self, client: IpAddr, now_ms: u64) -> bool {
        self.judge(client, || now_ms)
    }

    /// 判断本身：`now` 只在不是本地时才调用 / The decision itself, `now` called only for what is not local
    #[inline]
    fn judge(&self, client: IpAddr, now: impl FnOnce() -> u64) -> bool {
        let client = client.to_canonical();
        #[cfg(test)]
        if let Some(classify) = &self.classify {
            return classify(client);
        }
        if is_local_network_address(client) || self.in_networks(client) {
            return true;
        }
        // 不在读到的网段里：隔了 10 秒以上就再读一次本机网卡，重判 / Not among the networks read: with 10 s
        // gone since the last read, they are read again and the source judged again
        self.reread_networks_if_due(now()) && self.in_networks(client)
    }

    /// `client` 在不在读到的本机网段里：只 load 一次，不加锁、不分配 / Whether `client` is among the networks
    /// read: one load, no lock, no allocation
    fn in_networks(&self, client: IpAddr) -> bool {
        let networks = self.networks.load();
        networks.iter().any(|network| network.contains(&client))
    }

    /// 距上次读取隔了 10 秒以上就再读一次本机网卡上的网段，读过了返回 true。几个 worker 同时碰上时只有一个去读，别的照样
    /// 当作不在本地：公网上的扫描最多每 10 秒让它读一次
    /// With 10 s gone since the last read the machine's networks are read again, and true is given when
    /// they were. Workers meeting this together have one of them read, the others taking the source as
    /// not local all the same: a scan from the Internet makes it read once per 10 s at most
    fn reread_networks_if_due(&self, now_ms: u64) -> bool {
        let last = self.read_at.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) < REREAD_EVERY_MS
            || self
                .read_at
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        let networks = (self.read)();
        self.networks.store(Arc::new(networks));
        true
    }

    /// 拒了一个来源：记下个数，隔一分钟以上才记一条告警，写明这段时间拒了几个、最近一个来源地址和协议
    /// One source refused: it is counted, and a warning is logged once a minute at most, saying how
    /// many were refused meanwhile and naming the latest source and transport
    fn refused(&self, client: IpAddr, transport: &'static str) {
        let refused = self.refused.fetch_add(1, Ordering::Relaxed) + 1;
        // 和 `warn_sparse!` 一样：不记时什么都不做，不读钟 / As `warn_sparse!`: nothing when not logged, no clock read
        if !tracing::enabled!(tracing::Level::WARN) || self.warnings.due().is_none() {
            return;
        }
        self.refused.store(0, Ordering::Relaxed);
        warn!(
            event = "non_local_client",
            refused,
            client = %client,
            transport,
            "dropped a query from a non-local client (settings.local_clients_only)"
        );
    }
}

/// 固定的那些本机地址段（见模块文档）：IPv4 的环回、链路本地、私有地址和运营商级 NAT，IPv6 的环回、链路本地和唯一本地。
/// 未指定地址（0.0.0.0、::）、组播和别的都不算
/// The fixed local address ranges (see the module documentation): IPv4 loopback, link-local, private
/// and carrier-grade NAT; IPv6 loopback, link-local and unique local. Unspecified addresses
/// (0.0.0.0, ::), multicast and anything else are not
fn is_local_network_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_loopback()
                || address.is_link_local()
                || address.is_private()
                // 运营商级 NAT 的共享地址段 100.64.0.0/10，Tailscale 用它 / Carrier-grade NAT's shared
                // 100.64.0.0/10, which Tailscale uses
                || (first == 100 && (64..128).contains(&second))
        }
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            address.is_loopback()
                // fe80::/10 链路本地 / link-local
                || first & 0xffc0 == 0xfe80
                // fc00::/7 唯一本地 / unique local
                || first & 0xfe00 == 0xfc00
        }
    }
}

#[cfg(test)]
impl LocalClients {
    /// 判断由测试给定：来源在不在本地由 `classify` 说了算，不读本机网卡
    /// The decision is the test's: `classify` says whether a source is local, and the machine's
    /// interfaces are not read
    pub(crate) fn for_tests(
        enabled: bool,
        classify: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        let mut clients = Self::with_reader(enabled, Vec::new);
        clients.classify = Some(Box::new(classify));
        clients
    }

    /// 本机网卡上的网段由测试给定，不读真的网卡 / The networks on this machine's interfaces are the test's,
    /// the real ones not read
    pub(crate) fn with_networks(enabled: bool, networks: impl IntoIterator<Item = IpNet>) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            networks: ArcSwap::from_pointee(networks.into_iter().collect()),
            read_at: AtomicU64::new(crate::sparse_log::since_start()),
            refused: AtomicU64::new(0),
            warnings: Sparse::every(WARN_EVERY),
            read: Vec::new,
            classify: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::AtomicU64;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an IP address")
    }

    /// 固定的地址段各按自己的边界判：每一段里头的算，紧挨着外面的不算，未指定地址和组播都不算
    /// Each fixed range is judged by its own edges: inside counts, just outside does not, and
    /// unspecified addresses and multicast do not either
    #[test]
    fn every_fixed_range_is_judged_by_its_edges() {
        for (text, local) in [
            // IPv4 环回 127.0.0.0/8 / IPv4 loopback
            ("127.0.0.1", true),
            ("127.255.255.255", true),
            ("126.255.255.255", false),
            ("128.0.0.0", false),
            // IPv4 链路本地 169.254.0.0/16 / IPv4 link-local
            ("169.254.0.1", true),
            ("169.254.255.255", true),
            ("169.253.255.255", false),
            ("169.255.0.0", false),
            // IPv4 私有 10.0.0.0/8 / IPv4 private
            ("10.0.0.1", true),
            ("10.255.255.255", true),
            ("9.255.255.255", false),
            ("11.0.0.0", false),
            // IPv4 私有 172.16.0.0/12 / IPv4 private
            ("172.16.0.0", true),
            ("172.16.0.1", true),
            ("172.31.255.255", true),
            ("172.15.255.255", false),
            ("172.32.0.0", false),
            // IPv4 私有 192.168.0.0/16 / IPv4 private
            ("192.168.0.1", true),
            ("192.168.255.255", true),
            ("192.167.255.255", false),
            ("192.169.0.0", false),
            // 运营商级 NAT 100.64.0.0/10 / Carrier-grade NAT
            ("100.64.0.0", true),
            ("100.100.100.100", true),
            ("100.127.255.255", true),
            ("100.63.255.255", false),
            ("100.128.0.0", false),
            // IPv6 环回 / IPv6 loopback
            ("::1", true),
            ("::2", false),
            // IPv6 链路本地 fe80::/10 / IPv6 link-local
            ("fe80::1", true),
            ("febf:ffff::1", true),
            ("fe7f:ffff::1", false),
            ("fec0::1", false),
            // IPv6 唯一本地 fc00::/7 / IPv6 unique local
            ("fc00::1", true),
            ("fdff:ffff::1", true),
            ("fbff:ffff::1", false),
            ("fe00::1", false),
            // 未指定地址、组播、公网地址和文档地址段都不算 / Unspecified, multicast, public and
            // documentation addresses do not
            ("0.0.0.0", false),
            ("::", false),
            ("224.0.0.1", false),
            ("239.255.255.255", false),
            ("ff02::1", false),
            ("203.0.113.7", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(
                is_local_network_address(address(text)),
                local,
                "{text} should {}be local",
                if local { "" } else { "not " }
            );
        }
    }

    /// IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）先还原成 IPv4 再判：内网的算本地，公网的不算
    /// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is taken as its IPv4 address first: one on a
    /// local network counts, a public one does not
    #[test]
    fn an_ipv4_mapped_ipv6_address_is_judged_as_that_ipv4() {
        let clients = LocalClients::with_networks(true, Vec::new());
        for (text, local) in [
            ("::ffff:192.168.1.1", true),
            ("::ffff:10.0.0.1", true),
            ("::ffff:100.64.0.1", true),
            ("::ffff:127.0.0.1", true),
            ("::ffff:203.0.113.7", false),
            ("::ffff:198.51.100.7", false),
        ] {
            assert_eq!(
                clients.accepts(address(text), "udp"),
                local,
                "{text} should {}be local",
                if local { "" } else { "not " }
            );
        }
    }

    /// 本机网卡上配着的网段也算本地：里面的是，紧挨着外面的不是；IPv6 按真实的前缀长度，不比 /64 细的照它自己的（比 /64
    /// 细的按 /64 算，见 `socket_utils::local_networks`），同一个 /64 里的主机都算
    /// The networks configured on this machine's interfaces count too: inside is local, just outside
    /// is not; IPv6 by its real prefix length, one no finer than a /64 as it is (anything finer taken
    /// as its /64, see `socket_utils::local_networks`), so every host of one /64 counts
    #[test]
    fn the_networks_of_the_interfaces_count_as_local() {
        let clients = LocalClients::with_networks(
            true,
            [
                "203.0.113.0/28",
                "2001:db8:1::/48",
                "2001:db8:100::/56",
                "2001:db8:200::/64",
            ]
            .map(|text| text.parse().expect("a network")),
        );
        for (text, local) in [
            ("203.0.113.0", true),
            ("203.0.113.15", true),
            ("203.0.113.16", false),
            ("203.0.113.255", false),
            ("2001:db8:1::1", true),
            ("2001:db8:1:ffff::1", true),
            ("2001:db8:2::1", false),
            ("2001:db8:100::1", true),
            ("2001:db8:100:ff::1", true),
            ("2001:db8:101::1", false),
            ("2001:db8:200::1", true),
            ("2001:db8:200:0:ffff::1", true),
            ("2001:db8:200:1::1", false),
            ("2001:db8:201::1", false),
        ] {
            assert_eq!(
                clients.accepts(address(text), "udp"),
                local,
                "{text} should {}be local",
                if local { "" } else { "not " }
            );
        }
    }

    /// 开关关着时只多一次布尔判断：判断说什么都不作数，谁问都照常接
    /// With the switch off there is one boolean check and no more: whatever the decision says, every
    /// source is taken
    #[test]
    fn nothing_is_refused_with_the_switch_off() {
        let clients = LocalClients::for_tests(false, |_| false);
        for text in ["203.0.113.7", "2001:db8::1", "192.168.1.1", "::1"] {
            assert!(clients.accepts(address(text), "udp"), "{text}");
        }
    }

    /// 开关开着时，判断说不是本地就什么都不接 / With the switch on, what the decision calls not local is not taken
    #[test]
    fn what_is_not_local_is_refused_with_the_switch_on() {
        let clients = LocalClients::for_tests(true, |client| client == address("192.168.1.1"));
        assert!(clients.accepts(address("192.168.1.1"), "tcp"));
        assert!(!clients.accepts(address("203.0.113.7"), "tcp"));
    }

    /// 不在读到的网段里的来源隔 10 秒以上才让再读一次本机网卡：这之间问几次都不读，读到的网段换过以后就按新的判
    /// A source not among the networks read makes them read again only after 10 s: in between they
    /// are not read however often it is asked, and once what is read has changed the source is judged
    /// by the new networks
    #[test]
    fn the_networks_are_read_again_ten_seconds_after_the_last_read() {
        static READS: AtomicU64 = AtomicU64::new(0);
        fn reading() -> Vec<IpNet> {
            // 头一次（启动时）读不到什么，之后读到一个网段 / Nothing at first (at startup), a network from then on
            if READS.fetch_add(1, Ordering::Relaxed) == 0 {
                Vec::new()
            } else {
                vec!["203.0.113.0/24".parse().expect("a network")]
            }
        }

        let clients = LocalClients::with_reader(true, reading);
        let start = clients.read_at.load(Ordering::Relaxed);
        assert_eq!(READS.load(Ordering::Relaxed), 1, "read once at startup");
        let client = address("203.0.113.7");
        assert!(!clients.is_local_at(client, start));
        assert!(!clients.is_local_at(client, start + REREAD_EVERY_MS - 1));
        assert_eq!(READS.load(Ordering::Relaxed), 1, "not read within 10 s");
        assert!(clients.is_local_at(client, start + REREAD_EVERY_MS));
        assert_eq!(READS.load(Ordering::Relaxed), 2, "read again after 10 s");
        assert!(clients.is_local_at(client, start + REREAD_EVERY_MS + 1));
        assert_eq!(READS.load(Ordering::Relaxed), 2, "not read again at once");
    }

    /// 固定的地址段不读也不等：判的是本机的环回，网段一个也没读过也照样算
    /// The fixed ranges neither read nor wait: loopback counts without any network read
    #[test]
    fn the_fixed_ranges_do_not_need_the_networks() {
        static READS: AtomicU64 = AtomicU64::new(0);
        fn reading() -> Vec<IpNet> {
            READS.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        }

        let clients = LocalClients::with_reader(true, reading);
        let start = clients.read_at.load(Ordering::Relaxed);
        assert!(clients.is_local_at(IpAddr::V4(Ipv4Addr::LOCALHOST), start));
        assert!(clients.is_local_at(IpAddr::V6(Ipv6Addr::LOCALHOST), start));
        assert_eq!(READS.load(Ordering::Relaxed), 1, "the one read at startup");
    }
}
