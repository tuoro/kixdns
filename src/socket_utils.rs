// Socket utility functions with safe wrappers for FFI calls
// Socket 工具函数，为 FFI 调用提供安全封装

use socket2::Socket;
use std::io;
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
use std::os::fd::AsRawFd;

/// How long an accept loop waits after an accept error before accepting again.
///
/// An accept loop must not end on an error: the listener would stop for good
/// while the process lives on (UDP still answers), so nothing restarts it.
/// Running out of descriptors or memory lasts a while, so the loop backs off
/// 100 ms instead of spinning; other errors (a peer that reset before the
/// accept, for instance) wait 10 ms, short enough not to matter and long enough
/// not to spin on an error that keeps coming back.
///
/// 接受连接出错以后，等多久再接着接受。接受循环不能因为出错就退出：监听口会从此停掉，进程却还活着
/// （UDP 照答），没有谁会把它重启。句柄、内存用光会持续一阵，等 100 毫秒，不空转；别的错误（对端在
/// 接受前就断了等）等 10 毫秒，短到无所谓，又不会在反复出现的错误上空转。
pub fn accept_retry_delay(err: &io::Error) -> Duration {
    #[cfg(unix)]
    let exhausted = matches!(
        err.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    );
    // WSAEMFILE, WSAENOBUFS
    #[cfg(windows)]
    let exhausted = matches!(err.raw_os_error(), Some(10024 | 10055));
    #[cfg(not(any(unix, windows)))]
    let exhausted = {
        let _ = err;
        true
    };
    if exhausted {
        Duration::from_millis(100)
    } else {
        Duration::from_millis(10)
    }
}

/// UDP socket 收发缓冲平时的大小：监听口和上游的 UDP 池都设成这么大，负载高时不至于丢包
/// The usual size of a UDP socket's send and receive buffers, set on the listening sockets and
/// the upstream UDP pool alike so that load does not drop datagrams
pub const UDP_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// 系统不许 [`UDP_BUFFER_SIZE`] 时退到的大小：FreeBSD 默认的 `kern.ipc.maxsockbuf` 只有 2 MiB
/// The size fallen back to where the system refuses [`UDP_BUFFER_SIZE`]: FreeBSD's default
/// `kern.ipc.maxsockbuf` is 2 MiB
const UDP_BUFFER_FALLBACK: usize = 1024 * 1024;

/// 把 UDP socket 的收发缓冲设成 [`UDP_BUFFER_SIZE`]；系统不许就退到 [`UDP_BUFFER_FALLBACK`]，再不许就留着系统默认的。
/// 不许时整个进程只记一条 warn：上游的 UDP 池每发几十个查询就换一个 socket，每个都记就一直在记。Linux 上被系统截短时
/// 记一条 info
/// Sets a UDP socket's send and receive buffers to [`UDP_BUFFER_SIZE`]; where the system refuses
/// that, to [`UDP_BUFFER_FALLBACK`], and failing that the system's default stays. A refusal logs
/// one warn for the whole process: the upstream UDP pool replaces a socket every few dozen
/// queries, and logging each would log all along. On Linux a size the system cut logs one info
pub fn set_udp_buffers(socket: &Socket) {
    static REFUSED: std::sync::Once = std::sync::Once::new();
    set_udp_buffer(&REFUSED, "receive", |size| {
        socket.set_recv_buffer_size(size)
    });
    set_udp_buffer(&REFUSED, "send", |size| socket.set_send_buffer_size(size));
    // Linux 不拒绝，只悄悄按 net.core.rmem_max、wmem_max 截短，默认 212992，接收的放得下四百多个小查询：头一个 socket 上
    // 看一眼实际拿到多少，截短了说一次。不用 SO_RCVBUFFORCE 越过上限：那要 CAP_NET_ADMIN，systemd unit 和 Docker 默认
    // 都不给，有的只是以 root 运行的路由器，那里内存最紧，也最用不着（量过：每秒十几万个未命中成拨到时才丢得出包）
    // Linux refuses nothing and quietly cuts the size to net.core.rmem_max and wmem_max, 212992
    // by default, the receive buffer then holding four hundred odd small queries: the first
    // socket is looked at for what it really got, and a cut is told once. SO_RCVBUFFORCE would
    // go past the limit but needs CAP_NET_ADMIN, which neither the systemd unit nor Docker
    // grants by default; only a router running as root has it, where memory is tightest and the
    // need least (measured: datagrams drop only with over a hundred thousand misses a second
    // arriving in bursts)
    #[cfg(target_os = "linux")]
    {
        static LOOKED: std::sync::Once = std::sync::Once::new();
        LOOKED.call_once(|| {
            // 内核把设的值翻倍当上限，读回来的是翻倍以后的 / The kernel doubles what is set for its limit, and that is what reads back
            let got = |size: io::Result<usize>| size.map_or(UDP_BUFFER_SIZE, |size| size / 2);
            let receive = got(socket.recv_buffer_size());
            let send = got(socket.send_buffer_size());
            if receive < UDP_BUFFER_SIZE || send < UDP_BUFFER_SIZE {
                tracing::info!(
                    receive,
                    send,
                    "the system cuts the UDP buffers (bytes) below the 4 MiB asked for; net.core.rmem_max and net.core.wmem_max at 4194304 lift that"
                );
            }
        });
    }
}

/// 用 `set` 设 `side` 那一边的缓冲（见 [`set_udp_buffers`]），不许时经 `refused` 只记一次
/// Sets the `side` buffer through `set` (see [`set_udp_buffers`]), a refusal logged once through
/// `refused`
fn set_udp_buffer(refused: &std::sync::Once, side: &str, set: impl Fn(usize) -> io::Result<()>) {
    let Err(error) = set(UDP_BUFFER_SIZE) else {
        return;
    };
    let using = if set(UDP_BUFFER_FALLBACK).is_ok() {
        "1 MiB"
    } else {
        "the system's default"
    };
    refused.call_once(|| {
        tracing::warn!(%error, "the system refuses a 4 MiB UDP {side} buffer, using {using}");
    });
}

#[cfg(test)]
mod udp_buffer_tests {
    use super::*;

    /// 系统不许 4 MiB 时退到 1 MiB，1 MiB 也不许就留着系统默认的；不许只记一条 warn，多少个 socket 都一样
    /// Where the system refuses 4 MiB it falls back to 1 MiB, and with 1 MiB refused too the
    /// system's default stays; a refusal logs one warn, however many sockets there are
    #[test]
    fn a_refused_udp_buffer_falls_back_and_is_logged_once() {
        let tried = std::sync::Mutex::new(Vec::new());
        let allowing = |most: usize| {
            let tried = &tried;
            move |size: usize| {
                tried.lock().unwrap().push(size);
                if size <= most {
                    Ok(())
                } else {
                    Err(io::Error::other("no buffer space"))
                }
            }
        };
        let refused = std::sync::Once::new();
        let (warnings, guard) = crate::engine::test_support::Warnings::capture();
        set_udp_buffer(&refused, "receive", allowing(UDP_BUFFER_SIZE));
        set_udp_buffer(&refused, "receive", allowing(2 * 1024 * 1024));
        set_udp_buffer(&refused, "send", allowing(0));
        set_udp_buffer(&refused, "receive", allowing(2 * 1024 * 1024));
        drop(guard);
        assert_eq!(
            *tried.lock().unwrap(),
            [
                UDP_BUFFER_SIZE,
                UDP_BUFFER_SIZE,
                UDP_BUFFER_FALLBACK,
                UDP_BUFFER_SIZE,
                UDP_BUFFER_FALLBACK,
                UDP_BUFFER_SIZE,
                UDP_BUFFER_FALLBACK
            ]
        );
        let lines = warnings.lines();
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert!(
            lines[0].contains("refuses a 4 MiB UDP receive buffer, using 1 MiB"),
            "{}",
            lines[0]
        );
    }
}

/// 内核会不会把同一个端口上收到的报文分给绑在上面的几个 UDP socket：Linux 的 SO_REUSEPORT、FreeBSD 的 SO_REUSEPORT_LB
/// 按来源哈希分；macOS、OpenBSD、NetBSD 的 SO_REUSEPORT 只让几个 socket 绑上同一个端口，单播报文都进其中一个，Windows
/// 没有这样的选项。分不了的系统上几个 worker 各绑一个 socket 只会有一个在干活，所以共用一个
/// Whether the kernel spreads the datagrams arriving at a port over the UDP sockets bound to it:
/// Linux's SO_REUSEPORT and FreeBSD's SO_REUSEPORT_LB spread them by a hash of the source;
/// macOS's, OpenBSD's and NetBSD's SO_REUSEPORT only lets several sockets bind one port, every
/// unicast datagram going to one of them, and Windows has no such option. Where they are not
/// spread, workers each binding a socket would leave all but one idle, so they share one
pub const SPREADS_DATAGRAMS: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd"
));

/// 让内核把报文分给同一个端口上的几个 socket（见 [`SPREADS_DATAGRAMS`]），在绑定之前调用
/// Has the kernel spread the datagrams over the sockets on one port (see
/// [`SPREADS_DATAGRAMS`]), called before binding
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
pub fn spread_datagrams(socket: &Socket) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    let option = libc::SO_REUSEPORT_LB;
    #[cfg(not(target_os = "freebsd"))]
    let option = libc::SO_REUSEPORT;
    let on: libc::c_int = 1;
    // SAFETY: the option value is a valid c_int for the call, which only reads it
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of_val(&on) as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 分不了的系统上只绑一个 socket，什么也不用做 / Where datagrams are not spread only one socket is
/// bound, and nothing needs doing
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
pub fn spread_datagrams(_socket: &Socket) -> io::Result<()> {
    Ok(())
}

/// 同一个端口上的几个 socket 里，报文只在先绑定的 `sockets` 个之间一个一个随机分，不看来源；`socket` 是其中任何一个，
/// 都绑定以后调用，再调用一次就换成新的个数。内核自己按来源哈希分给所有 socket，一个来源端口的查询只进一个：来源少时分
/// 不匀，只有一个来源时别的 worker 都闲着。DNS 的 UDP 查询之间没有状态，谁答都一样。装不上时（4.5 以前的内核）内核照旧
/// 按来源分
/// Has the datagrams spread one by one at random over the first `sockets` sockets bound on one
/// port, whatever their source; `socket` is any of them, this is called once all are bound, and
/// calling it again changes the count. Left alone the kernel hashes the source over all of
/// them, one source port's queries all reaching one socket: uneven with few sources, and with a
/// single one every other worker idle. DNS queries over UDP share no state, so any worker may
/// answer. Where it cannot be attached (kernels before 4.5) the kernel hashes as before
#[cfg(target_os = "linux")]
pub fn spread_over_first(socket: &std::net::UdpSocket, sockets: usize) -> io::Result<()> {
    let step = |code, k| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    // A = 随机数；A %= sockets；返回 A / A = a random number; A %= sockets; return A
    let mut pick = [
        step(
            libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
            (libc::SKF_AD_OFF + libc::SKF_AD_RANDOM) as u32,
        ),
        step(libc::BPF_ALU | libc::BPF_MOD | libc::BPF_K, sockets as u32),
        step(libc::BPF_RET | libc::BPF_A, 0),
    ];
    let program = libc::sock_fprog {
        len: pick.len() as u16,
        filter: pick.as_mut_ptr(),
    };
    // SAFETY: the program and its steps are valid for the call, which only reads them
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            (&program as *const libc::sock_fprog).cast(),
            std::mem::size_of_val(&program) as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 别的系统上分给谁改不了 / Other systems give no say over who gets a datagram
#[cfg(not(target_os = "linux"))]
pub fn spread_over_first(_socket: &std::net::UdpSocket, _sockets: usize) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// 调用它的线程到现在用了多少 CPU 时间；读不到的系统上是零
/// How much CPU time the calling thread has used so far; zero where that cannot be read
pub fn thread_cpu_time() -> Duration {
    #[cfg(target_os = "linux")]
    {
        let mut used = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `used` is a valid timespec for the call to write
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut used) } == 0 {
            return Duration::new(used.tv_sec as u64, used.tv_nsec as u32);
        }
    }
    Duration::ZERO
}

/// 这个 socket 的 SO_MEMINFO：按 `SK_MEMINFO_*` 排的各项内存计数，只要到丢包数这一项，内核按给的长度填；读不到时是
/// None。丢包数和接收缓冲都从这一次读里取
/// This socket's SO_MEMINFO: its memory counts in `SK_MEMINFO_*` order, only as far as the drops,
/// the kernel filling what the length allows; None when it cannot be read. The drops and the
/// receive buffer are both taken from this one read
#[cfg(target_os = "linux")]
fn udp_meminfo(
    socket: &tokio::net::UdpSocket,
) -> Option<[u32; libc::SK_MEMINFO_DROPS as usize + 1]> {
    let mut info = [0u32; libc::SK_MEMINFO_DROPS as usize + 1];
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: the buffer and its length are valid for the call, which only writes within them
    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (ret == 0).then_some(info)
}

/// 这个 socket 因为接收缓冲满丢过多少报文；读不到时是 None
/// How many datagrams this socket has dropped for a full receive buffer; None when that cannot be read
#[cfg(target_os = "linux")]
pub fn udp_receive_drops(socket: &tokio::net::UdpSocket) -> Option<u32> {
    udp_meminfo(socket).map(|info| info[libc::SK_MEMINFO_DROPS as usize])
}

/// 这个 socket 的接收缓冲现在记着多少字节、最多记多少（内核翻过倍的大小）；读不到时是 None
/// How many bytes this socket's receive buffer is charged with now and at most (the size the
/// kernel doubled); None when that cannot be read
#[cfg(target_os = "linux")]
pub fn udp_receive_queue(socket: &tokio::net::UdpSocket) -> Option<(u32, u32)> {
    udp_meminfo(socket).map(|info| {
        (
            info[libc::SK_MEMINFO_RMEM_ALLOC as usize],
            info[libc::SK_MEMINFO_RCVBUF as usize],
        )
    })
}

/// 别的系统读不到，接收缓冲就一直不收小 / Other systems cannot read it, so the receive buffer never shrinks there
#[cfg(not(target_os = "linux"))]
pub fn udp_receive_drops(_socket: &tokio::net::UdpSocket) -> Option<u32> {
    None
}

/// 本机网卡上公网 IPv6 地址所在的 /64（地址的高 64 位），去重排好；读不到时是空的。流控用它认出和内核在同一个网段上的主机
/// The /64s (the high 64 bits) of the global IPv6 addresses on this machine's interfaces,
/// sorted without repeats; empty when they cannot be read. Flow control tells the hosts on the
/// kernel's own network by them
pub fn local_ipv6_networks() -> Vec<u64> {
    global_networks(
        local_addresses()
            .into_iter()
            .filter_map(|(address, _)| match address {
                std::net::IpAddr::V6(address) => Some(address),
                std::net::IpAddr::V4(_) => None,
            }),
    )
}

/// 这些地址里公网的（2000::/3）所在的 /64，去重排好 / The /64s of those addresses that are global
/// (2000::/3), sorted without repeats
fn global_networks(addresses: impl IntoIterator<Item = std::net::Ipv6Addr>) -> Vec<u64> {
    let mut networks: Vec<u64> = addresses
        .into_iter()
        .filter(|ip| ip.segments()[0] & 0xe000 == 0x2000)
        .map(|ip| (u128::from(ip) >> 64) as u64)
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

/// 本机网卡上配着的网段，IPv4 和 IPv6 都有：IPv4 按地址和子网掩码算，IPv6 按地址和前缀长度算（比 /64 还细的按它所在的
/// /64 算，见 [`networks_of`]），截掉主机位以后去重排好；读不到时是空的。`settings.local_clients_only` 靠它认出本地客户端，
/// 本机网卡上的公网子网也算
/// The networks configured on this machine's interfaces, IPv4 and IPv6 alike: IPv4 by its address
/// and netmask, IPv6 by its address and prefix length (anything finer than a /64 taken as its /64,
/// see [`networks_of`]), host bits cut off, sorted without repeats; empty when they cannot be
/// read. `settings.local_clients_only` knows a local client by them, public subnets of a local
/// interface included
pub fn local_networks() -> Vec<ipnet::IpNet> {
    networks_of(local_addresses())
}

/// 地址连同前缀长度换成截好的网段，去重排好。IPv6 的前缀比 /64 还细的按它所在的 /64 算：有状态 DHCPv6 给本机的是一个
/// /128，前缀只盖住它自己，而局域网里别的主机用的是同一个 /64 里的公网地址，按 /128 算就把它们都挡在外面了；流控认同网段
/// 主机也是按 /64（见 [`local_ipv6_networks`]）。IPv4 和前缀不比 /64 细的 IPv6 照它自己的
/// Addresses with their prefix lengths turned into networks, host bits cut off, sorted without
/// repeats. An IPv6 prefix finer than /64 is taken as the /64 it is in: stateful DHCPv6 gives this
/// machine a /128, a prefix covering that address alone, while the other hosts of the local network
/// use public addresses of that same /64, and by a /128 they would all be kept out; flow control
/// tells the hosts of one network by the /64 too (see [`local_ipv6_networks`]). IPv4 and IPv6 no
/// finer than a /64 are taken as they are
fn networks_of(addresses: impl IntoIterator<Item = (std::net::IpAddr, u8)>) -> Vec<ipnet::IpNet> {
    use std::net::IpAddr;

    use ipnet::{IpNet, Ipv4Net, Ipv6Net};

    /// IPv6 的前缀长度最多算到这里：再细的按 /64 算 / An IPv6 prefix counts as no finer than this: anything finer is taken as a /64
    const V6_PREFIX_MOST: u8 = 64;

    let mut networks: Vec<IpNet> = addresses
        .into_iter()
        .filter_map(|(address, prefix)| match address {
            IpAddr::V4(address) => Ipv4Net::new(address, prefix)
                .ok()
                .map(|network| IpNet::V4(network.trunc())),
            IpAddr::V6(address) => Ipv6Net::new(address, prefix.min(V6_PREFIX_MOST))
                .ok()
                .map(|network| IpNet::V6(network.trunc())),
        })
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

#[cfg(test)]
mod local_network_tests {
    use super::*;

    /// 只留公网地址的 /64：回环、链路本地、ULA 都不算，同一个 /64 的几个地址只记一次
    /// Only the /64s of global addresses: loopback, link-local and ULA do not count, and several
    /// addresses of one /64 are noted once
    #[test]
    fn only_global_addresses_give_networks() {
        let parse = |text: &str| text.parse::<std::net::Ipv6Addr>().unwrap();
        let networks = global_networks(
            [
                "::1",
                "fe80::1",
                "fd00:1:2:3::10",
                "2001:db8:0:1::10",
                "2001:db8:0:1:ffff::2",
                "2408:8207:1e:5a00::10",
            ]
            .map(parse),
        );
        let network = |text: &str| (u128::from(parse(text)) >> 64) as u64;
        assert_eq!(
            networks,
            [network("2001:db8:0:1::"), network("2408:8207:1e:5a00::")]
        );
    }

    /// 这台机器上读得出来，读到的都是公网的 / It reads on this machine, and what it reads is global
    #[test]
    fn this_machines_networks_are_global() {
        for network in local_ipv6_networks() {
            assert_eq!(network >> 61, 1, "{network:x}");
        }
    }

    /// 网段按前缀长度截掉主机位，同一个网段只记一次，IPv4 和 IPv6 都在，前缀长度不对的不要；IPv6 的前缀比 /64 还细的
    /// 按它所在的 /64 算，不比 /64 细的照它自己的
    /// Networks have their host bits cut off by the prefix length, one network is noted once, IPv4 and
    /// IPv6 are both there, and one whose prefix length makes no sense is left out; an IPv6 prefix
    /// finer than a /64 is taken as the /64 it is in, and one no finer as it is
    #[test]
    fn addresses_with_their_prefixes_give_networks() {
        let parse = |text: &str| -> (std::net::IpAddr, u8) {
            let (address, prefix) = text.split_once('/').expect("address/prefix");
            (
                address.parse().expect("an address"),
                prefix.parse().expect("a prefix"),
            )
        };
        let networks = networks_of(
            [
                "192.168.1.10/24",
                "192.168.1.20/24",
                "203.0.113.5/24",
                "192.0.2.1/32",
                "2001:db8:1::5/48",
                "2001:db8:1:2::5/48",
                "2001:db8:2::5/128",
                "2001:db8:3:1::5/100",
                "2001:db8:4::5/56",
                "192.0.2.1/33",
            ]
            .map(parse),
        );
        let want: Vec<ipnet::IpNet> = [
            "192.0.2.1/32",
            "192.168.1.0/24",
            "203.0.113.0/24",
            "2001:db8:1::/48",
            "2001:db8:2::/64",
            "2001:db8:3:1::/64",
            "2001:db8:4::/56",
        ]
        .map(|text| text.parse().expect("a network"))
        .to_vec();
        assert_eq!(networks, want);
    }

    /// 前缀长度从掩码前面几个 1 数出来：255.255.255.0 是 /24，ffff:ffff:ffff:: 是 /48，全零是 /0
    /// The prefix length is counted from the ones a mask leads with: 255.255.255.0 is a /24,
    /// ffff:ffff:ffff:: a /48, and all zeroes a /0
    #[cfg(unix)]
    #[test]
    fn a_masks_leading_ones_give_the_prefix_length() {
        for (mask, prefix) in [
            ("255.0.0.0", 8),
            ("255.255.0.0", 16),
            ("255.255.255.0", 24),
            ("255.255.255.255", 32),
            ("0.0.0.0", 0),
        ] {
            let mask: std::net::Ipv4Addr = mask.parse().expect("a mask");
            assert_eq!(prefix_of_v4_mask(u32::from(mask)), prefix, "{mask}");
        }
        for (mask, prefix) in [
            ("ffff:ffff:ffff::", 48),
            ("ffff:ffff:ffff:ffff::", 64),
            ("::", 0),
        ] {
            let mask: std::net::Ipv6Addr = mask.parse().expect("a mask");
            assert_eq!(prefix_of_v6_mask(mask.octets()), prefix, "{mask}");
        }
    }
}

/// 掩码前面有几个 1，就是前缀长度 / How many ones the mask leads with is the prefix length
#[cfg(unix)]
fn prefix_of_v4_mask(mask: u32) -> u8 {
    mask.leading_ones() as u8
}

/// 同 [`prefix_of_v4_mask`]，IPv6 的掩码 / As [`prefix_of_v4_mask`] with an IPv6 mask
#[cfg(unix)]
fn prefix_of_v6_mask(mask: [u8; 16]) -> u8 {
    u128::from_be_bytes(mask).leading_ones() as u8
}

/// 本机网卡上配着的地址连同前缀长度：IPv4 的前缀从子网掩码数出来，IPv6 的从它自己的掩码数出来（不假定 /64）。没有地址、
/// 或者没有掩码（算不出网段）的不要。getifaddrs 读不了时（Linux 上 systemd 的 unit 没放行 `AF_NETLINK` 就会这样）记一条
/// 告警，Linux 上换 `SIOCGIFCONF` 和 `/proc/net/if_inet6` 两条不用 netlink 的路再读
/// The addresses configured on this machine's interfaces with their prefix lengths: an IPv4 one
/// counted from its netmask, an IPv6 one from its own mask (no /64 assumed). Addresses without a
/// netmask, whose network cannot be worked out, are left out. When getifaddrs cannot read them (a
/// systemd unit that does not admit `AF_NETLINK` does that on Linux), a warning is logged and, on
/// Linux, they are read through `SIOCGIFCONF` and `/proc/net/if_inet6` instead, neither of which goes
/// through netlink
#[cfg(unix)]
fn local_addresses() -> Vec<(std::net::IpAddr, u8)> {
    match getifaddrs_addresses() {
        Ok(addresses) => addresses,
        Err(error) => addresses_without_getifaddrs(&error),
    }
}

/// [`local_addresses`] 的一条路：getifaddrs 列出来的 / One way of [`local_addresses`]: what
/// getifaddrs lists
#[cfg(unix)]
fn getifaddrs_addresses() -> io::Result<Vec<(std::net::IpAddr, u8)>> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs 填好一张链表，用完由 freeifaddrs 释放 / getifaddrs fills a list freed by freeifaddrs
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: 链表里的每一项在 freeifaddrs 之前都有效；地址的族是 AF_INET、AF_INET6 时，地址和同族的掩码分别是
        // sockaddr_in、sockaddr_in6
        // SAFETY: every entry of the list is valid until freeifaddrs; an address of family AF_INET or
        // AF_INET6 and the mask of that family are a sockaddr_in or a sockaddr_in6
        unsafe {
            let ifa = &*entry;
            let (address, mask) = (ifa.ifa_addr, ifa.ifa_netmask);
            if !address.is_null() && !mask.is_null() {
                match i32::from((*address).sa_family) {
                    libc::AF_INET => {
                        let address = &*address.cast::<libc::sockaddr_in>();
                        let mask = &*mask.cast::<libc::sockaddr_in>();
                        let address = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
                        let prefix = prefix_of_v4_mask(u32::from_be(mask.sin_addr.s_addr));
                        found.push((IpAddr::V4(address), prefix));
                    }
                    libc::AF_INET6 => {
                        let address = &*address.cast::<libc::sockaddr_in6>();
                        let mask = &*mask.cast::<libc::sockaddr_in6>();
                        let address = Ipv6Addr::from(address.sin6_addr.s6_addr);
                        let prefix = prefix_of_v6_mask(mask.sin6_addr.s6_addr);
                        found.push((IpAddr::V6(address), prefix));
                    }
                    _ => {}
                }
            }
            entry = ifa.ifa_next;
        }
    }
    // SAFETY: list 来自上面成功的 getifaddrs / list comes from the successful getifaddrs above
    unsafe { libc::freeifaddrs(list) };
    Ok(found)
}

/// getifaddrs 失败以后：Linux 上换两条不用 netlink 的路读，别的 unix 给空；不管哪种都记一条告警（一个进程一次）
/// After getifaddrs failed: on Linux the addresses are read through two ways that do not go
/// through netlink, other Unix systems give nothing, and either way one warning is logged (once per
/// process)
#[cfg(unix)]
fn addresses_without_getifaddrs(error: &io::Error) -> Vec<(std::net::IpAddr, u8)> {
    #[cfg(target_os = "linux")]
    {
        let (ipv4, ipv6) = without_netlink::addresses();
        warn_getifaddrs_failed(error, Some((ipv4.len(), ipv6.len())));
        ipv4.into_iter().chain(ipv6).collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        warn_getifaddrs_failed(error, None);
        Vec::new()
    }
}

/// getifaddrs 读不了时记一条 WARN，一个进程只记一次：网段每 10 秒、流控的每 30 秒会再读，不能每次都记。开着
/// `local_clients_only` 时它意味着只认固定的几段，流控也认不出同网段的公网 IPv6 主机，所以要说清楚
/// A WARN when the interfaces cannot be read, once per process: the networks are read again every 10
/// seconds, and flow control's every 30, so it cannot be logged each time. With
/// `local_clients_only` on it means only the fixed ranges count as local, and flow control cannot
/// tell hosts of the same public IPv6 network apart, so that is said too
#[cfg(unix)]
fn warn_getifaddrs_failed(error: &io::Error, read_another_way: Option<(usize, usize)>) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        let errno = i64::from(error.raw_os_error().unwrap_or(0));
        match read_another_way {
            Some((ipv4, ipv6)) if ipv4 + ipv6 > 0 => tracing::warn!(
                %error,
                errno = errno,
                ipv4_addresses = ipv4,
                ipv6_addresses = ipv6,
                "getifaddrs failed; SIOCGIFCONF and /proc/net/if_inet6 read this machine's addresses instead. A systemd unit whose RestrictAddressFamilies does not admit AF_NETLINK makes getifaddrs fail like this"
            ),
            Some(_) => tracing::warn!(
                %error,
                errno = errno,
                ipv4_addresses = 0,
                ipv6_addresses = 0,
                "getifaddrs failed and SIOCGIFCONF and /proc/net/if_inet6 read nothing either: this machine's networks cannot be read, so with settings.local_clients_only on only the fixed ranges count as local, and flow control cannot tell hosts of the same public IPv6 network from the rest. A systemd unit whose RestrictAddressFamilies does not admit AF_NETLINK makes getifaddrs fail like this"
            ),
            None => tracing::warn!(
                %error,
                errno = errno,
                "getifaddrs failed: this machine's networks cannot be read, so with settings.local_clients_only on only the fixed ranges count as local, and flow control cannot tell hosts of the same public IPv6 network from the rest"
            ),
        }
    });
}

/// 不用 netlink 读本机地址。getifaddrs 在 Linux 上走 netlink，systemd 的 `RestrictAddressFamilies` 不放行
/// `AF_NETLINK` 时它失败（errno 97），就换这里两条路：IPv4 用 `SIOCGIFCONF` 列地址、`SIOCGIFNETMASK` 取掩码，
/// IPv6 读 `/proc/net/if_inet6`。两条各自失败只少那一族
/// Reads this machine's addresses without netlink. getifaddrs goes through netlink on Linux and
/// fails (errno 97) under a systemd unit whose `RestrictAddressFamilies` does not admit
/// `AF_NETLINK`, so these two ways are used: IPv4 through `SIOCGIFCONF` for the addresses and
/// `SIOCGIFNETMASK` for the masks, IPv6 from `/proc/net/if_inet6`. Each failing only leaves that
/// family out
#[cfg(target_os = "linux")]
mod without_netlink {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::prefix_of_v4_mask;

    /// Linux 的 `include/uapi/linux/sockios.h`：列网卡地址、取网卡掩码 / Linux's
    /// `include/uapi/linux/sockios.h`: list the interfaces' addresses, take one's netmask
    const SIOCGIFCONF: libc::c_ulong = 0x8912;
    const SIOCGIFNETMASK: libc::c_ulong = 0x891b;

    /// 缓冲先按这么多地址大，放不下就翻倍，最多到这么多 / The buffer starts at this many addresses and doubles
    /// until they fit, up to this many
    const FIRST_BUFFER: usize = 16;
    const MOST_BUFFER: usize = 4096;

    /// 一个地址连同它的前缀长度 / An address with its prefix length
    type AddressWithPrefix = (IpAddr, u8);

    /// 两条路的地址：IPv4 和 IPv6 各一份，各自读不到时是空的 / The addresses of both ways, IPv4 and
    /// IPv6 each, empty when that one cannot be read
    pub(super) fn addresses() -> (Vec<AddressWithPrefix>, Vec<AddressWithPrefix>) {
        (ipv4_addresses(), ipv6_addresses())
    }

    /// `SIOCGIFCONF` 列出来的 IPv4 地址，每个再用 `SIOCGIFNETMASK` 取掩码算前缀。套接字只是这两个只读 ioctl 的
    /// 入口，读完就关
    /// The IPv4 addresses `SIOCGIFCONF` lists, each with the prefix its mask gives through
    /// `SIOCGIFNETMASK`. The socket is just the way into these two read-only ioctls, closed after
    fn ipv4_addresses() -> Vec<(IpAddr, u8)> {
        // SAFETY: 一个 AF_INET 的数据报套接字；失败时下面直接返回，不做 ioctl / an AF_INET datagram
        // socket; on failure it returns here and ioctles nothing
        let socket =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if socket < 0 {
            return Vec::new();
        }
        let addresses = list_ipv4(socket);
        // SAFETY: socket 是上面打开的那个，这里关掉一次 / the socket opened above, closed once
        unsafe { libc::close(socket) };
        addresses
    }

    /// 用 `socket` 列地址、取掩码 / Lists the addresses and takes their masks through `socket`
    fn list_ipv4(socket: libc::c_int) -> Vec<(IpAddr, u8)> {
        let entry = std::mem::size_of::<libc::ifreq>();
        let mut buffer = vec![0u8; FIRST_BUFFER * entry];
        let used = loop {
            let mut conf: libc::ifconf = unsafe { std::mem::zeroed() };
            conf.ifc_len = libc::c_int::try_from(buffer.len()).unwrap_or(libc::c_int::MAX);
            // SAFETY: buffer 有 ifc_len 字节，ioctl 只往里写；conf 指向它 / buffer holds ifc_len bytes,
            // the ioctl only writes into it, and conf points at it
            conf.ifc_ifcu.ifcu_buf = buffer.as_mut_ptr().cast();
            // SAFETY: 同一个套接字上只读的 ioctl，conf 是它要的结构 / a read-only ioctl on that socket,
            // conf being the structure it takes
            if unsafe { libc::ioctl(socket, SIOCGIFCONF as _, &mut conf) } < 0 {
                return Vec::new();
            }
            let used = usize::try_from(conf.ifc_len).unwrap_or(0).min(buffer.len());
            if used < buffer.len() || buffer.len() >= MOST_BUFFER * entry {
                break used;
            }
            // 放不下：翻倍再列 / It did not fit: double the buffer and list again
            buffer.resize(buffer.len() * 2, 0);
        };

        let mut found = Vec::new();
        let mut offset = 0;
        while offset + entry <= used {
            // SAFETY: buffer 的前 used 字节是 ioctl 填的若干 ifreq，每项正好 entry 字节，这一项整个落在里面
            // SAFETY: the first used bytes of the buffer are the ifreq entries the ioctl filled, each
            // entry bytes long, and this one lies inside them
            let request = unsafe { &*buffer.as_ptr().add(offset).cast::<libc::ifreq>() };
            // SAFETY: ifr_addr 是 ioctl 填的地址，族是 AF_INET 时它是一个 sockaddr_in
            // SAFETY: ifr_addr is the address the ioctl filled, a sockaddr_in when its family is AF_INET
            let family = unsafe { request.ifr_ifru.ifru_addr.sa_family };
            if i32::from(family) == libc::AF_INET {
                // SAFETY: 族是 AF_INET，这一项就是一个 sockaddr_in / the family is AF_INET, so this is a
                // sockaddr_in
                let address = unsafe {
                    &*std::ptr::addr_of!(request.ifr_ifru.ifru_addr).cast::<libc::sockaddr_in>()
                };
                if let Some(found_one) = address_of(socket, request, address) {
                    found.push(found_one);
                }
            }
            offset += entry;
        }
        found
    }

    /// 一个 ifreq 里的 IPv4 地址和它的前缀：`SIOCGIFNETMASK` 取掩码，取不到就不要这个地址
    /// The IPv4 address in one ifreq with its prefix: the mask comes from `SIOCGIFNETMASK`, and an
    /// address whose mask cannot be taken is left out
    fn address_of(
        socket: libc::c_int,
        request: &libc::ifreq,
        address: &libc::sockaddr_in,
    ) -> Option<(IpAddr, u8)> {
        // SIOCGIFNETMASK 只给名字时取的是这个名字下第一个地址的掩码：同一块网卡上的次要地址（SIOCGIFCONF 也会
        // 列出来，名字一样）会拿到主地址的掩码，把比它宽的网段也算成本地。所以要连着地址一起交：把 SIOCGIFCONF
        // 返回的那一项整个复制过去（名字加上 AF_INET 的 ifr_addr），内核按名字加地址找那一个地址，次要地址才拿对它自己的
        // Given only a name, SIOCGIFNETMASK takes the mask of the first address under that name: a
        // secondary address of the same interface (SIOCGIFCONF lists it too, under the same name)
        // would get the primary's mask, counting a network wider than its own as local. The address
        // goes in too: the whole entry SIOCGIFCONF returned is copied over (the name with an AF_INET
        // ifr_addr), and the kernel looks that one address up by name and address, so a secondary
        // address gets its own mask
        let mut mask_request = *request;
        // SAFETY: 这一项来自 SIOCGIFCONF 填的缓冲区，名字和 AF_INET 的地址都在；这个只读 ioctl 把掩码写进 ifr_addr
        // SAFETY: this entry comes from the buffer SIOCGIFCONF filled, name and AF_INET address alike;
        // this read-only ioctl writes the mask into ifr_addr
        if unsafe { libc::ioctl(socket, SIOCGIFNETMASK as _, &mut mask_request) } < 0 {
            return None;
        }
        // SAFETY: SIOCGIFNETMASK 写的是同一个族的 sockaddr_in / SIOCGIFNETMASK writes a sockaddr_in of
        // the same family
        let mask = unsafe {
            (*std::ptr::addr_of!(mask_request.ifr_ifru.ifru_addr).cast::<libc::sockaddr_in>())
                .sin_addr
                .s_addr
        };
        let address = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
        Some((IpAddr::V4(address), prefix_of_v4_mask(u32::from_be(mask))))
    }

    /// IPv6 地址和前缀从 `/proc/net/if_inet6` 读；读不到时是空的 / The IPv6 addresses and prefixes,
    /// read from `/proc/net/if_inet6`; empty when it cannot be read
    fn ipv6_addresses() -> Vec<(IpAddr, u8)> {
        match std::fs::read_to_string("/proc/net/if_inet6") {
            Ok(text) => ipv6_networks_from_proc(&text),
            Err(_) => Vec::new(),
        }
    }

    /// `/proc/net/if_inet6` 的每一行：32 位十六进制的地址、网卡序号、前缀长度、scope、flags、网卡名，后五个都是十六进制。
    /// 字段不够、地址不是 32 位十六进制、前缀超过 128 的行跳过，不影响别的行；`::1`、链路本地也照收，过滤留给用它的地方
    /// Each line of `/proc/net/if_inet6`: a 32-digit hexadecimal address, then the interface's index,
    /// the prefix length, the scope and the flags (all hexadecimal) and the interface's name. A line
    /// with fewer fields, an address that is not 32 hexadecimal digits or a prefix past 128 is
    /// skipped and does not keep the other lines out; `::1` and link-local addresses are kept, leaving
    /// the filtering to what uses them
    pub(super) fn ipv6_networks_from_proc(text: &str) -> Vec<(IpAddr, u8)> {
        let mut found = Vec::new();
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (
                Some(address),
                Some(_index),
                Some(prefix),
                Some(_scope),
                Some(_flags),
                Some(_name),
            ) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            )
            else {
                continue;
            };
            let Some(address) = ipv6_address(address) else {
                continue;
            };
            let Ok(prefix) = u8::from_str_radix(prefix, 16) else {
                continue;
            };
            if prefix > 128 {
                continue;
            }
            found.push((IpAddr::V6(address), prefix));
        }
        found
    }

    /// 32 位十六进制的 IPv6 地址：按字节读，不是这两个字符的行不 panic，只跳过
    /// An IPv6 address written as 32 hexadecimal digits, read by bytes: a line that is not those
    /// characters does not panic, it is skipped
    fn ipv6_address(digits: &str) -> Option<Ipv6Addr> {
        let digits = digits.as_bytes();
        if digits.len() != 32 {
            return None;
        }
        let mut address = [0u8; 16];
        for (index, byte) in address.iter_mut().enumerate() {
            *byte = hex_digit(digits[index * 2])? << 4 | hex_digit(digits[index * 2 + 1])?;
        }
        Some(Ipv6Addr::from(address))
    }

    /// 一个十六进制的数字 / One hexadecimal digit
    fn hex_digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use std::net::IpAddr;

        use super::*;

        /// `/proc/net/if_inet6` 的解析：文档地址的几行读得出地址和前缀，前缀不是 64 的照它自己的
        /// Parsing `/proc/net/if_inet6`: the documented ranges' lines give their addresses and prefixes,
        /// and a prefix that is not a 64 is taken as it is
        #[test]
        fn addresses_and_prefixes_come_out_of_the_proc_file() {
            let text = "\
20010db8000000000000000000000001 02 20 00 80 eth0
fe800000000000000000000000000001 03 40 20 80 lan0
00000000000000000000000000000001 01 80 10 80 lo
20010db8000200000000000000000001 04 30 00 80 eth0
20010db8000300000000000000000001 05 38 00 80 eth0
";
            let want = [
                ("2001:db8::1".parse::<IpAddr>().expect("an address"), 32),
                ("fe80::1".parse().expect("an address"), 64),
                ("::1".parse().expect("an address"), 128),
                ("2001:db8:2::1".parse().expect("an address"), 48),
                ("2001:db8:3::1".parse().expect("an address"), 56),
            ];
            assert_eq!(ipv6_networks_from_proc(text), want);
        }

        /// 字段不够、地址不是 32 位十六进制、前缀超过 128 或不是十六进制的行跳过，不崩，也不影响别的行
        /// A line with too few fields, an address that is not 32 hexadecimal digits, or a prefix past 128
        /// or not hexadecimal is skipped without a panic and without keeping the others out
        #[test]
        fn a_bad_line_is_skipped() {
            let text = "\
20010db8000000000000000000000001 02 40 00 80 eth0
20010db8000000000000000000000001 02 40 00
20010db8000000000000000000000 02 40 00 80 eth0
20010db800000000000000000000001 02 40 00 80 eth0
zzzz0db8000000000000000000000001 02 40 00 80 eth0
20010db8000000000000000000000001 02 81 00 80 eth0
20010db8000000000000000000000001 02 zz 00 80 eth0
20010db8000000000000000000000001 02 40 00 80
0€0€0€0€0€0€0€0000 02 40 00 80 eth0
";
            let want = [("2001:db8::1".parse::<IpAddr>().expect("an address"), 64)];
            assert_eq!(ipv6_networks_from_proc(text), want);
        }

        /// 没有一行读得出时是空的，空文本也一样 / Nothing comes out when no line reads, empty text too
        #[test]
        fn nothing_readable_gives_nothing() {
            assert!(ipv6_networks_from_proc("").is_empty());
            assert!(ipv6_networks_from_proc("\n\n  \n").is_empty());
        }

        /// 不用 getifaddrs 的这条路读得出回环：IPv4 是 127.0.0.1/8，IPv6 有回环时是 ::1/128
        /// This way, without getifaddrs, reads the loopback: 127.0.0.1/8 for IPv4, and ::1/128 for IPv6
        /// where there is one
        #[test]
        fn the_way_without_netlink_reads_the_loopback() {
            let (ipv4, ipv6) = addresses();
            let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
            assert!(
                ipv4.iter()
                    .any(|(address, prefix)| *address == loopback && *prefix == 8),
                "{ipv4:?}"
            );
            if std::path::Path::new("/proc/net/if_inet6").exists() {
                let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
                assert!(
                    ipv6.iter()
                        .any(|(address, prefix)| *address == loopback && *prefix == 128),
                    "{ipv6:?}"
                );
            }
        }
    }
}

#[cfg(windows)]
fn local_addresses() -> Vec<(std::net::IpAddr, u8)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    // 按 8 字节对齐的缓冲 / A buffer aligned to 8 bytes
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..3 {
        buffer.resize((size as usize).div_ceil(8), 0);
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: 缓冲有 size 字节，放不下时返回 ERROR_BUFFER_OVERFLOW 并给出要多大
        // SAFETY: the buffer holds size bytes; when too small it gives ERROR_BUFFER_OVERFLOW and the size needed
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                first,
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result != NO_ERROR {
            return Vec::new();
        }
        let mut found = Vec::new();
        let mut adapter = first.cast_const();
        // SAFETY: 链表在缓冲里，缓冲一直活着；地址的族是 AF_INET、AF_INET6 时分别是 SOCKADDR_IN、SOCKADDR_IN6，前缀长度
        // 系统一起给出（`OnLinkPrefixLength`）
        // SAFETY: the lists live in the buffer, which stays alive; an address of family AF_INET or
        // AF_INET6 is a SOCKADDR_IN or a SOCKADDR_IN6, the prefix length given along with it
        // (`OnLinkPrefixLength`)
        unsafe {
            while !adapter.is_null() {
                let mut unicast = (*adapter).FirstUnicastAddress.cast_const();
                while !unicast.is_null() {
                    let sockaddr = (*unicast).Address.lpSockaddr;
                    let prefix = (*unicast).OnLinkPrefixLength;
                    if !sockaddr.is_null() {
                        match (*sockaddr).sa_family {
                            AF_INET => {
                                let v4 = &*sockaddr.cast::<SOCKADDR_IN>();
                                let address = Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr));
                                found.push((IpAddr::V4(address), prefix));
                            }
                            AF_INET6 => {
                                let v6 = &*sockaddr.cast::<SOCKADDR_IN6>();
                                found.push((
                                    IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)),
                                    prefix,
                                ));
                            }
                            _ => {}
                        }
                    }
                    unicast = (*unicast).Next.cast_const();
                }
                adapter = (*adapter).Next.cast_const();
            }
        }
        return found;
    }
    Vec::new()
}

#[cfg(not(any(unix, windows)))]
fn local_addresses() -> Vec<(std::net::IpAddr, u8)> {
    Vec::new()
}

/// 一个 UDP 报文发到的本机地址。监听在通配地址上时，回答要从它发出：内核自己挑的源地址在有几个地址的机器上
/// 可能是另一个，客户端不认从别的地址来的回答。Unix 系统上收的时候读得到它（见 `udp_local`），Windows 上总是没有
/// The local address a UDP datagram was sent to. Listening on the wildcard address, the reply has
/// to leave from it: the source the kernel picks by itself may be another on a machine with
/// several addresses, and a client refuses a reply from an address it did not ask. Unix systems
/// read it on receive (see `udp_local`); on Windows there is never one
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalAddr {
    V4(std::net::Ipv4Addr),
    /// 地址，和链路本地地址所在的网卡号（别的地址是 0）：链路本地地址离了网卡号发不出去
    /// The address, and for a link-local one the interface it is on (0 for any other): a
    /// link-local address cannot be sent from without its interface
    V6(std::net::Ipv6Addr, u32),
}

/// 收发 UDP 报文时带上本机地址（见 [`LocalAddr`]），成批收发（`udp_batch`）和逐个收发共用。各系统用哪个选项、控制消息里
/// 放什么结构，只有这里知道：IPv4 上 Linux 和 macOS 收发都用 IP_PKTINFO（in_pktinfo），FreeBSD 等 BSD 收用
/// IP_RECVDSTADDR、发用 IP_SENDSRCADDR（都是 in_addr）；IPv6 上都是 RFC 3542 的 IPV6_RECVPKTINFO 和 IPV6_PKTINFO（in6_pktinfo）
/// Receiving and sending UDP datagrams along with their local address (see [`LocalAddr`]), shared
/// by batched receives and sends (`udp_batch`) and single ones. Which option each system uses and
/// what struct its control message holds are known here alone: for IPv4, Linux and macOS use
/// IP_PKTINFO both ways (an in_pktinfo), while FreeBSD and the other BSDs receive with
/// IP_RECVDSTADDR and send with IP_SENDSRCADDR (an in_addr either way); for IPv6 all use RFC 3542's
/// IPV6_RECVPKTINFO and IPV6_PKTINFO (an in6_pktinfo)
#[cfg(unix)]
pub mod udp_local {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::RawFd;

    use super::LocalAddr;

    /// 一个报文的控制消息缓冲：按 8 字节对齐，放得下一条本机地址的消息（IPv6 的最多占 40 字节）
    /// One datagram's control message buffer: aligned to 8 bytes, with room for one local
    /// address message (40 bytes at most for IPv6)
    pub(super) type Control = [u64; 8];

    /// IPv4 上 BSD 的做法：开 `RECEIVE` 收，收到的消息也是这个类型，里面是报文发到的地址；发的时候 `SEND` 带上源地址
    /// The BSD way for IPv4: `RECEIVE` is turned on to receive and is also the type of the message
    /// received, which holds the address the datagram was sent to; `SEND` carries the source to
    /// send from
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    mod v4 {
        use std::net::Ipv4Addr;

        pub const RECEIVE: libc::c_int = libc::IP_RECVDSTADDR;
        pub const SEND: libc::c_int = libc::IP_SENDSRCADDR;
        pub type Info = libc::in_addr;

        pub fn local(info: Info) -> Ipv4Addr {
            Ipv4Addr::from(u32::from_be(info.s_addr))
        }

        pub fn source(addr: Ipv4Addr) -> Info {
            libc::in_addr {
                s_addr: u32::from(addr).to_be(),
            }
        }
    }

    /// IPv4 上 Linux 和 macOS 的做法：收发都是 IP_PKTINFO，消息里是 in_pktinfo
    /// The Linux and macOS way for IPv4: IP_PKTINFO both ways, the message holding an in_pktinfo
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    mod v4 {
        use std::net::Ipv4Addr;

        pub const RECEIVE: libc::c_int = libc::IP_PKTINFO;
        pub const SEND: libc::c_int = libc::IP_PKTINFO;
        pub type Info = libc::in_pktinfo;

        /// ipi_spec_dst 是 Linux 给的、能拿来当源地址的那个：单播时就是报文发到的地址，广播、组播时是内核按路由挑的本机
        /// 地址。macOS 不填它（全零），Linux 上报文在 socket 开这个选项之前就排进来时也没填，这时用报文头里的目的地址
        /// ipi_addr
        /// ipi_spec_dst is the one Linux gives as usable for a source: the address the datagram was
        /// sent to for unicast, and for broadcast or multicast the local address the kernel picks
        /// by the route. macOS leaves it out (all zeroes), as does Linux for a datagram queued
        /// before the socket turned the option on; then the destination in the header, ipi_addr,
        /// serves
        pub fn local(info: Info) -> Ipv4Addr {
            let noted = Ipv4Addr::from(u32::from_be(info.ipi_spec_dst.s_addr));
            if noted.is_unspecified() {
                Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr))
            } else {
                noted
            }
        }

        /// 只填 ipi_spec_dst，网卡号留 0、按路由走：macOS 上填了网卡号就不看 ipi_spec_dst
        /// Only ipi_spec_dst is filled, the interface left 0 for the route to decide: on macOS a
        /// set interface has ipi_spec_dst ignored
        pub fn source(addr: Ipv4Addr) -> Info {
            // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: a plain C struct, all zeroes is valid
            let mut info: Info = unsafe { std::mem::zeroed() };
            info.ipi_spec_dst.s_addr = u32::from(addr).to_be();
            info
        }
    }

    /// 让内核把每个报文发到的本机地址一起交上来。监听在通配地址上才需要，见 [`LocalAddr`]
    /// Has the kernel hand over the local address each datagram was sent to. Needed only when
    /// listening on the wildcard address, see [`LocalAddr`]
    pub fn receive_local_addresses(fd: RawFd, v6: bool) -> io::Result<()> {
        let on: libc::c_int = 1;
        let (level, option) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, v4::RECEIVE)
        };
        // SAFETY: 选项的值是一个 c_int，活到调用结束 / SAFETY: the option's value is a c_int that outlives the call
        let ret = unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// 让一个报文从 `local` 发出的控制消息，和它占的长度
    /// The control message that has a datagram leave from `local`, and the length it takes
    pub(super) fn source_control(local: LocalAddr) -> (Control, usize) {
        match local {
            LocalAddr::V4(addr) => message(libc::IPPROTO_IP, v4::SEND, v4::source(addr)),
            LocalAddr::V6(addr, interface) => {
                // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: a plain C struct, all zeroes is valid
                let mut info: libc::in6_pktinfo = unsafe { zeroed() };
                info.ipi6_addr.s6_addr = addr.octets();
                info.ipi6_ifindex = interface as _;
                message(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info)
            }
        }
    }

    /// 只放着一条消息的控制缓冲，和它占的长度 / A control buffer holding one message, and the
    /// length it takes
    fn message<T>(level: libc::c_int, kind: libc::c_int, data: T) -> (Control, usize) {
        let space = const {
            // SAFETY: CMSG_SPACE 只做算术 / SAFETY: CMSG_SPACE only does arithmetic
            let space = unsafe { libc::CMSG_SPACE(size_of::<T>() as u32) } as usize;
            assert!(space <= size_of::<Control>());
            space
        };
        let mut control: Control = [0; 8];
        let cmsg = control.as_mut_ptr().cast::<libc::cmsghdr>();
        // SAFETY: `control` 按 8 字节对齐，放得下 cmsghdr 和后面的数据（上面编译时查过）；数据用 write_unaligned 写
        // SAFETY: `control` is aligned to 8 bytes and holds a cmsghdr and the data after it
        // (checked at compile time above); the data is written with write_unaligned
        unsafe {
            (*cmsg).cmsg_level = level;
            (*cmsg).cmsg_type = kind;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<T>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), data);
        }
        (control, space)
    }

    /// 收到的控制消息里那个报文发到的本机地址；内核没给，或者给的当不了源地址（广播、组播）时没有
    /// The local address the datagram was sent to, from the control messages received with it;
    /// none when the kernel gave none or gave one that cannot be a source (broadcast, multicast)
    ///
    /// # Safety
    /// `hdr.msg_control` 指向按 8 字节对齐的缓冲，前 `hdr.msg_controllen` 字节是内核写下的控制消息
    /// `hdr.msg_control` points at a buffer aligned to 8 bytes whose first `hdr.msg_controllen`
    /// bytes are control messages the kernel wrote
    pub(super) unsafe fn local_in(hdr: &libc::msghdr) -> Option<LocalAddr> {
        // SAFETY: CMSG_* 只在调用方保证的范围里走，缓冲的对齐读得了 cmsghdr；数据用 read_unaligned 读，读之前查过这条
        // 消息够长
        // SAFETY: the CMSG_* macros walk only inside the range the caller vouches for, aligned for
        // reading a cmsghdr; the data is read with read_unaligned, after checking that the message
        // is long enough
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
            while !cmsg.is_null() {
                let (level, kind, len) = (
                    (*cmsg).cmsg_level,
                    (*cmsg).cmsg_type,
                    (*cmsg).cmsg_len as usize,
                );
                let holds = |size: usize| len >= libc::CMSG_LEN(size as u32) as usize;
                if level == libc::IPPROTO_IP && kind == v4::RECEIVE && holds(size_of::<v4::Info>())
                {
                    let addr = v4::local(std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast()));
                    let usable =
                        !(addr.is_unspecified() || addr.is_broadcast() || addr.is_multicast());
                    return usable.then_some(LocalAddr::V4(addr));
                }
                if level == libc::IPPROTO_IPV6
                    && kind == libc::IPV6_PKTINFO
                    && holds(size_of::<libc::in6_pktinfo>())
                {
                    let info: libc::in6_pktinfo =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast());
                    let addr = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    // 组播地址当不了源地址，由内核挑 / A multicast address cannot be a
                    // source, so the kernel picks
                    if addr.is_multicast() {
                        return None;
                    }
                    let link_local = addr.segments()[0] & 0xffc0 == 0xfe80;
                    let interface = if link_local {
                        info.ipi6_ifindex as u32
                    } else {
                        0
                    };
                    return Some(LocalAddr::V6(addr, interface));
                }
                cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
            }
        }
        None
    }

    /// `addr` 换成内核要的形式，和它的长度 / `addr` in the kernel's form, and its length
    pub(super) fn raw_addr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: a plain C struct, all zeroes is valid
        let mut raw: libc::sockaddr_storage = unsafe { zeroed() };
        let len = match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: sockaddr_storage 对 sockaddr_in 够大、对齐 / SAFETY: sockaddr_storage is large and aligned enough for a sockaddr_in
                let sin = unsafe {
                    &mut *(&mut raw as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                // SAFETY: 同上，sockaddr_in6 / SAFETY: as above, for a sockaddr_in6
                let sin6 = unsafe {
                    &mut *(&mut raw as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr.s6_addr = v6.ip().octets();
                sin6.sin6_scope_id = v6.scope_id();
                size_of::<libc::sockaddr_in6>()
            }
        };
        (raw, len as libc::socklen_t)
    }

    /// 内核给的地址换成 `SocketAddr`；不是 IPv4、IPv6 的没有 / The kernel's address as a
    /// `SocketAddr`; none for a family other than IPv4 and IPv6
    pub(super) fn socket_addr(raw: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match libc::c_int::from(raw.ss_family) {
            libc::AF_INET => {
                // SAFETY: ss_family 是 AF_INET，存的就是 sockaddr_in；sockaddr_storage 对任何地址都够大、对齐
                // SAFETY: with ss_family AF_INET it holds a sockaddr_in; sockaddr_storage is large and aligned for any address
                let v4 =
                    unsafe { &*(raw as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)),
                    u16::from_be(v4.sin_port),
                )))
            }
            libc::AF_INET6 => {
                // SAFETY: 同上，AF_INET6 存的是 sockaddr_in6 / SAFETY: as above, AF_INET6 holds a sockaddr_in6
                let v6 = unsafe {
                    &*(raw as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(v6.sin6_addr.s6_addr),
                    u16::from_be(v6.sin6_port),
                    v6.sin6_flowinfo,
                    v6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// 不等待地收一个报文，连同它的对端和它发到的本机地址；socket 上要先开 [`receive_local_addresses`]。比 `buf` 长的
    /// 报文截到 `buf` 那么长；没有报文时是 `WouldBlock`
    /// Receives one datagram without waiting, along with its peer and the local address it was
    /// sent to; the socket needs [`receive_local_addresses`] first. A datagram longer than `buf`
    /// is cut to it; `WouldBlock` when there is none
    pub fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<LocalAddr>)> {
        // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: plain C structs, all zeroes is valid
        let mut raw: libc::sockaddr_storage = unsafe { zeroed() };
        let mut hdr: libc::msghdr = unsafe { zeroed() };
        let mut control: Control = [0; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        hdr.msg_name = (&mut raw as *mut libc::sockaddr_storage).cast();
        hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr().cast();
        hdr.msg_controllen = size_of::<Control>() as _;
        // SAFETY: 头指向的缓冲和地址都活到调用结束，内核只写在它们里面 / SAFETY: the buffers and the
        // address the header points at outlive the call, and the kernel writes only within them
        let got = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_DONTWAIT) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = socket_addr(&raw).ok_or(io::ErrorKind::InvalidInput)?;
        // SAFETY: msg_control 是上面按 8 字节对齐的 `control`，msg_controllen 是内核写下的长度
        // SAFETY: msg_control is `control` above, aligned to 8 bytes, and msg_controllen the
        // length the kernel wrote
        Ok((got as usize, peer, unsafe { local_in(&hdr) }))
    }

    /// 不等待地把 `data` 从 `local` 发给 `peer`；发送缓冲满时是 `WouldBlock`
    /// Sends `data` to `peer` from `local` without waiting; `WouldBlock` when the send buffer is
    /// full
    pub fn send(fd: RawFd, data: &[u8], peer: SocketAddr, local: LocalAddr) -> io::Result<usize> {
        let (raw, raw_len) = raw_addr(peer);
        let (mut control, control_len) = source_control(local);
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: a plain C struct, all zeroes is valid
        let mut hdr: libc::msghdr = unsafe { zeroed() };
        hdr.msg_name = (&raw as *const libc::sockaddr_storage).cast_mut().cast();
        hdr.msg_namelen = raw_len;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr().cast();
        hdr.msg_controllen = control_len as _;
        // SAFETY: 内核只读这些缓冲和地址，它们活到调用结束 / SAFETY: the kernel only reads these buffers and addresses, alive for the call
        let sent = unsafe { libc::sendmsg(fd, &hdr, libc::MSG_DONTWAIT) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sent as usize)
    }
}

/// 批量收发 UDP 报文（Linux 的 recvmmsg / sendmmsg）。满负荷时一次系统调用收发多个报文，省下每个报文
/// 进出内核的那一趟；空闲时一批只有一个，和单收单发一样。
/// Batched UDP receive and send (Linux recvmmsg / sendmmsg). Under full load one system call takes
/// or sends many datagrams, saving each one its own trip into the kernel; when idle a batch holds
/// one, the same as single receives and sends.
#[cfg(target_os = "linux")]
pub mod udp_batch {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::SocketAddr;
    use std::os::fd::RawFd;

    use bytes::BytesMut;

    use super::LocalAddr;
    use super::udp_local::{Control, local_in, raw_addr, socket_addr, source_control};

    /// 一批最多这么多个报文 / The most datagrams in one batch
    pub const BATCH: usize = 32;
    /// 每个报文的接收缓冲，更长的报文被截断，和逐个收时截到的一样长（见 `proto_utils::MAX_QUERY_LEN`）/ Each
    /// datagram's receive buffer; a longer datagram is cut, to the length receiving one by one
    /// cuts to (see `proto_utils::MAX_QUERY_LEN`)
    pub const RECV_SIZE: usize = crate::proto_utils::MAX_QUERY_LEN;

    /// 对端：内核给的原始地址发回时原样交回，`addr` 给引擎和日志用
    /// A peer: the kernel's own address, handed back as it is to reply, and `addr` for the engine and logs
    #[derive(Clone, Copy)]
    pub struct Peer {
        raw: libc::sockaddr_storage,
        raw_len: libc::socklen_t,
        addr: SocketAddr,
        /// 它的报文发到的本机地址：有的话回答从这个地址发出，没有就由内核挑
        /// The local address its datagram was sent to: the reply leaves from it when there is
        /// one, and from the address the kernel picks when not
        local: Option<LocalAddr>,
    }

    impl Peer {
        /// `addr` 这个对端：转发回来的回答不是这一批收到的，按地址建出内核要的形式
        /// The peer at `addr`: a reply that came back from a forward was not received in this
        /// batch, so the kernel's form is built from the address
        pub fn of(addr: SocketAddr) -> Self {
            let (raw, raw_len) = raw_addr(addr);
            Self {
                raw,
                raw_len,
                addr,
                local: None,
            }
        }

        /// 回答从 `local` 发出；没有就由内核挑 / The reply leaves from `local`, or from the
        /// address the kernel picks when there is none
        pub fn from_local(mut self, local: Option<LocalAddr>) -> Self {
            self.local = local;
            self
        }

        pub fn addr(&self) -> SocketAddr {
            self.addr
        }

        pub fn local(&self) -> Option<LocalAddr> {
            self.local
        }
    }

    /// 一批收到的报文：最多 `N` 个，各有 `SIZE` 字节的缓冲，更长的报文被截断
    /// One batch of received datagrams: `N` at most, each with a buffer of `SIZE` bytes, a longer
    /// datagram cut
    pub struct Datagrams<const N: usize, const SIZE: usize> {
        bufs: Box<[u8]>,
        lens: [usize; N],
        raw: [libc::sockaddr_storage; N],
        raw_lens: [libc::socklen_t; N],
        /// 每个报文的控制消息，里面是它发到的本机地址；不要本机地址时没有（见 `with_local_addresses`）
        /// Each datagram's control messages, which hold the local address it was sent to; none
        /// when local addresses are not wanted (see `with_local_addresses`)
        controls: Option<Box<[Control; N]>>,
        control_lens: [usize; N],
        count: usize,
    }

    /// 监听的 socket 收到的一批查询 / One batch of queries received on a listening socket
    pub type Received = Datagrams<BATCH, RECV_SIZE>;

    impl<const N: usize, const SIZE: usize> Default for Datagrams<N, SIZE> {
        fn default() -> Self {
            Self {
                // 页按用到才占内存：空闲时只碰第一个报文的缓冲 / Pages take memory only once touched: an idle worker touches the first buffer only
                bufs: vec![0; N * SIZE].into_boxed_slice(),
                lens: [0; N],
                // SAFETY: sockaddr_storage 是普通 C 结构，全零是合法值 / SAFETY: a plain C struct, all zeroes is valid
                raw: unsafe { zeroed() },
                raw_lens: [0; N],
                controls: None,
                control_lens: [0; N],
                count: 0,
            }
        }
    }

    impl<const N: usize, const SIZE: usize> Datagrams<N, SIZE> {
        /// 连同每个报文发到的本机地址一起收；socket 上要先开 [`receive_local_addresses`]
        /// Receives each datagram's local address along with it; the socket needs
        /// [`receive_local_addresses`] first
        pub fn with_local_addresses(mut self) -> Self {
            self.controls = Some(Box::new([[0; 8]; N]));
            self
        }

        /// 不等待地收 tokio 的 `socket` 现有的一批，返回收到几个；一个都没有时是 `WouldBlock`。没收满就是收空了，这时就让
        /// tokio 去等下一个报文到，下一次来收的不用再进内核问一次：逐批收到 `EAGAIN` 才算收空的话，每一批没满的后面都
        /// 跟着这样空收的一次。之后才到的报文是新的可读事件，不会被这一次清掉
        /// Receives without waiting the batch tokio's `socket` now holds and returns how many came;
        /// `WouldBlock` when none did. A batch not full means the socket ran empty, and tokio is
        /// left to wait for the next datagram then, so the next call asks the kernel nothing:
        /// were it empty only once a batch came back `EAGAIN`, every batch not full would be
        /// followed by such an empty receive. A datagram arriving afterwards is a new readable
        /// event, which this does not clear
        pub fn recv_ready(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
            use std::os::fd::AsRawFd;
            let fd = socket.as_raw_fd();
            self.count = 0;
            let read = socket.try_io(tokio::io::Interest::READABLE, || match self.recv(fd)? {
                got if got < N => Err(io::ErrorKind::WouldBlock.into()),
                got => Ok(got),
            });
            match read {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && self.count > 0 => {
                    Ok(self.count)
                }
                read => read,
            }
        }

        /// 不等待地收一批，返回收到几个；一个都没有时是 `WouldBlock`
        /// Receives one batch without waiting and returns how many came; `WouldBlock` when none did
        pub fn recv(&mut self, fd: RawFd) -> io::Result<usize> {
            self.count = 0;
            // SAFETY: iovec 和 mmsghdr 是普通 C 结构，全零是合法值 / SAFETY: plain C structs, all zeroes is valid
            let mut iovs: [libc::iovec; N] = unsafe { zeroed() };
            let mut hdrs: [libc::mmsghdr; N] = unsafe { zeroed() };
            let (bufs, _) = self.bufs.as_chunks_mut::<SIZE>();
            for (k, buf) in bufs.iter_mut().enumerate() {
                iovs[k] = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: SIZE,
                };
                let hdr = &mut hdrs[k].msg_hdr;
                hdr.msg_name = (&mut self.raw[k] as *mut libc::sockaddr_storage).cast();
                hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                hdr.msg_iov = &mut iovs[k];
                hdr.msg_iovlen = 1;
                if let Some(controls) = &mut self.controls {
                    hdr.msg_control = controls[k].as_mut_ptr().cast();
                    hdr.msg_controllen = size_of::<Control>() as _;
                }
            }
            // SAFETY: 每个头指向的缓冲和地址都属于 self，活到调用结束；内核最多写 N 个
            // SAFETY: every header points at buffers and addresses owned by self that outlive the call; the kernel fills at most N
            let got = unsafe {
                libc::recvmmsg(
                    fd,
                    hdrs.as_mut_ptr(),
                    N as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut(),
                )
            };
            if got < 0 {
                return Err(io::Error::last_os_error());
            }
            let got = got as usize;
            for (k, hdr) in hdrs[..got].iter().enumerate() {
                self.lens[k] = hdr.msg_len as usize;
                self.raw_lens[k] = hdr.msg_hdr.msg_namelen;
                // msg_controllen 在 glibc 上是 usize，在 musl 上是 u32 / msg_controllen is a usize on
                // glibc and a u32 on musl
                #[allow(clippy::unnecessary_cast)]
                {
                    self.control_lens[k] = hdr.msg_hdr.msg_controllen as usize;
                }
            }
            self.count = got;
            Ok(got)
        }

        /// 收到的第 `k` 个报文和它的对端；对端不是 IPv4、IPv6 的没有
        /// The `k`-th datagram received and its peer; none for a peer other than IPv4 and IPv6
        pub fn get(&self, k: usize) -> Option<(&[u8], Peer)> {
            if k >= self.count {
                return None;
            }
            let addr = socket_addr(&self.raw[k])?;
            let start = k * SIZE;
            Some((
                &self.bufs[start..start + self.lens[k].min(SIZE)],
                Peer {
                    raw: self.raw[k],
                    raw_len: self.raw_lens[k],
                    addr,
                    local: self.local_of(k),
                },
            ))
        }

        /// 第 `k` 个报文发到的本机地址，从它的控制消息里读；没要、内核没给时没有
        /// The local address the `k`-th datagram was sent to, read from its control messages;
        /// none when it was not asked for or the kernel gave none
        fn local_of(&self, k: usize) -> Option<LocalAddr> {
            let control = &self.controls.as_ref()?[k];
            // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: a plain C struct, all zeroes is valid
            let mut hdr: libc::msghdr = unsafe { zeroed() };
            hdr.msg_control = control.as_ptr().cast_mut().cast();
            hdr.msg_controllen = self.control_lens[k].min(size_of::<Control>()) as _;
            // SAFETY: msg_control 指向这个报文自己的控制缓冲（按 8 字节对齐），msg_controllen 是内核写进去的长度、不超过缓冲
            // SAFETY: msg_control points at this datagram's own control buffer (aligned to 8
            // bytes) and msg_controllen is the length the kernel wrote, within the buffer
            unsafe { local_in(&hdr) }
        }
    }

    /// 一批要发的回答 / One batch of replies to send
    pub struct Replies {
        bufs: Vec<BytesMut>,
        /// 和 `bufs` 的前几个一一对应 / One for each of the first `bufs`
        peers: Vec<Peer>,
    }

    impl Default for Replies {
        fn default() -> Self {
            Self {
                bufs: (0..BATCH).map(|_| BytesMut::with_capacity(512)).collect(),
                peers: Vec::with_capacity(BATCH),
            }
        }
    }

    impl Replies {
        /// 下一个回答写进这里；一批最多 `BATCH` 个
        /// The next reply is written here; a batch holds at most `BATCH`
        pub fn next_buf(&mut self) -> &mut BytesMut {
            &mut self.bufs[self.peers.len()]
        }

        /// 刚写好的回答发给 `peer` / The reply just written goes to `peer`
        pub fn push(&mut self, peer: Peer) {
            self.peers.push(peer);
        }

        /// 第 `k` 个回答和它的对端 / The `k`-th reply and its peer
        pub fn get(&self, k: usize) -> Option<(&[u8], SocketAddr)> {
            Some((&self.bufs[k], self.peers.get(k)?.addr))
        }

        pub fn len(&self) -> usize {
            self.peers.len()
        }

        pub fn is_empty(&self) -> bool {
            self.peers.is_empty()
        }

        pub fn clear(&mut self) {
            self.peers.clear();
        }

        /// 从第 `from` 个起不等待地发出去，返回这次发出几个；发送缓冲满时是 `WouldBlock`，其余错误属于第 `from` 个
        /// Sends from the `from`-th on without waiting and returns how many went this time; `WouldBlock`
        /// when the send buffer is full, and any other error belongs to the `from`-th reply
        pub fn send(&self, fd: RawFd, from: usize) -> io::Result<usize> {
            let peers = self.peers.get(from..).unwrap_or_default();
            if peers.is_empty() {
                return Ok(0);
            }
            // SAFETY: 普通 C 结构，全零是合法值 / SAFETY: plain C structs, all zeroes is valid
            let mut iovs: [libc::iovec; BATCH] = unsafe { zeroed() };
            let mut hdrs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
            // 只有带着本机地址的回答才写控制消息，别的不碰这块内存
            // Only a reply carrying a local address has its control message written; the
            // others leave this memory untouched
            let mut controls = [const { std::mem::MaybeUninit::<Control>::uninit() }; BATCH];
            for (k, (buf, peer)) in self.bufs[from..].iter().zip(peers).enumerate() {
                iovs[k] = libc::iovec {
                    iov_base: buf.as_ptr().cast_mut().cast(),
                    iov_len: buf.len(),
                };
                let hdr = &mut hdrs[k].msg_hdr;
                hdr.msg_name = (&peer.raw as *const libc::sockaddr_storage)
                    .cast_mut()
                    .cast();
                hdr.msg_namelen = peer.raw_len;
                hdr.msg_iov = &mut iovs[k];
                hdr.msg_iovlen = 1;
                if let Some(local) = peer.local {
                    let (control, len) = source_control(local);
                    hdr.msg_control = controls[k].write(control).as_mut_ptr().cast();
                    hdr.msg_controllen = len as _;
                }
            }
            // 直接做 sendmmsg 系统调用：musl 在 64 位上的同名函数是一个一个 sendmsg，一批就白攒了。它那样做是因为
            // 自己的 msghdr、cmsghdr 比内核的多出填充；这里的头和控制消息都从全零写起，填充是零，和内核的布局一样
            // The sendmmsg system call is made directly: musl's function of that name on 64-bit is one
            // sendmsg after another, which undoes the batch. It does so because its msghdr and cmsghdr
            // have padding the kernel's do not; the headers and control messages here start from all
            // zeroes, so the padding is zero and the layout is the kernel's
            // SAFETY: 内核只读这些缓冲和地址，它们属于 self，活到调用结束
            // SAFETY: the kernel only reads these buffers and addresses, owned by self and alive for the call
            let sent =
                unsafe { libc::syscall(libc::SYS_sendmmsg, fd, hdrs.as_mut_ptr(), peers.len(), 0) };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sent as usize)
        }
    }
}

#[cfg(all(test, unix))]
mod udp_local_tests {
    use super::LocalAddr;
    use super::udp_local::{receive_local_addresses, recv, send};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    /// 客户端在回环上问得到的本机地址：Linux 上整个 127.0.0.0/8 都是，别的系统默认只有 127.0.0.1
    /// The local addresses a client can ask on loopback: all of 127.0.0.0/8 on Linux, only
    /// 127.0.0.1 by default on other systems
    #[cfg(target_os = "linux")]
    pub(super) const LOOPBACK: &[Ipv4Addr] = &[
        Ipv4Addr::new(127, 0, 0, 2),
        Ipv4Addr::new(127, 9, 9, 9),
        Ipv4Addr::LOCALHOST,
    ];
    #[cfg(not(target_os = "linux"))]
    pub(super) const LOOPBACK: &[Ipv4Addr] = &[Ipv4Addr::LOCALHOST];

    /// 等到第一个报文到了：本机回环上先发的先到 / Waits for the first datagram: on loopback, what was sent first arrives first
    pub(super) fn wait_readable(socket: &UdpSocket) {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.peek_from(&mut [0u8; 1]).expect("a datagram arrives");
    }

    /// 客户端收到 `expected` 这个回答，返回它从哪个地址来 / The client receives the reply
    /// `expected`, and where it came from is returned
    fn reply_source(client: &UdpSocket, expected: &[u8]) -> SocketAddr {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, from) = client.recv_from(&mut buf).expect("a reply arrives");
        assert_eq!(&buf[..len], expected);
        from
    }

    /// 监听在通配地址上的 socket 收到一个报文，连同它发到的本机地址；回答带着这个地址发出，就从这个地址走：客户端问
    /// 哪个地址，回答就从哪个地址来
    /// A socket on the wildcard address receives a datagram along with the local address it was
    /// sent to, and a reply sent with that address leaves from it: whichever address a client
    /// asks, the reply comes from
    #[test]
    fn a_reply_sent_with_the_local_address_leaves_from_it() {
        let server = UdpSocket::bind("0.0.0.0:0").unwrap();
        let fd = server.as_raw_fd();
        receive_local_addresses(fd, false).unwrap();
        let port = server.local_addr().unwrap().port();
        for &asked in LOOPBACK {
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.send_to(b"query", (asked, port)).unwrap();
            wait_readable(&server);
            let mut buf = [0u8; 64];
            let (len, peer, local) = recv(fd, &mut buf).unwrap();
            assert_eq!(&buf[..len], b"query");
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(local, Some(LocalAddr::V4(asked)));
            assert_eq!(send(fd, b"reply", peer, local.unwrap()).unwrap(), 5);
            assert_eq!(
                reply_source(&client, b"reply"),
                SocketAddr::from((asked, port))
            );
        }
    }

    /// IPv6 也一样。不是链路本地地址时不带网卡号；链路本地地址带着收到它的网卡号，回答从那块网卡上的这个地址发出。
    /// macOS 和 BSD 的回环网卡上默认有 fe80::1：问它的查询，内核自己挑的源地址是 ::1，connect 过的客户端不认；Linux
    /// 的回环网卡上没有链路本地地址
    /// The same for IPv6. No interface goes with an address that is not link-local; a link-local
    /// one carries the interface it came in on, and the reply leaves from that address on that
    /// interface. macOS and the BSDs have fe80::1 on the loopback interface by default: for a
    /// query to it the kernel by itself would reply from ::1, which a connected client refuses;
    /// Linux's loopback interface has no link-local address
    #[test]
    fn an_ipv6_reply_sent_with_the_local_address_leaves_from_it() {
        // 没有 IPv6 的机器上绑不了，不测 / Cannot bind on a machine without IPv6: not tested there
        let Ok(server) = UdpSocket::bind("[::]:0") else {
            return;
        };
        let fd = server.as_raw_fd();
        receive_local_addresses(fd, true).unwrap();
        let port = server.local_addr().unwrap().port();
        let loopback = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
        #[cfg(target_os = "linux")]
        let asked = [loopback];
        #[cfg(not(target_os = "linux"))]
        let asked = [loopback, link_local_on_loopback(port)];
        for asked in asked {
            let client = UdpSocket::bind("[::1]:0").unwrap();
            client.connect(asked).unwrap();
            client.send(b"query").unwrap();
            wait_readable(&server);
            let mut buf = [0u8; 64];
            let (_, peer, local) = recv(fd, &mut buf).unwrap();
            assert_eq!(local, Some(LocalAddr::V6(*asked.ip(), asked.scope_id())));
            send(fd, b"reply", peer, local.unwrap()).unwrap();
            assert_eq!(reply_source(&client, b"reply"), SocketAddr::V6(asked));
        }
    }

    /// 回环网卡上的 fe80::1 的 `port` 端口 / Port `port` of fe80::1 on the loopback interface
    #[cfg(not(target_os = "linux"))]
    fn link_local_on_loopback(port: u16) -> SocketAddrV6 {
        // SAFETY: 网卡名是以 NUL 结尾的字符串 / SAFETY: the interface name is a NUL-terminated string
        let interface = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            port,
            0,
            interface,
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
mod udp_batch_tests {
    use super::udp_batch::{BATCH, RECV_SIZE, Received, Replies};
    use super::udp_local_tests::wait_readable;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    fn recv_one(socket: &UdpSocket) -> Vec<u8> {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, _) = socket.recv_from(&mut buf).expect("a reply arrives");
        buf[..len].to_vec()
    }

    /// 成批收也一样：通配地址上收到的一批里，每个报文带着它发到的本机地址，成批发的回答从那个地址走；按地址重建、
    /// 再带上本机地址的对端（转发回来的回答就这样发）也一样
    /// Batched receives are the same: each datagram of a batch received on the wildcard address
    /// carries the local address it was sent to, and a batched reply leaves from it; so does one
    /// to a peer rebuilt from its address and given that local address, as a reply back from a
    /// forward is sent
    #[test]
    fn a_reply_carrying_the_local_address_leaves_from_it() {
        use super::LocalAddr;
        use super::udp_batch::Peer;
        use super::udp_local::receive_local_addresses;
        use super::udp_local_tests::LOOPBACK;
        use std::net::SocketAddr;

        let server = UdpSocket::bind("0.0.0.0:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let fd = server.as_raw_fd();
        receive_local_addresses(fd, false).unwrap();
        let port = server.local_addr().unwrap().port();
        let mut received = Received::default().with_local_addresses();
        let mut replies = Replies::default();

        for &asked in LOOPBACK {
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.send_to(b"query", (asked, port)).unwrap();
            wait_readable(&server);
            assert_eq!(received.recv(fd).unwrap(), 1);
            let (data, peer) = received.get(0).unwrap();
            assert_eq!(data, b"query");
            assert_eq!(peer.local(), Some(LocalAddr::V4(asked)));

            replies.clear();
            let rebuilt = Peer::of(peer.addr()).from_local(peer.local());
            for (reply, to) in [(&b"received"[..], peer), (b"rebuilt", rebuilt)] {
                let buf = replies.next_buf();
                buf.clear();
                buf.extend_from_slice(reply);
                replies.push(to);
            }
            assert_eq!(replies.send(fd, 0).unwrap(), 2);

            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buf = [0u8; 64];
            for expected in [&b"received"[..], b"rebuilt"] {
                let (len, from) = client.recv_from(&mut buf).expect("a reply arrives");
                assert_eq!(&buf[..len], expected);
                assert_eq!(from, SocketAddr::from((asked, port)), "{expected:?}");
            }
        }
    }

    /// 报文在 socket 要本机地址之前就排进来了：内核没给它记下，用报文头里的目的地址
    /// A datagram queued before the socket asked for local addresses: the kernel noted none
    /// for it, and the destination in its header serves
    #[test]
    fn a_datagram_queued_before_asking_still_gives_its_address() {
        use super::LocalAddr;
        use super::udp_local::receive_local_addresses;
        use std::net::Ipv4Addr;

        let server = UdpSocket::bind("0.0.0.0:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let port = server.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let asked = Ipv4Addr::new(127, 0, 0, 2);
        client.send_to(b"query", (asked, port)).unwrap();
        wait_readable(&server);

        receive_local_addresses(server.as_raw_fd(), false).unwrap();
        let mut received = Received::default().with_local_addresses();
        assert_eq!(received.recv(server.as_raw_fd()).unwrap(), 1);
        assert_eq!(
            received.get(0).unwrap().1.local(),
            Some(LocalAddr::V4(asked))
        );
    }

    /// IPv6 也一样：通配地址上收到的报文带着它发到的地址，回答从那个地址发出。不是链路本地地址时不带网卡号
    /// The same for IPv6: a datagram received on the wildcard address carries the address it
    /// was sent to, and the reply leaves from it. No interface goes with an address that is
    /// not link-local
    #[test]
    fn an_ipv6_reply_leaves_from_the_address_the_datagram_came_to() {
        use super::LocalAddr;
        use super::udp_local::receive_local_addresses;
        use std::net::Ipv6Addr;

        // 没有 IPv6 的机器上绑不了，不测 / Cannot bind on a machine without IPv6: not tested there
        let (Ok(server), Ok(client)) = (UdpSocket::bind("[::]:0"), UdpSocket::bind("[::1]:0"))
        else {
            return;
        };
        server.set_nonblocking(true).unwrap();
        let fd = server.as_raw_fd();
        receive_local_addresses(fd, true).unwrap();
        let port = server.local_addr().unwrap().port();
        client.connect((Ipv6Addr::LOCALHOST, port)).unwrap();
        client.send(b"query").unwrap();
        wait_readable(&server);

        let mut received = Received::default().with_local_addresses();
        assert_eq!(received.recv(fd).unwrap(), 1);
        let (_, peer) = received.get(0).unwrap();
        assert_eq!(peer.local(), Some(LocalAddr::V6(Ipv6Addr::LOCALHOST, 0)));

        let mut replies = Replies::default();
        replies.next_buf().extend_from_slice(b"reply");
        replies.push(peer);
        assert_eq!(replies.send(fd, 0).unwrap(), 1);
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(client.recv(&mut buf).expect("a reply arrives"), 5);
    }

    /// 没要本机地址的 socket，和以前一样：对端不带本机地址，回答由内核挑源地址
    /// A socket not asked for local addresses is as before: the peer carries none, and the
    /// kernel picks the reply's source
    #[test]
    fn without_asking_no_local_address_is_carried() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .send_to(b"query", server.local_addr().unwrap())
            .unwrap();
        wait_readable(&server);
        let mut received = Received::default();
        assert_eq!(received.recv(server.as_raw_fd()).unwrap(), 1);
        assert_eq!(received.get(0).unwrap().1.local(), None);
    }

    #[test]
    fn nothing_to_read_is_would_block() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let error = Received::default().recv(server.as_raw_fd()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    /// 一批里每个报文带着自己的对端，回答原样发回各自的对端，IPv4 和 IPv6 都一样
    /// Each datagram in a batch carries its own peer and each reply goes back to it, over IPv4 and IPv6 alike
    #[test]
    fn each_reply_goes_back_to_its_own_sender() {
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let server = UdpSocket::bind(local).unwrap();
            let target = server.local_addr().unwrap();
            let a = UdpSocket::bind(local).unwrap();
            let b = UdpSocket::bind(local).unwrap();
            let senders = [&a, &b, &a];
            for (k, sender) in senders.iter().enumerate() {
                sender.send_to(&[k as u8; 3], target).unwrap();
            }
            wait_readable(&server);
            let mut received = Received::default();
            assert_eq!(received.recv(server.as_raw_fd()).unwrap(), 3, "{local}");
            let mut replies = Replies::default();
            for (k, sender) in senders.iter().enumerate() {
                let (packet, peer) = received.get(k).unwrap();
                assert_eq!(packet, [k as u8; 3]);
                assert_eq!(peer.addr(), sender.local_addr().unwrap(), "{local}");
                let reply = replies.next_buf();
                reply.clear();
                reply.extend_from_slice(&[10 + k as u8; 5]);
                replies.push(peer);
            }
            assert!(received.get(3).is_none());
            assert_eq!(replies.send(server.as_raw_fd(), 0).unwrap(), 3);
            assert_eq!(recv_one(&a), [10; 5]);
            assert_eq!(recv_one(&b), [11; 5]);
            assert_eq!(recv_one(&a), [12; 5]);
        }
    }

    /// 超过一批的留给下一次收，一个不丢；没有了就是 WouldBlock
    /// What does not fit in a batch waits for the next receive, none lost; then it is WouldBlock
    #[test]
    fn more_than_a_batch_waits_for_the_next_receive() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        for k in 0..BATCH + 3 {
            client
                .send_to(&(k as u16).to_be_bytes(), server.local_addr().unwrap())
                .unwrap();
        }
        wait_readable(&server);
        let mut received = Received::default();
        assert_eq!(received.recv(server.as_raw_fd()).unwrap(), BATCH);
        assert_eq!(
            received.get(BATCH - 1).unwrap().0,
            (BATCH as u16 - 1).to_be_bytes()
        );
        assert_eq!(received.recv(server.as_raw_fd()).unwrap(), 3);
        assert_eq!(received.get(0).unwrap().0, (BATCH as u16).to_be_bytes());
        assert!(received.get(3).is_none());
        let error = received.recv(server.as_raw_fd()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert!(received.get(0).is_none());
    }

    /// 经 tokio 收：满的一批后面还有，没满的一批就是收空了，再来收是 WouldBlock；之后才到的报文等到可读照样收得到，
    /// 没有被收空时那一下清掉。以前每一批没满的后面都要再进内核收一次、拿到 EAGAIN 才算收空
    /// Receiving through tokio: more follows a full batch, a batch not full means the socket ran
    /// empty, and the next receive is WouldBlock; a datagram arriving after that is received once
    /// readable all the same, not cleared along with the socket running empty. Every batch not
    /// full used to be followed by one more receive in the kernel, empty only once that came
    /// back EAGAIN
    #[tokio::test]
    async fn a_batch_not_full_means_the_socket_ran_empty() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let send = |k: usize| {
            client
                .send_to(&(k as u16).to_be_bytes(), server.local_addr().unwrap())
                .unwrap();
        };
        (0..BATCH + 3).for_each(send);
        let mut received = Received::default();
        server.readable().await.unwrap();
        assert_eq!(received.recv_ready(&server).unwrap(), BATCH);
        assert_eq!(received.recv_ready(&server).unwrap(), 3);
        assert_eq!(received.get(2).unwrap().0, (BATCH as u16 + 2).to_be_bytes());
        let error = received.recv_ready(&server).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert!(received.get(0).is_none());

        send(BATCH + 3);
        tokio::time::timeout(Duration::from_secs(2), server.readable())
            .await
            .expect("the datagram arriving later is readable")
            .unwrap();
        assert_eq!(received.recv_ready(&server).unwrap(), 1);
        assert_eq!(received.get(0).unwrap().0, (BATCH as u16 + 3).to_be_bytes());
    }

    /// 比接收缓冲长的报文截到缓冲那么长，和单收时一样 / A datagram longer than the buffer is cut to it, as for single receives
    #[test]
    fn a_long_datagram_is_cut_to_the_buffer() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .send_to(&vec![7u8; RECV_SIZE + 100], server.local_addr().unwrap())
            .unwrap();
        wait_readable(&server);
        let mut received = Received::default();
        assert_eq!(received.recv(server.as_raw_fd()).unwrap(), 1);
        assert_eq!(received.get(0).unwrap().0, vec![7u8; RECV_SIZE]);
    }

    /// 从中间接着发只发剩下的：发送缓冲满过一次以后从这里继续
    /// Sending from the middle sends only the rest: where sending resumes after the buffer was full
    #[test]
    fn sending_from_the_middle_sends_only_the_rest() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        for k in 0..3u8 {
            client.send_to(&[k], server.local_addr().unwrap()).unwrap();
        }
        wait_readable(&server);
        let mut received = Received::default();
        assert_eq!(received.recv(server.as_raw_fd()).unwrap(), 3);
        let mut replies = Replies::default();
        for k in 0..3 {
            let (packet, peer) = received.get(k).unwrap();
            let reply = replies.next_buf();
            reply.clear();
            reply.extend_from_slice(packet);
            replies.push(peer);
        }
        assert_eq!(replies.send(server.as_raw_fd(), 1).unwrap(), 2);
        assert_eq!(replies.send(server.as_raw_fd(), 3).unwrap(), 0);
        assert_eq!(recv_one(&client), [1]);
        assert_eq!(recv_one(&client), [2]);
        client.set_nonblocking(true).unwrap();
        assert!(client.recv_from(&mut [0u8; 8]).is_err());
    }
}
