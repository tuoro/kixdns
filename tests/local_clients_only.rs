//! 只服务本地客户端（`settings.local_clients_only`）落在真的内核上：开关打开时，环回来源照常答，UDP 和 TCP 都是，
//! 配置里写着这个设置照常启动。不是本地客户端的来源（见 `src/local_clients.rs` 的测试）在真的 socket 上做不出来——
//! 来源地址改不了——所以拒的那一边在库里的真实监听口上测（见 `src/listeners/tests.rs`）。
//!
//! Only local clients served (`settings.local_clients_only`) on the real kernel: with the switch on
//! loopback sources are answered as usual, over UDP and TCP alike, and a configuration writing the
//! setting starts. A source that is not a local client (see the tests of `src/local_clients.rs`)
//! cannot be made to come from a real socket here -- its address cannot be changed -- so the
//! refusing side is tested on the library's real listening sockets (see `src/listeners/tests.rs`).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};

mod common;
use common::{ask, eventually, first_a, free_port, run_logging};

/// 把一份只服务本地客户端开关为 `local_clients_only`、答 192.0.2.1 的配置写进 `path`
/// Writes a configuration answering 192.0.2.1 with the switch on serving local clients alone set to
/// `local_clients_only` into `path`
fn write_config(path: &Path, port: u16, local_clients_only: bool) {
    let config = serde_json::json!({
        "settings": {
            "bind_udp": format!("127.0.0.1:{port}"),
            "bind_tcp": format!("127.0.0.1:{port}"),
            "default_upstream": "127.0.0.1:9",
            "local_clients_only": local_clients_only,
        },
        "pipelines": [{
            "id": "main",
            "rules": [{
                "name": "ok",
                "matchers": [{ "type": "any" }],
                "actions": [{ "type": "static_ip_response", "ip": "192.0.2.1" }],
            }],
        }],
    });
    std::fs::write(path, config.to_string()).unwrap();
}

/// 经 TCP 问一次 `port` 上的内核 `name` 的 A 记录，读回回答；连不上、读不到都是 None
/// Asks the kernel on `port` over TCP once for `name`'s A record and reads the answer back; None when
/// it cannot be connected to or read
fn tcp_answer(port: u16, name: &str, id: u16) -> Option<Message> {
    let attempt = || -> std::io::Result<Message> {
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&to, Duration::from_millis(500))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        let query = query.to_vec().unwrap();
        stream.write_all(&(query.len() as u16).to_be_bytes())?;
        stream.write_all(&query)?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len)?;
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut answer)?;
        Message::from_vec(&answer).map_err(std::io::Error::other)
    };
    attempt().ok()
}

/// 开关打开时，环回来源照常有回答：UDP 和 TCP 各问一次，答的都是配置里的地址
/// With the switch on, loopback sources are still answered: asked over UDP and TCP alike, both get
/// the address of the configuration
#[test]
fn a_kernel_serving_local_clients_only_answers_loopback_sources() {
    let dir = tempfile::TempDir::new().unwrap();
    let port = free_port();
    let config = dir.path().join("config.json");
    write_config(&config, port, true);
    let kernel = run_logging(&config, &dir.path().join("kixdns.log"), None);
    assert!(
        eventually(Duration::from_secs(20), || ask(port, "udp.test").is_some()),
        "the kernel did not answer over UDP"
    );
    assert_eq!(
        ask(port, "udp.test").and_then(|reply| first_a(&reply)),
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(
        tcp_answer(port, "tcp.test", 21).and_then(|reply| first_a(&reply)),
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    );
    drop(kernel);
}

/// 开关关着（不写它就是这个，默认 false）时和以前一模一样：环回来源照常答
/// With the switch off (what not writing it gives, false by default) nothing changes: loopback
/// sources are answered as before
#[test]
fn a_kernel_with_the_switch_off_answers_as_before() {
    let dir = tempfile::TempDir::new().unwrap();
    let port = free_port();
    let config = dir.path().join("config.json");
    write_config(&config, port, false);
    let kernel = run_logging(&config, &dir.path().join("kixdns.log"), None);
    assert!(
        eventually(Duration::from_secs(20), || ask(port, "udp.test").is_some()),
        "the kernel did not answer over UDP"
    );
    assert_eq!(
        tcp_answer(port, "tcp.test", 22).and_then(|reply| first_a(&reply)),
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    );
    drop(kernel);
}
