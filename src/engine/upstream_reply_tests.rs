//! 上游的应答先要真是应答（见 `proto_utils::answers_query`）；缓存前把结构走一遍（见
//! `proto_utils::well_formed_reply`）；TTL 最高位为 1 时按 0 算（见 `proto_utils::received_ttl`）；
//! RCODE 带上 OPT 里的扩展部分，扩展 RCODE 算作失败的尝试（见 `upstream::is_failure_reply`）。
//! An upstream's reply has to be a reply at all (see `proto_utils::answers_query`); its
//! structure is walked before it is cached (see `proto_utils::well_formed_reply`); a TTL
//! with the top bit set counts as 0 (see `proto_utils::received_ttl`); and the RCODE
//! includes the OPT's extended part, an extended RCODE counting as a failed attempt (see
//! `upstream::is_failure_reply`).

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{Alpn, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, CNAME, HTTPS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinDecodable;

use crate::engine::Engine;
use crate::engine::test_support::{
    self as support, counting_settings, engine_from, peer, upstream,
};

/// 真正的应答给的地址 / The address the real answer gives
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// `query` 的应答：照抄 ID、RD 和问题，RCODE 为 `rcode`，带上 `answers`
/// The reply to `query`: its ID, RD and question, RCODE `rcode`, with `answers`
fn reply_to(query: &Message, rcode: ResponseCode, answers: Vec<Record>) -> Message {
    let mut reply = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.metadata.response_code = rcode;
    reply.add_queries(query.queries.iter().cloned());
    reply.insert_answers(answers);
    reply
}

/// 一条 TTL 为 `ttl` 的 [`ANSWER`] 记录 / An [`ANSWER`] record with TTL `ttl`
fn a_record(query: &Message, ttl: u32) -> Record {
    Record::from_rdata(query.queries[0].name().clone(), ttl, RData::A(A(ANSWER)))
}

/// 真正的应答：一条 TTL 300 的 A 记录 / The real answer: one A record with TTL 300
fn answer(query: &Message) -> Vec<u8> {
    reply_to(query, ResponseCode::NoError, vec![a_record(query, 300)])
        .to_vec()
        .unwrap()
}

/// 把请求都转发给 `upstreams` 的引擎 / An engine forwarding everything to `upstreams`
fn engine(upstreams: &[&str]) -> Engine {
    engine_from(serde_json::json!({
        "settings": counting_settings(serde_json::json!({})),
        "pipelines": [{ "id": "main", "rules": [{
            "name": "all",
            "matchers": [{ "type": "any" }],
            "actions": [{ "type": "forward", "upstream": upstreams }]
        }]}]
    }))
}

fn query(name: &str, qtype: RecordType) -> Vec<u8> {
    let mut request = Message::new(0x5157, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(Name::from_str(name).unwrap(), qtype));
    request.to_vec().unwrap()
}

async fn ask(engine: &Engine, name: &str, qtype: RecordType) -> Bytes {
    support::ask(engine, &query(name, qtype), peer()).await
}

/// 应答的 RCODE 和第一条 A 记录（地址、TTL）/ A reply's RCODE and its first A record (address, TTL)
fn read(reply: &Bytes) -> (ResponseCode, Option<(Ipv4Addr, u32)>) {
    let reply = Message::from_bytes(reply).expect("parse reply");
    let first = reply.answers.iter().find_map(|record| match &record.data {
        RData::A(address) => Some((address.0, record.ttl)),
        _ => None,
    });
    (reply.metadata.response_code, first)
}

/// QR 没置位（查询原样弹了回来）或 opcode 不对的报文不是应答：查询接着等真正的应答
/// A message without QR (the query itself coming back) or with another opcode is no
/// reply: the query keeps waiting for the real answer
#[tokio::test]
async fn a_message_that_answers_nothing_is_not_taken_as_the_answer() {
    let up = upstream(|query| {
        let echoed = query.to_vec().unwrap();
        // Another address, so taking it would show / 换一个地址，收下它就看得出来
        let mut other = a_record(query, 300);
        other.data = RData::A(A::new(192, 0, 2, 66));
        let mut other_opcode = reply_to(query, ResponseCode::NoError, vec![other])
            .to_vec()
            .unwrap();
        // Opcode STATUS (2) / opcode 为 STATUS（2）
        other_opcode[2] = (other_opcode[2] & !0x78) | (2 << 3);
        vec![
            (Duration::ZERO, echoed),
            (Duration::ZERO, other_opcode),
            (Duration::from_millis(100), answer(query)),
        ]
    })
    .await;
    let engine = engine(&[&up.address]);
    assert_eq!(
        read(&ask(&engine, "example.com.", RecordType::A).await),
        (ResponseCode::NoError, Some((ANSWER, 300)))
    );
}

/// 快的上游回一个扩展 RCODE（BADVERS，16），慢的上游给真正的应答：用慢的那个
/// The fast upstream replies with an extended RCODE (BADVERS, 16) and the slow one
/// with the real answer: the slow one's is used
#[tokio::test]
async fn an_extended_rcode_does_not_win_the_race() {
    let fast = upstream(|query| {
        let mut badvers = reply_to(query, ResponseCode::BADVERS, Vec::new());
        badvers.set_edns(Edns::new());
        vec![(Duration::ZERO, badvers.to_vec().unwrap())]
    })
    .await;
    let slow = upstream(|query| vec![(Duration::from_millis(100), answer(query))]).await;
    let engine = engine(&[&fast.address, &slow.address]);
    assert_eq!(
        read(&ask(&engine, "example.com.", RecordType::A).await),
        (ResponseCode::NoError, Some((ANSWER, 300)))
    );
    assert_eq!(fast.queries(), 1, "the fast upstream was asked");
}

/// 记录结构 hickory 读不了的应答照样交给客户端，但不缓存：同一个问题再问一次又问上游
/// A reply whose records hickory cannot read still goes to the client but is not
/// cached: asking the same again asks the upstream again
#[tokio::test]
async fn a_reply_hickory_cannot_read_is_passed_on_but_not_cached() {
    let up = upstream(|query| {
        let target = Name::from_str("target.example.").unwrap();
        let mut reply = reply_to(
            query,
            ResponseCode::NoError,
            vec![Record::from_rdata(
                query.queries[0].name().clone(),
                300,
                RData::CNAME(CNAME(target)),
            )],
        )
        .to_vec()
        .unwrap();
        // Two bytes more in the CNAME's RDATA than its name: the framing holds, the
        // record does not / CNAME 的 RDATA 比名字多两个字节：记录框架没问题，记录本身不对
        let rd_len_at = reply.len() - 2 - "target.example.".len() - 1;
        let rd_len = u16::from_be_bytes([reply[rd_len_at], reply[rd_len_at + 1]]) + 2;
        reply[rd_len_at..rd_len_at + 2].copy_from_slice(&rd_len.to_be_bytes());
        reply.extend_from_slice(&[0xAB, 0xCD]);
        assert!(Message::from_vec(&reply).is_err(), "hickory refuses it");
        vec![(Duration::ZERO, reply)]
    })
    .await;
    let engine = engine(&[&up.address]);
    for round in 1..=2 {
        let reply = ask(&engine, "example.com.", RecordType::A).await;
        assert_eq!(&reply[reply.len() - 2..], [0xAB, 0xCD], "round {round}");
        assert_eq!(up.queries(), round, "round {round}");
    }
}

/// 记录框架坏掉、快速解析和 hickory 都读不了的应答（应答段说有一条记录，报文却到问题段就完了）：
/// 这次请求按出错处理，客户端拿到 SERVFAIL，什么也不缓存
/// A reply whose record framing is broken, so neither the quick parse nor hickory can
/// read it (the answer count says one record, but the message ends after the question):
/// the request ends in an error, the client gets SERVFAIL, and nothing is cached
#[tokio::test]
async fn a_reply_neither_parser_reads_is_answered_servfail() {
    let up = upstream(|query| {
        let mut reply = reply_to(query, ResponseCode::NoError, Vec::new())
            .to_vec()
            .unwrap();
        reply[7] = 1;
        assert!(crate::proto_utils::parse_response_quick(&reply).is_none());
        assert!(Message::from_vec(&reply).is_err());
        vec![(Duration::ZERO, reply)]
    })
    .await;
    let engine = engine(&[&up.address]);
    for round in 1..=2 {
        assert_eq!(
            read(&ask(&engine, "example.com.", RecordType::A).await),
            (ResponseCode::ServFail, None),
            "round {round}"
        );
        assert_eq!(up.queries(), round, "round {round}: nothing cached");
    }
}

/// 两种解析都读不了的应答算这次转发失败，和上游没回答一样：同时在等的请求拿到同一个 SERVFAIL，上游只问一次。以前这次请求
/// 出错，条目放下了却没交出结果，等着的请求一个接一个自己再去问，六个同时来的要依次等六轮
/// A reply neither parser reads fails this forward as an upstream giving no answer does: the
/// requests waiting at once get the same SERVFAIL, the upstream asked once. The request used
/// to end in an error, its entry
/// let go with no outcome handed over, and the waiters asked again one after another, six
/// arriving together waiting six rounds in turn
#[tokio::test]
async fn waiters_share_the_servfail_of_a_reply_neither_parser_reads() {
    let up = upstream(|query| {
        let mut reply = reply_to(query, ResponseCode::NoError, Vec::new())
            .to_vec()
            .unwrap();
        reply[7] = 1;
        vec![(Duration::from_millis(100), reply)]
    })
    .await;
    let engine = engine(&[&up.address]);
    let packet = query("example.com.", RecordType::A);
    let replies = futures::future::join_all((1..=6).map(|client| {
        let peer = std::net::SocketAddr::from(([10, 0, 0, client], 53000));
        support::ask(&engine, &packet, peer)
    }))
    .await;
    for reply in &replies {
        assert_eq!(read(reply), (ResponseCode::ServFail, None));
    }
    assert_eq!(up.queries(), 1, "the waiters got the leader's SERVFAIL");
}

/// 这里不逐字节检查的类型（HTTPS）由 hickory 读，读得了就照常缓存
/// A type not checked byte by byte here (HTTPS) is read by hickory and cached as usual
/// when it can be read
#[tokio::test]
async fn a_reply_only_hickory_reads_is_still_cached() {
    let up = upstream(|query| {
        let https = SVCB::new(
            1,
            Name::root(),
            vec![(
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(vec!["h2".to_string()])),
            )],
        );
        let record = Record::from_rdata(
            query.queries[0].name().clone(),
            300,
            RData::HTTPS(HTTPS(https)),
        );
        vec![(
            Duration::ZERO,
            reply_to(query, ResponseCode::NoError, vec![record])
                .to_vec()
                .unwrap(),
        )]
    })
    .await;
    let engine = engine(&[&up.address]);
    for _ in 0..2 {
        let reply = Message::from_bytes(&ask(&engine, "example.com.", RecordType::HTTPS).await)
            .expect("parse reply");
        assert_eq!(reply.answers[0].record_type(), RecordType::HTTPS);
    }
    assert_eq!(up.queries(), 1, "answered from the cache");
}

/// 带 CNAME 的否定应答只留到 SOA 的负缓存 TTL：之前从缓存答，到点后再问上游（RFC 2308 第 5 节）
/// A negative reply with a CNAME stays only for the SOA's negative TTL: answered from the
/// cache until then, and the upstream is asked again after (RFC 2308 section 5)
#[tokio::test]
async fn a_negative_reply_with_a_cname_stays_only_for_the_negative_ttl() {
    let up = upstream(|query| {
        let target = Name::from_str("target.example.").unwrap();
        let alias = Record::from_rdata(
            query.queries[0].name().clone(),
            3600,
            RData::CNAME(CNAME(target)),
        );
        let mut reply = reply_to(query, ResponseCode::NXDomain, vec![alias]);
        let zone = Name::from_str("example.").unwrap();
        reply.add_authority(Record::from_rdata(
            zone.clone(),
            1,
            RData::SOA(SOA::new(zone.clone(), zone, 1, 60, 60, 60, 1)),
        ));
        vec![(Duration::ZERO, reply.to_vec().unwrap())]
    })
    .await;
    let engine = engine_from(serde_json::json!({
        "settings": counting_settings(serde_json::json!({ "min_ttl": 0 })),
        "pipelines": [{ "id": "main", "rules": [{
            "name": "all",
            "matchers": [{ "type": "any" }],
            "actions": [{ "type": "forward", "upstream": up.address }]
        }]}]
    }));

    for _ in 0..2 {
        ask(&engine, "alias.example.", RecordType::A).await;
    }
    assert_eq!(up.queries(), 1, "answered from the cache");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    ask(&engine, "alias.example.", RecordType::A).await;
    assert_eq!(up.queries(), 2, "the negative TTL ran out");
}

/// 最高位为 1 的 TTL 按 0 算（RFC 2181 第 8 节）：客户端看到 0，应答不缓存；否定应答的 SOA 也一样
/// A TTL with the top bit set counts as 0 (RFC 2181 section 8): the client sees 0 and
/// the answer is not cached; so with a negative answer's SOA
#[tokio::test]
async fn a_ttl_with_the_top_bit_set_counts_as_zero() {
    const TOP_BIT: u32 = 0x8000_0001;
    let up = upstream(|query| {
        let reply = if query.queries[0].name().to_string().starts_with("missing") {
            let zone = Name::from_str("example.com.").unwrap();
            let mut reply = reply_to(query, ResponseCode::NXDomain, Vec::new());
            reply.add_authority(Record::from_rdata(
                zone.clone(),
                TOP_BIT,
                RData::SOA(SOA::new(zone.clone(), zone, 1, 60, 60, 60, TOP_BIT)),
            ));
            reply
        } else {
            reply_to(query, ResponseCode::NoError, vec![a_record(query, TOP_BIT)])
        };
        vec![(Duration::ZERO, reply.to_vec().unwrap())]
    })
    .await;
    let engine = engine(&[&up.address]);
    for round in 1..=2 {
        assert_eq!(
            read(&ask(&engine, "example.com.", RecordType::A).await),
            (ResponseCode::NoError, Some((ANSWER, 0))),
            "round {round}"
        );
        let negative = ask(&engine, "missing.example.com.", RecordType::A).await;
        let negative = Message::from_bytes(&negative).expect("parse reply");
        assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(negative.authorities[0].ttl, 0, "round {round}");
        assert_eq!(up.queries(), 2 * round, "round {round}: nothing cached");
    }
}

/// 响应动作的 forward 没写 upstream 时用 default_upstream，手上已有应答时也一样
/// A response action's forward without an upstream uses default_upstream, also with an
/// answer in hand
#[tokio::test]
async fn a_response_forward_without_an_upstream_goes_to_the_default_upstream() {
    let (first_address, default_address) =
        (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let first = support::answering_upstream(first_address, 60).await;
    let default = support::answering_upstream(default_address, 60).await;
    let engine = engine_from(serde_json::json!({
        "settings": counting_settings(serde_json::json!({ "default_upstream": default.address })),
        "pipelines": [{ "id": "main", "rules": [{
            "name": "ask again",
            "matchers": [{ "type": "any" }],
            "actions": [{ "type": "forward", "upstream": first.address }],
            "response_matchers": [{ "type": "response_answer_ip", "cidr": "192.0.2.1/32" }],
            "response_actions_on_match": [{ "type": "forward" }],
            "response_actions_on_miss": [{ "type": "allow" }]
        }] }]
    }));

    let reply = support::ask(&engine, &query("again.test", RecordType::A), peer()).await;

    assert_eq!(support::first_a(&reply), Some(default_address));
    assert_eq!((first.queries(), default.queries()), (1, 1));
}

/// 只写了一个、前后带空白的默认上游，问它的每条路都照去掉空白的地址问，和校验读它、和 forward 写的上游一样：没有规则
/// 作决定、allow、不写 upstream 的 forward，请求阶段和回答阶段都是
/// A default upstream written alone with spaces around it is asked at the address without
/// them on every path that asks it, as the validation reads it and as the upstreams a forward
/// writes are asked: with no rule deciding, on an allow, and by a forward writing no upstream,
/// in the request phase and in the answer phase
#[tokio::test]
async fn a_default_upstream_with_spaces_around_it_is_asked_on_every_path() {
    use serde_json::json;
    let (first_address, default_address) =
        (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let first = support::answering_upstream(first_address, 60).await;
    let default = support::answering_upstream(default_address, 60).await;
    let rule = |extra: serde_json::Value| {
        let mut rule = json!({ "name": "r", "matchers": [{ "type": "any" }] });
        rule.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!([rule])
    };
    let cases = [
        ("no rule deciding", json!([])),
        ("allow", rule(json!({ "actions": [{ "type": "allow" }] }))),
        (
            "request-phase forward",
            rule(json!({ "actions": [{ "type": "forward" }] })),
        ),
        (
            "answer-phase forward",
            rule(json!({
                "actions": [{ "type": "forward", "upstream": first.address }],
                "response_matchers": [{ "type": "response_answer_ip", "cidr": "192.0.2.1/32" }],
                "response_actions_on_match": [{ "type": "forward" }]
            })),
        ),
    ];
    for (case, rules) in &cases {
        let engine = engine_from(json!({
            "settings": counting_settings(json!({
                "default_upstream": format!(" {} ", default.address)
            })),
            "pipelines": [{ "id": "main", "rules": rules }]
        }));
        let reply = support::ask(&engine, &query("spaced.test", RecordType::A), peer()).await;
        assert_eq!(support::first_a(&reply), Some(default_address), "{case}");
    }
    assert_eq!((first.queries(), default.queries()), (1, cases.len()));
}

/// 请求在路上时换了 min_ttl：应答的 TTL 照请求开始时那份配置收，写进的也是那份配置的缓存命名空间，换回那份配置以后命中
/// 缓存的照样是它。这里 min_ttl 0 上的请求在路上时换成 300，上游这才回答 TTL 60：客户端拿到 60，换回 0 以后命中缓存的
/// 也是 60；反过来 300 上的请求拿到抬过的 300。请求阶段的转发和回答检查以后的转发都一样
/// A reply across a change of min_ttl takes its TTLs by the configuration the request started
/// with, the one whose cache namespace it is written into, and that is what a cache hit gets
/// once that configuration is back. Here a request under min_ttl 0 is on its way when 300 goes
/// in, and only then does the upstream answer with TTL 60: the client gets 60, and so does a
/// cache hit once 0 is back; the other way round the request under 300 gets the 300 raised to.
/// A forward of the request phase and one after an answer check alike
#[tokio::test]
async fn a_reply_across_a_reload_takes_the_ttls_of_its_own_configuration() {
    use crate::engine::geo_reload_tests::wait_for;
    use serde_json::json;
    const AGAIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    for asked_again in [false, true] {
        for (from, to) in [(0, 300), (300, 0)] {
            let case = format!("asked again {asked_again}, min_ttl {from} then {to}");
            let (held, answers) = support::answering_upstream_held(ANSWER, 60).await;
            let again = support::answering_upstream(AGAIN, 60).await;
            let config = |min_ttl: u32| {
                let mut rule = json!({
                    "name": "all",
                    "matchers": [{ "type": "any" }],
                    "actions": [{ "type": "forward", "upstream": held.address }]
                });
                if asked_again {
                    rule["response_matchers"] =
                        json!([{ "type": "response_answer_ip", "cidr": "192.0.2.1/32" }]);
                    rule["response_actions_on_match"] =
                        json!([{ "type": "forward", "upstream": again.address }]);
                }
                let config = json!({
                    "settings": counting_settings(json!({ "min_ttl": min_ttl })),
                    "pipelines": [{ "id": "main", "rules": [rule] }]
                });
                crate::matcher::RuntimePipelineConfig::from_config(
                    serde_json::from_value(config).expect("parse config"),
                )
                .expect("build runtime config")
            };
            let engine = Engine::new(config(from), "test".to_string()).expect("engine");
            let (address, ttl) = (if asked_again { AGAIN } else { ANSWER }, from.max(60));

            let (reply, ()) = tokio::join!(ask(&engine, "example.com.", RecordType::A), async {
                wait_for("the query must reach the upstream", || held.queries() == 1).await;
                engine.reload(config(to));
                answers.release();
            });
            let expected = (ResponseCode::NoError, Some((address, ttl)));
            assert_eq!(read(&reply), expected, "{case}");

            engine.reload(config(from));
            let (rcode, hit) = read(&ask(&engine, "example.com.", RecordType::A).await);
            let (hit_address, hit_ttl) = hit.expect("an A record");
            assert_eq!(
                (rcode, hit_address),
                (ResponseCode::NoError, address),
                "{case}"
            );
            assert!(
                (ttl - 2..=ttl).contains(&hit_ttl),
                "{case}: {hit_ttl} from the cache"
            );
            assert_eq!(held.queries(), 1, "{case}: answered from the cache");
        }
    }
}

/// 记录的 RDATA 超出报文末尾时，这份应答谁都读不了：不原样转给客户端，算这次转发失败
/// A record whose RDATA runs past the end of the message leaves a reply no one can read: it is
/// not handed to the client as it is, and the forward counts as failed
#[tokio::test]
async fn a_reply_cut_inside_a_record_is_a_failed_forward() {
    let up = upstream(|query| {
        let mut cut = answer(query);
        let end = cut.len();
        // A 记录的 RDATA 是最后四字节，把它的 RDLENGTH 改成 40 / The A record's RDATA is the last
        // four bytes; its RDLENGTH is set to 40
        assert_eq!(&cut[end - 4..], &[192, 0, 2, 1]);
        cut[end - 6..end - 4].copy_from_slice(&40u16.to_be_bytes());
        vec![(Duration::ZERO, cut)]
    })
    .await;
    let engine = engine(&[&up.address]);
    let reply = ask(&engine, "example.com.", RecordType::A).await;
    assert_eq!(read(&reply).0, ResponseCode::ServFail);
}

/// 记录都在报文之内、只是内容 hickory 读不了：照旧原样交出（不缓存），客户端拿到的字节一字不差
/// Every record within the message and only its content beyond hickory: handed over as it is, not
/// cached, the bytes the client gets being the upstream's own
#[tokio::test]
async fn a_reply_no_parser_reads_but_laid_out_whole_is_handed_over_as_it_is() {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = std::sync::Arc::clone(&seen);
    let up = upstream(move |query| {
        let mut odd = answer(query);
        let end = odd.len();
        // 类型改成 RRSIG（46），RDATA 仍是那四字节：边界在报文之内，内容不是一条 RRSIG
        // The type becomes RRSIG (46) with the same four bytes of RDATA: within the message as it
        // is, but not a RRSIG inside
        odd[end - 14..end - 12].copy_from_slice(&46u16.to_be_bytes());
        *recorded.lock().unwrap() = odd.clone();
        vec![(Duration::ZERO, odd)]
    })
    .await;
    let engine = engine(&[&up.address]);
    let reply = ask(&engine, "example.com.", RecordType::A).await;
    let handed_out = seen.lock().unwrap().clone();
    // 事务 ID 换成客户端那个（见 `proto_utils::reply_as_asked`），别的字节一字不差
    // The transaction ID becomes the client's (see `proto_utils::reply_as_asked`); every other
    // byte is the upstream's own
    assert_eq!(reply.len(), handed_out.len());
    assert_eq!(&reply[2..], &handed_out[2..], "the rest went out unchanged");
}

/// SOA 的 RDATA 超出报文末尾时同样算失败：结构坏掉的不能原样转给客户端
/// An SOA whose RDATA runs past the end counts as failed too: a reply whose structure is broken is
/// not handed over
#[tokio::test]
async fn a_reply_cut_inside_its_soa_is_a_failed_forward() {
    let up = upstream(|query| {
        let mut cut = reply_to(query, ResponseCode::NoError, Vec::new())
            .to_vec()
            .unwrap();
        // 一条 Authority 段里的 SOA，RDATA 写成一个字节 / One SOA in the Authority section, its
        // RDATA written as a single byte
        let name = [0u8; 1];
        let mut record = Vec::new();
        record.extend_from_slice(&name);
        record.extend_from_slice(&6u16.to_be_bytes());
        record.extend_from_slice(&1u16.to_be_bytes());
        record.extend_from_slice(&300u32.to_be_bytes());
        record.extend_from_slice(&1u16.to_be_bytes());
        record.push(0);
        cut[3] = (cut[3] & !0x0F) | 0x03; // NXDOMAIN / NXDOMAIN
        cut[9..11].copy_from_slice(&1u16.to_be_bytes()); // authority count / 1 条 Authority
        cut.extend_from_slice(&record);
        vec![(Duration::ZERO, cut)]
    })
    .await;
    let engine = engine(&[&up.address]);
    let reply = ask(&engine, "example.com.", RecordType::A).await;
    assert_eq!(read(&reply).0, ResponseCode::ServFail);
}
