//! 引擎产出的每个应答记一条 INFO 应答记录，快速路径的也算；它不是送达回执。没等到应答就被取消的请求记另一种事件（以错误
//! 结束的客户端请求也有应答：SERVFAIL）；重试和后台刷新不是给客户端的应答，不记。
//! One INFO response record per answer produced by the engine, including fast paths.
//! This is not a delivery receipt. A request cancelled before its answer uses a separate
//! event (a client request ending in an error still has one: SERVFAIL); retries and
//! background refresh are not client responses.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::serialize::binary::BinDecodable;

#[derive(Default)]
pub(crate) struct ResponseInfo {
    pub pipeline: Option<Arc<str>>,
    pub upstream: Option<Source>,
    pub cache_hit: bool,
    /// 这条日志写不写（见 [`ResponseLog::with_pipeline`]）：不写时 [`ResponseInfo::served_from_cache`]
    /// 连上游的引用计数都不动
    /// Whether this record is written (see [`ResponseLog::with_pipeline`]): when it is not,
    /// [`ResponseInfo::served_from_cache`] does not even touch the upstream's reference count
    enabled: bool,
}

/// 应答从哪里来，记在响应日志的 upstream 里。规则给的、等到的两种是固定的名字，不必每个请求都为它分配一个 `Arc<str>`
/// Where an answer came from, the upstream of the response record. The two of the rules and
/// of a wait are fixed names, with no `Arc<str>` to allocate for them on every request
pub(crate) enum Source {
    /// 规则给的本地应答 / A local answer the rules gave
    Static,
    /// 等到的别人那次同样的转发的应答 / The answer of the same forward another made, waited on
    Inflight,
    /// 作答的上游 / The upstream that answered
    Upstream(Arc<str>),
}

impl Source {
    fn as_str(&self) -> &str {
        match self {
            Self::Static => "static",
            Self::Inflight => "inflight",
            Self::Upstream(upstream) => upstream,
        }
    }
}

impl ResponseInfo {
    /// 应答取自缓存的 `hit`：来源记成它的上游，规则给的本地应答记成 [`Source::Static`]
    /// The answer comes from the cached `hit`: its upstream is the source, or
    /// [`Source::Static`] for a local answer the rules gave
    pub(crate) fn served_from_cache(&mut self, hit: &crate::cache::CacheEntry) {
        // 日志不写时没人看这几样：上游的 Arc 在全 worker 共用，动它一次就是所有核都写的引用计数加减
        // Nobody looks at these when the record is not written: the upstream's Arc is shared by
        // every worker, and touching it costs a reference count every core writes up and down
        if !self.enabled {
            return;
        }
        self.cache_hit = true;
        self.upstream = Some(
            hit.upstream
                .clone()
                .map_or(Source::Static, Source::Upstream),
        );
    }

    /// 应答来自上游 `upstream`：日志要写时记下它；不写时连它的引用计数都不动，理由同 [`Self::served_from_cache`]
    /// The answer comes from the upstream `upstream`: noted when the record is written; when it
    /// is not, not even its reference count is touched, for the reason given at
    /// [`Self::served_from_cache`]
    pub(crate) fn answered_by(&mut self, upstream: &Arc<str>) {
        if self.enabled {
            self.upstream = Some(Source::Upstream(Arc::clone(upstream)));
        }
    }
}

pub(crate) struct ResponseLog<'a> {
    pub info: ResponseInfo,
    qname: &'a str,
    qtype: RecordType,
    peer: SocketAddr,
    start: Instant,
    rcode: Option<ResponseCode>,
    answered: bool,
}

impl<'a> ResponseLog<'a> {
    /// 请求 `qname` 的响应日志，记在 `pipeline` 给出的 pipeline 名字下。这条日志不写时不去要那个名字：要一次就是所有核
    /// 都写的引用计数加减各一次
    /// The response record of request `qname`, under the pipeline name `pipeline` gives. When this
    /// record will not be written the name is not asked for: asking takes the reference count
    /// every core writes up and down once
    pub fn with_pipeline(
        qname: &'a str,
        qtype: RecordType,
        peer: SocketAddr,
        pipeline: impl FnOnce() -> Arc<str>,
        start: Instant,
        background: bool,
    ) -> Self {
        let enabled = !background
            && tracing::enabled!(target: "kixdns::engine::phases", tracing::Level::INFO);
        Self {
            info: ResponseInfo {
                enabled,
                pipeline: enabled.then(pipeline),
                ..Default::default()
            },
            qname,
            qtype,
            peer,
            start,
            // No response exists yet; never infer an RCODE from a dropped future.
            rcode: None,
            answered: false,
        }
    }

    pub fn answered(&mut self, bytes: &[u8]) {
        if !self.info.enabled {
            return;
        }
        self.rcode = crate::proto_utils::parse_response_quick(bytes)
            .map(|response| response.rcode)
            .or_else(|| {
                Message::from_bytes(bytes)
                    .ok()
                    .map(|message| message.metadata.response_code)
            });
        // An answer exists even if it does not parse as DNS.
        self.answered = true;
    }
}

impl Drop for ResponseLog<'_> {
    fn drop(&mut self) {
        if !self.info.enabled {
            return;
        }
        let rcode = self
            .rcode
            .map(|code| crate::observe::rcode_name(code.into()));
        // Keep the existing target so deployed RUST_LOG filters still work.
        tracing::info!(
            target: "kixdns::engine::phases",
            event = if self.answered { "dns_response" } else { "dns_request_finished" },
            qname = %self.qname,
            qtype = ?self.qtype,
            client_ip = %self.peer.ip(),
            pipeline = self.info.pipeline.as_deref().unwrap_or(""),
            upstream = self.info.upstream.as_ref().map_or("", Source::as_str),
            rcode = rcode.as_deref(),
            cache_hit = self.info.cache_hit,
            latency_ms = self.start.elapsed().as_millis() as u64,
            status = if self.answered { "completed" } else { "cancelled" },
            "client request finished"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheEntry;
    use crate::proto_utils::QueryFlags;
    use bytes::Bytes;

    fn entry(upstream: Option<Arc<str>>) -> CacheEntry {
        CacheEntry::from_response(
            Bytes::from_static(&[0u8; 12]),
            ResponseCode::NoError,
            upstream,
            "example.com",
            Arc::from("main"),
            u16::from(RecordType::A),
            u16::from(hickory_proto::rr::DNSClass::IN),
            QueryFlags::RECURSIVE,
            300,
        )
    }

    /// 日志不写时，缓存命中的应答既不改上游的引用计数，也不记来源：没有谁会读它
    /// With the record not written, a cache hit neither touches the upstream's reference count
    /// nor notes where it came from: nobody reads either
    #[test]
    fn a_record_not_written_leaves_the_upstream_alone() {
        let upstream: Arc<str> = Arc::from("1.1.1.1:53");
        let hit = entry(Some(Arc::clone(&upstream)));
        let mut info = ResponseInfo::default();
        let before = Arc::strong_count(&upstream);
        info.served_from_cache(&hit);
        assert_eq!(Arc::strong_count(&upstream), before);
        assert!(!info.cache_hit);
        assert!(info.upstream.is_none());
    }

    /// 日志没开时，答上的那一次不改上游的引用计数；日志要写时才记下来源的那个上游
    /// With the record not written, an answered forward leaves the upstream's reference count
    /// alone; a record that is written notes where it came from
    #[test]
    fn an_answer_leaves_the_upstream_alone_when_the_record_is_not_written() {
        let upstream: Arc<str> = Arc::from("1.1.1.1:53");
        let mut info = ResponseInfo::default();
        let before = Arc::strong_count(&upstream);
        info.answered_by(&upstream);
        assert_eq!(Arc::strong_count(&upstream), before);
        assert!(info.upstream.is_none());

        let mut written = ResponseInfo {
            enabled: true,
            ..Default::default()
        };
        written.answered_by(&upstream);
        match &written.upstream {
            Some(Source::Upstream(name)) => assert_eq!(&**name, "1.1.1.1:53"),
            _ => panic!("the record does not name the answering upstream"),
        }
    }

    /// 日志要写时，缓存命中记下来源的那个上游
    /// With the record written, a cache hit notes the upstream it came from
    #[test]
    fn a_written_record_notes_the_upstream() {
        let upstream: Arc<str> = Arc::from("1.1.1.1:53");
        let hit = entry(Some(Arc::clone(&upstream)));
        let mut info = ResponseInfo {
            enabled: true,
            ..Default::default()
        };
        info.served_from_cache(&hit);
        assert!(info.cache_hit);
        match &info.upstream {
            Some(Source::Upstream(name)) => assert_eq!(&**name, "1.1.1.1:53"),
            _ => panic!("the record does not name the answering upstream"),
        }
    }
}
