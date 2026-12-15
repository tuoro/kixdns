//! rustls 用的加密实现，和照它建 TLS 配置的起点。内核的 TLS 全用 aws-lc-rs（见 Cargo.toml 里 rustls 那行的说明），
//! 建配置时显式交给它，不靠进程级默认：rustls 0.23.49 起 `ClientConfig::builder()` 这类取进程默认的写法已弃用
//! The crypto provider rustls uses, and where TLS configurations built on it start. All of the
//! kernel's TLS goes through aws-lc-rs (see the note on the rustls line in Cargo.toml), and
//! configurations are handed it explicitly instead of relying on the process default:
//! `ClientConfig::builder()` and the like, which take the process default, are deprecated since
//! rustls 0.23.49

use std::sync::{Arc, LazyLock};

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

/// aws-lc-rs 的默认实现，整个进程共用一份 / aws-lc-rs' default provider, one shared by the whole process
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(aws_lc_rs::default_provider()));
    Arc::clone(&PROVIDER)
}

/// 客户端配置的起点：aws-lc-rs，TLS 1.3 和 1.2，和原来的 `ClientConfig::builder()` 一样 / Where a client
/// configuration starts: aws-lc-rs with TLS 1.3 and 1.2, as the former `ClientConfig::builder()` gave
pub fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has cipher suites for TLS 1.3 and 1.2")
}

/// 服务端配置的起点：aws-lc-rs，TLS 1.3 和 1.2，和原来的 `ServerConfig::builder()` 一样 / Where a server
/// configuration starts: aws-lc-rs with TLS 1.3 and 1.2, as the former `ServerConfig::builder()` gave
pub fn server_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has cipher suites for TLS 1.3 and 1.2")
}
