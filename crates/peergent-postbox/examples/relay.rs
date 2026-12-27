//! Minimal local/private reference Postbox relay for testing and development.
//!
//! Usage:
//!   cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000
//!
//! This starts the in-memory, unauthenticated, plain-TCP reference server from
//! `crates/peergent-postbox`. It is local/private/testing scope only: the
//! deployable durable/TLS/QUIC/admission-controlled Concierge service is M6 and
//! speaks the same wire protocol.

use peergent_postbox::{PostboxServer, PostboxServerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:7000".to_string());
    let server = PostboxServer::start(&bind, PostboxServerConfig::default()).await?;
    println!(
        "Peergent Postbox reference relay listening on tcp://{}",
        server.local_addr()
    );
    println!(
        "In-memory, unauthenticated, plain TCP — local/private/testing use only. \
         M6 Concierge adds durability, TLS/QUIC, and admission control. Ctrl-C to stop."
    );
    tokio::signal::ctrl_c().await?;
    server.shutdown().await;
    Ok(())
}
