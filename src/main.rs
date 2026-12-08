// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Web3 Technologies, Inc.

use anyhow::{Context, Result};
use clap::Parser;
use tokio::net::TcpListener;
use tokio::signal;
use tokio::time::{sleep, Duration};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use dstack_sdk::dstack_client::DstackClient;

use rpc_attest_sidecar::attestation::AttestationState;
use rpc_attest_sidecar::confidential::ConfidentialConfig;
use rpc_attest_sidecar::config::Config;
use rpc_attest_sidecar::proxy::UpstreamClient;
use rpc_attest_sidecar::server::{build_router, AppState};
use rpc_attest_sidecar::signing::SigningState;

const FAIL_FAST_DEADLINE: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::parse();
    info!(
        listen_addr = %config.listen_addr,
        upstream = %config.upstream_url,
        chain_id = %config.chain_id,
        key_derivation_path = %config.key_path,
        dstack_endpoint = ?config.dstack_endpoint,
        "starting rpc-attest-sidecar"
    );

    info!(
        endpoint = ?config.dstack_endpoint,
        sim_env = ?std::env::var("DSTACK_SIMULATOR_ENDPOINT").ok(),
        "contacting dstack-guest-agent (SDK resolves: explicit → env → probe legacy/namespaced socket paths)"
    );
    let dstack = DstackClient::new(config.dstack_endpoint.as_deref());

    let (signing, attestation) = match bootstrap_tdx_identity(&config, dstack).await {
        Ok(pair) => pair,
        Err(e) => {
            error!(error = ?e, "TDX identity bootstrap failed — aborting");
            sleep(FAIL_FAST_DEADLINE).await;
            std::process::exit(2);
        }
    };
    info!(
        signing_pubkey = %signing.pubkey_hex(),
        key_derivation_path = %config.key_path,
        compose_hash = %attestation.compose_hash(),
        "TDX identity ready"
    );

    let upstream = match UpstreamClient::new(config.upstream_url.clone(), config.max_body_bytes) {
        Ok(c) => c,
        Err(e) => {
            error!(error = ?e, "upstream client construction failed — aborting");
            sleep(FAIL_FAST_DEADLINE).await;
            std::process::exit(2);
        }
    };
    let app = build_router(
        AppState {
            upstream,
            signing,
            attestation,
            confidential: ConfidentialConfig {
                max_request_bytes: config.confidential_max_body_bytes,
                max_response_bytes: config.confidential_max_response_bytes,
                max_batch_size: usize::from(config.confidential_max_batch_size),
                upstream_timeout: Duration::from_secs(config.confidential_upstream_timeout_secs),
            },
        },
        config.max_body_bytes,
    );

    let listener = TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("bind {}", config.listen_addr))?;

    info!("listening on {}", config.listen_addr);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve")?;

    info!("shutdown complete — secret zeroized");
    Ok(())
}

async fn bootstrap_tdx_identity(
    config: &Config,
    dstack: DstackClient,
) -> Result<(SigningState, AttestationState)> {
    let key_response = dstack
        .get_key(Some(config.key_path.clone()), config.key_purpose.clone())
        .await
        .context("dstack get_key")?;
    let key_hex = Zeroizing::new(key_response.key);
    let mut key_bytes = Zeroizing::new(vec![0u8; key_hex.len() / 2]);
    hex::decode_to_slice(key_hex.as_bytes(), &mut key_bytes).context("hex-decode dstack key")?;
    let signing = SigningState::from_dstack_bytes(&key_bytes, config.chain_id.clone())
        .context("derive signing key")?;

    let attestation = AttestationState::bootstrap(
        dstack,
        signing.pubkey_bytes(),
        signing.mldsa_pubkey_bytes().to_vec(),
        signing.xwing_pubkey_bytes().to_vec(),
        config.allow_empty_compose_hash,
    )
    .await
    .context("bootstrap attestation cache")?;

    Ok((signing, attestation))
}

/// Drains in-flight requests on SIGINT / SIGTERM. When this future resolves the
/// signing secret is dropped along with AppState — ZeroizeOnDrop in
/// `ed25519_dalek::SigningKey` clears the bytes from memory.
async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c().await.expect("install Ctrl+C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => info!("SIGINT received"),
        _ = terminate => info!("SIGTERM received"),
    }
    info!("draining in-flight requests");
}
