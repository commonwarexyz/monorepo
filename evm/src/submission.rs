//! Private HTTP adapters for an RPC server and a fixed validator relay.
//!
//! `GET /v1/validators` exposes the active roster and live proposal view to
//! the RPC server. A public HTTPS relay forwards only `POST /v1/transactions`
//! to its own validator. The host authenticates those connections and limits
//! request rates, open connections and body read time before these handlers.

use crate::{MempoolError, NodeHandle, state::PreloadedDb, types::MAX_TX_BYTES};
use alloy_primitives::{Address, B256, Bytes};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::Request,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use commonware_parallel::Strategy;
use commonware_runtime::{Handle, Spawner};
use commonware_storage::Context as StorageContext;
use commonware_utils::channel::{mpsc, oneshot};
use std::sync::Arc;

/// Serve the chain publisher's current routing information.
/// Mount this route only on the trusted interface used by the RPC server.
pub fn discovery<E: StorageContext + Spawner, S: Strategy>(node: &NodeHandle<E, S>) -> Router {
    let routes = node.routes.clone();
    Router::new().route(
        "/v1/validators",
        get(move || async move {
            let current = routes
                .upgrade()
                .and_then(|live| live.lock().clone())
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            Ok::<_, StatusCode>(([(header::CACHE_CONTROL, "no-store")], Json(current)))
        }),
    )
}

/// A committed state view and the block timestamp used for key validity checks.
pub struct Snapshot {
    /// Highest finalized block applied to `state`.
    pub height: u64,
    /// Unix time in seconds.
    pub timestamp: u64,
    /// All state required to authenticate the submitted transactions.
    pub state: Arc<PreloadedDb>,
}

/// A trusted relayer authenticated the sender of these signed bytes on this chain.
///
/// An operator opts in by inserting this request extension in its authenticated
/// transport middleware. Authenticate the relayer and the complete verdict
/// together. Never copy these values from public request headers.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedByRelay {
    /// Genesis block hash of the chain the relayer checked.
    pub genesis: B256,
    /// EIP-155 chain ID checked by the relayer.
    pub chain_id: u64,
    /// Keccak-256 of the exact signed bytes.
    pub hash: B256,
    /// Verified native account or recovered Ethereum sender.
    pub sender: Address,
}

type RequestResult = Result<B256, MempoolError>;
type Pending = (
    (Bytes, Option<VerifiedByRelay>),
    oneshot::Sender<RequestResult>,
);

/// Admit raw EIP-2718 bytes to one validator. The snapshot provider must return
/// `None` during gaps and while the host rebuilds its admission view.
/// Keep the returned worker alive for as long as the route is served.
/// The default verifies every signature. A matching [`VerifiedByRelay`]
/// delegates only the signature checks performed during pool admission.
pub fn relay<E: StorageContext + Spawner, S: Strategy>(
    context: E,
    node: &NodeHandle<E, S>,
    strategy: S,
    snapshot: impl Fn() -> Option<Snapshot> + Send + 'static,
) -> (Router, Handle<()>) {
    // Reserve space before buffering the body. One worker drains batches
    // in queue order, including when an HTTP client stops waiting.
    let (tx, mut rx) = mpsc::channel::<Pending>(256);
    let router = Router::new().route(
        "/v1/transactions",
        post(move |request: Request| async move {
            let permit = tx
                .try_reserve()
                .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
            let approval = request.extensions().get::<VerifiedByRelay>().copied();
            let raw = to_bytes(request.into_body(), MAX_TX_BYTES)
                .await
                .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
            let (reply, result) = oneshot::channel();
            permit.send(((raw.into(), approval), reply));
            match result.await.map_err(|_| StatusCode::BAD_GATEWAY)? {
                Ok(hash) | Err(MempoolError::AlreadyKnown(hash)) => {
                    Ok(bytes::Bytes::copy_from_slice(hash.as_slice()).into_response())
                }
                Err(MempoolError::StateAuthenticationRequired) => {
                    Err(StatusCode::SERVICE_UNAVAILABLE)
                }
                Err(MempoolError::Full | MempoolError::SenderLimit) => {
                    Err(StatusCode::TOO_MANY_REQUESTS)
                }
                Err(
                    MempoolError::InvalidNonce
                    | MempoolError::ReplacementUnderpriced
                    | MempoolError::InsufficientFunds,
                ) => Err(StatusCode::CONFLICT),
                Err(_) => Err(StatusCode::UNPROCESSABLE_ENTITY),
            }
        }),
    );

    // Refuse admission when the host's snapshot is behind the validator.
    let pool = node.mempool();
    let height = node.finalized_height.clone();
    let genesis = node.state().genesis_hash();
    let handle = context.child("submission").spawn(move |_| async move {
        let mut batch = Vec::new();
        while rx.recv_many(&mut batch, 64).await > 0 {
            let Some(view) = snapshot().filter(|view| view.height == height.get()) else {
                for (_, reply) in batch.drain(..) {
                    let _ = reply.send(Err(MempoolError::StateAuthenticationRequired));
                }
                continue;
            };

            // Preserve the pairing between each verdict and its waiting request.
            let (entries, replies): (Vec<_>, Vec<_>) = batch.drain(..).unzip();
            let pool = pool.clone();
            let results = strategy
                .spawn(entries.len(), move |strategy| {
                    pool.submit_relay_batch(
                        &entries,
                        genesis,
                        &view.state,
                        view.timestamp,
                        &strategy,
                    )
                })
                .await;
            for (reply, result) in replies.into_iter().zip(results) {
                let _ = reply.send(result);
            }
        }
    });
    (router, handle)
}
