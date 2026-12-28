//! Native jsonrpsee implementation of [`crate::chain::client::transport::RpcTransport`].
//!
//! The transport keeps one WebSocket client per validator URL and sends every
//! request to that URL over it. A client that reports itself disconnected is
//! replaced on the next call. A request that fails with any error other than a
//! JSON-RPC error reply, including a request timeout, evicts its client, so a
//! dropped socket costs one call and the next call connects again. HTTP
//! requests and subscriptions still open their own client.

use crate::chain::client::transport::{BoxStream, RpcTransport};
use crate::chain::ChainError;
use async_trait::async_trait;
use jsonrpsee::ws_client::WsClient;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Budget for opening a session to one validator (TCP connect + WS handshake).
///
/// A wedged peer that accepts TCP and never speaks used to block the ordered
/// failover list forever. Five seconds is long enough for a slow host path and
/// short enough that the next endpoint is tried before the coordinator looks
/// hung at startup.
pub(crate) const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Budget for one JSON-RPC method after the client is up.
///
/// The jsonrpsee default is 60s, which multiplies badly across a validator list
/// when a peer is silent. Fifteen seconds still covers a loaded but working
/// node; it does not wait a full minute before moving on.
pub(crate) const RPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

async fn rpc_http(
    url: &str,
    method: &str,
    params: Value,
    request_timeout: Duration,
) -> Result<Value, ChainError> {
    use jsonrpsee::core::client::ClientT;
    use jsonrpsee::http_client::HttpClientBuilder;

    // HttpClientBuilder has no separate connection_timeout. request_timeout
    // wraps the full transport send (connect + response), so one budget covers
    // both phases and surfaces as Unavailable for failover.
    let client = HttpClientBuilder::default()
        .request_timeout(request_timeout)
        .build(url)
        .map_err(|e| ChainError::Unavailable(format!("http client: {e}")))?;
    let result: Value = client
        .request(method, rpc_params_from_value(params))
        .await
        .map_err(|e| ChainError::Unavailable(format!("rpc {method}: {e}")))?;
    Ok(result)
}

/// Open a WebSocket client to `url` within `connect_timeout`.
async fn connect_ws(
    url: &str,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<WsClient, ChainError> {
    use jsonrpsee::ws_client::WsClientBuilder;

    // connection_timeout only bounds TCP connect inside jsonrpsee. A peer that
    // accepts and never completes the WebSocket handshake still hangs build(),
    // so the whole build is wrapped in the same connect budget.
    let build = WsClientBuilder::default()
        .connection_timeout(connect_timeout)
        .request_timeout(request_timeout)
        .build(url);
    match tokio::time::timeout(connect_timeout, build).await {
        Ok(Ok(client)) => Ok(client),
        Ok(Err(e)) => Err(ChainError::Unavailable(format!("ws client: {e}"))),
        Err(_) => Err(ChainError::Unavailable(format!(
            "ws connect timed out after {}s",
            connect_timeout.as_secs()
        ))),
    }
}

fn rpc_params_from_value(params: Value) -> jsonrpsee::core::params::ArrayParams {
    match params {
        Value::Array(arr) => {
            let mut p = jsonrpsee::core::params::ArrayParams::new();
            for v in arr {
                let _ = p.insert(v);
            }
            p
        }
        other => {
            let mut p = jsonrpsee::core::params::ArrayParams::new();
            let _ = p.insert(other);
            p
        }
    }
}

/// Native transport over jsonrpsee.
///
/// It keeps one WebSocket client per validator URL. A client is replaced when
/// it reports itself disconnected, or evicted when a request on it fails with
/// any error other than a JSON-RPC error reply, including a request timeout.
/// A JSON-RPC error reply from the node keeps the client.
pub struct JsonrpseeTransport {
    ws: tokio::sync::Mutex<HashMap<String, Arc<WsClient>>>,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl Default for JsonrpseeTransport {
    fn default() -> Self {
        Self {
            ws: tokio::sync::Mutex::new(HashMap::new()),
            connect_timeout: RPC_CONNECT_TIMEOUT,
            request_timeout: RPC_REQUEST_TIMEOUT,
        }
    }
}

impl JsonrpseeTransport {
    #[cfg(test)]
    pub(crate) fn with_timeouts(connect_timeout: Duration, request_timeout: Duration) -> Self {
        Self {
            ws: tokio::sync::Mutex::new(HashMap::new()),
            connect_timeout,
            request_timeout,
        }
    }

    /// The live client for `url`, connecting a new one when none is cached or
    /// the cached one has disconnected. The map lock is held only for the
    /// lookup and the insert, never across the connect or a request.
    async fn ws_client(&self, url: &str) -> Result<Arc<WsClient>, ChainError> {
        if let Some(client) = self.ws.lock().await.get(url) {
            if client.is_connected() {
                return Ok(Arc::clone(client));
            }
        }
        let fresh = Arc::new(connect_ws(url, self.connect_timeout, self.request_timeout).await?);
        let mut map = self.ws.lock().await;
        // Another caller may have connected while this one did. Keep the
        // first live client so all callers share one socket.
        if let Some(client) = map.get(url) {
            if client.is_connected() {
                return Ok(Arc::clone(client));
            }
        }
        let _replaced = map.insert(url.to_owned(), Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn rpc_ws(&self, url: &str, method: &str, params: Value) -> Result<Value, ChainError> {
        use jsonrpsee::core::client::{ClientT, Error};

        let client = self.ws_client(url).await?;
        match client
            .request::<Value, _>(method, rpc_params_from_value(params))
            .await
        {
            Ok(result) => Ok(result),
            // The node answered; the socket is fine.
            Err(e @ Error::Call(_)) => Err(ChainError::Unavailable(format!("rpc {method}: {e}"))),
            Err(e) => {
                let mut map = self.ws.lock().await;
                if map.get(url).is_some_and(|c| Arc::ptr_eq(c, &client)) {
                    let _evicted = map.remove(url);
                }
                Err(ChainError::Unavailable(format!("rpc {method}: {e}")))
            }
        }
    }
}

#[async_trait]
impl RpcTransport for JsonrpseeTransport {
    async fn request(&self, url: &str, method: &str, params: Value) -> Result<Value, ChainError> {
        // Support both ws:// and http(s):// via jsonrpsee.
        if url.starts_with("ws://") || url.starts_with("wss://") {
            self.rpc_ws(url, method, params).await
        } else {
            rpc_http(url, method, params, self.request_timeout).await
        }
    }

    async fn subscribe(
        &self,
        url: &str,
        sub: &str,
        params: Value,
        unsub: &str,
    ) -> Result<BoxStream<'static, Result<Value, ChainError>>, ChainError> {
        use jsonrpsee::core::client::{Subscription, SubscriptionClientT};

        let client = connect_ws(url, self.connect_timeout, self.request_timeout).await?;
        let sub_stream: Subscription<Value> = match client
            .subscribe(sub, rpc_params_from_value(params), unsub)
            .await
        {
            Ok(s) => s,
            // A JSON-RPC error object is the node's answer about this request.
            // For `author_submitAndWatchExtrinsic` it means the node rejected
            // the extrinsic, and resubmitting the same bytes cannot change
            // that. Report it as a submit failure so the caller does not read a
            // permanent rejection as an unreachable node and retry forever.
            // Every other error is a transport fault and stays transient.
            Err(jsonrpsee::core::client::Error::Call(obj)) => {
                return Err(ChainError::Submit(format!("subscribe {sub}: {obj}")))
            }
            Err(e) => return Err(ChainError::Unavailable(format!("subscribe {sub}: {e}"))),
        };

        // The client must outlive the stream: dropping it closes the socket and
        // ends the subscription. Move it into the stream's state.
        let stream = futures::stream::unfold((sub_stream, client), |(mut s, c)| async move {
            let next = s.next().await?;
            let item = next.map_err(|e| ChainError::Unavailable(format!("subscription: {e}")));
            Some((item, (s, c)))
        });
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee::server::{RpcModule, Server, ServerHandle};
    use jsonrpsee::ConnectionId;
    use std::net::SocketAddr;

    /// Serve one method, `conn_id`, that returns `base` plus the id of the
    /// caller's connection. Two calls on one socket return the same value, and
    /// servers with different `base` values never return the same value.
    async fn serve(addr: SocketAddr, base: usize) -> std::io::Result<(SocketAddr, ServerHandle)> {
        let server = Server::builder().build(addr).await?;
        let bound = server.local_addr()?;
        let mut module = RpcModule::new(base);
        let _ = module
            .register_method("conn_id", |_params, base, ext| {
                ext.get::<ConnectionId>()
                    .map_or(usize::MAX, |id| base.saturating_add(id.0))
            })
            .expect("register conn_id");
        Ok((bound, server.start(module)))
    }

    async fn start_server() -> (String, ServerHandle) {
        let (addr, handle) = serve(SocketAddr::from(([127, 0, 0, 1], 0)), 0)
            .await
            .expect("start server");
        (format!("ws://{addr}"), handle)
    }

    /// Start a server on the port of `url`, with connection values from
    /// `base`. The old listener may hold the port for a moment after it stops,
    /// so retry the bind up to ten times, 50 ms apart (500 ms in total).
    async fn start_server_on(url: &str, base: usize) -> ServerHandle {
        let port: u16 = url
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .expect("port in url");
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut last_err = None;
        for _ in 0..10 {
            match serve(addr, base).await {
                Ok((_, handle)) => return handle,
                Err(e) => last_err = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("rebind {addr}: {last_err:?}");
    }

    #[tokio::test]
    async fn calls_to_one_url_share_one_connection() {
        let (url, _handle) = start_server().await;
        let transport = JsonrpseeTransport::default();
        let a = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("a");
        let b = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("b");
        let c = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("c");
        assert_eq!(a, b);
        assert_eq!(b, c);
    }

    #[tokio::test]
    async fn a_json_rpc_error_keeps_the_connection() {
        let (url, _handle) = start_server().await;
        let transport = JsonrpseeTransport::default();
        let before = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("before");
        let refused = transport
            .request(&url, "no_such_method", Value::Array(vec![]))
            .await;
        assert!(refused.is_err(), "an unregistered method is an error reply");
        let after = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("after");
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn a_dropped_connection_is_replaced_on_the_next_call() {
        let (url, handle) = start_server().await;
        let transport = JsonrpseeTransport::default();
        let before = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("before");
        handle.stop().expect("stop");
        handle.stopped().await;
        // Keep the handle: dropping a ServerHandle stops its server. The new
        // server listens on the same port.
        let _server = start_server_on(&url, 1_000).await;
        // At most one call may fail while the dead client is evicted.
        let _first = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await;
        let after = transport
            .request(&url, "conn_id", Value::Array(vec![]))
            .await
            .expect("the call after an eviction must reconnect");
        assert_ne!(before, after, "the call runs on a new connection");
    }

    #[test]
    fn default_transport_uses_production_timeouts() {
        let transport = JsonrpseeTransport::default();
        assert_eq!(transport.connect_timeout, Duration::from_secs(5));
        assert_eq!(transport.request_timeout, Duration::from_secs(15));
        assert_eq!(transport.connect_timeout, RPC_CONNECT_TIMEOUT);
        assert_eq!(transport.request_timeout, RPC_REQUEST_TIMEOUT);
    }
}
