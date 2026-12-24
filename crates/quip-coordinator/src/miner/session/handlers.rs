//! The one session loop every environment runs: handshake, dispatcher task,
//! and message dispatch.

use super::cancel_timing::{CancelLatency, CancelTiming};
use super::state::SessionHost;
use super::stream::{coord, shutdown_msg};
use crate::miner::SessionEvents;
use quip_proto::v1::{coord_msg, miner_msg, Configure, CoordMsg, MinerMsg, Welcome};
use quip_protocol::session::{COORDINATOR_PROTOCOL_VERSIONS, PROTOCOL_VERSION};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio_stream::StreamExt as _;
use tonic::Status;

/// Depth of the read loop's queue of credit grants to the dispatcher task.
/// Grants are single `u32`s, so this only absorbs a burst of `JobRequest`s
/// arriving while the dispatcher is mid-send.
pub(crate) const GRANT_CHANNEL_DEPTH: usize = 1024;

/// Grant `credits` and send every job the miner is now entitled to.
///
/// Jobs are collected first and sent after: the implementation takes its
/// locks while collecting, and holding one across a `tx.send().await` blocks
/// every *other* miner's session for as long as this one's outbound channel
/// stays full.
///
/// Returns `false` when the outbound channel is closed (session is over).
pub(crate) async fn dispatch_granted<E: SessionEvents + ?Sized>(
    events: &E,
    miner_id: &str,
    credits: u32,
    tx: &mpsc::Sender<Result<CoordMsg, Status>>,
) -> bool {
    for job in events.job_request(miner_id, credits).await {
        if tx.send(Ok(coord(coord_msg::Msg::Job(job)))).await.is_err() {
            return false;
        }
    }
    true
}

/// Whether the session loop keeps reading after an event, or ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Keep reading the miner's messages.
    Continue,
    /// End the session.
    End,
}

/// A live session as an event handler sees it: the miner and the channel to it.
#[derive(Clone, Debug)]
pub struct SessionLink {
    /// The miner on the other end.
    pub miner_id: String,
    tx: mpsc::Sender<Result<CoordMsg, Status>>,
}

impl SessionLink {
    /// A link for tests that call session events without a live miner.
    #[cfg(test)]
    pub(crate) fn for_test(miner_id: &str) -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self {
            miner_id: miner_id.to_owned(),
            tx,
        }
    }

    /// Send the miner an in-band `Shutdown` with `grace_ms`.
    pub async fn shutdown(&self, grace_ms: u32) {
        let _ = self.tx.send(Ok(shutdown_msg(grace_ms))).await;
    }
}

/// The one session loop: handshake, dispatcher task, and message dispatch.
///
/// The token, `Configure`, topology, and target come from `state`; every
/// message after the handshake goes to `events`.
pub async fn run_session<S: SessionHost, E: SessionEvents>(
    inbound: &mut (impl tokio_stream::Stream<Item = Result<MinerMsg, Status>> + Unpin),
    tx: &mpsc::Sender<Result<CoordMsg, Status>>,
    state: Arc<Mutex<S>>,
    events: Arc<E>,
    cancel_timing: Arc<CancelTiming>,
) {
    let Some(link) = handshake(inbound, tx, &state, events.as_ref(), &cancel_timing).await else {
        return;
    };
    if events.settled(&link).await == Flow::End {
        deregister(&state, &link.miner_id).await;
        return;
    }
    let grants = spawn_dispatcher(&state, &events, &link).await;
    message_loop(inbound, &link, &grants, events.as_ref(), &cancel_timing).await;
    deregister(&state, &link.miner_id).await;
}

/// What the coordinator learned from an accepted `Hello`.
struct Admitted {
    miner_id: String,
    caps: quip_proto::v1::Capabilities,
    configure: Configure,
}

/// Read the miner's `Hello` and check its token and protocol version.
///
/// Returns `None` when the session must end. An authenticated miner on an
/// unsupported version still gets `Welcome` before the session ends.
async fn admit<S: SessionHost>(
    inbound: &mut (impl tokio_stream::Stream<Item = Result<MinerMsg, Status>> + Unpin),
    tx: &mpsc::Sender<Result<CoordMsg, Status>>,
    state: &Mutex<S>,
) -> Option<Admitted> {
    // 1. Hello
    let Some(Ok(MinerMsg {
        msg: Some(miner_msg::Msg::Hello(hello)),
    })) = inbound.next().await
    else {
        tracing::warn!("miner handshake rejected; expected Hello");
        return None;
    };

    let miner_id = hello.miner_id.clone();
    let caps = hello.capabilities.clone().unwrap_or_default();
    let (token_ok, protocol_ok, configure) = {
        let st = state.lock().await;
        let sessions = st.sessions();
        let expected = sessions
            .expected_tokens
            .get(&miner_id)
            .cloned()
            .unwrap_or_default();
        let token_ok = !expected.is_empty() && hello.session_token == expected;
        // A solver speaks one version. Run the session on that version when the
        // coordinator supports it.
        let protocol_ok = hello.capabilities.is_some()
            && COORDINATOR_PROTOCOL_VERSIONS.contains(&caps.protocol_version);
        let configure = sessions
            .configure
            .get(&miner_id)
            .cloned()
            .unwrap_or(Configure {
                queue_depth: 0,
                idle_timeout_s: 300,
                heartbeat_s: 15,
                reconnect_window_s: 60,
                backend_toml: String::new(),
                beta_range: None,
                beta_schedule: 0,
            });
        (token_ok, protocol_ok, configure)
    };

    if token_ok && protocol_ok {
        return Some(Admitted {
            miner_id,
            caps,
            configure,
        });
    }
    // Say why: a rejected miner is otherwise invisible from both sides —
    // the coordinator drops the stream and the miner only sees EOF.
    tracing::warn!(
        miner = %miner_id,
        token_ok,
        protocol_ok,
        capabilities_present = hello.capabilities.is_some(),
        offered_protocol = ?hello.capabilities.as_ref().map(|c| c.protocol_version),
        supported_protocols = ?COORDINATOR_PROTOCOL_VERSIONS,
        "miner handshake rejected; dropping session"
    );
    // An authenticated solver on an unsupported version gets `Welcome` on
    // the latest version, as the solver contract requires. The solver then
    // sends `Fatal` and exits with code 64. A bad token gets nothing.
    if token_ok {
        let _ = tx
            .send(Ok(coord(coord_msg::Msg::Welcome(Welcome {
                protocol_version: PROTOCOL_VERSION,
            }))))
            .await;
    }
    None
}

/// The handshake: `Hello` -> `Welcome` -> `Configure` -> cached requirements
/// (topology, target) -> optional `Calibrate`, then register the session's
/// outbound channel.
///
/// Returns `None` when the session ends before the message loop. Nothing is
/// registered on that path.
async fn handshake<S: SessionHost, E: SessionEvents>(
    inbound: &mut (impl tokio_stream::Stream<Item = Result<MinerMsg, Status>> + Unpin),
    tx: &mpsc::Sender<Result<CoordMsg, Status>>,
    state: &Mutex<S>,
    events: &E,
    cancel_timing: &Arc<CancelTiming>,
) -> Option<SessionLink> {
    let Admitted {
        miner_id,
        caps,
        configure,
    } = admit(inbound, tx, state).await?;

    events.joined(&miner_id, &caps).await;

    // 2. Welcome + Configure (+ Topology if cached)
    tx.send(Ok(coord(coord_msg::Msg::Welcome(Welcome {
        protocol_version: caps.protocol_version,
    }))))
    .await
    .ok()?;
    tx.send(Ok(coord(coord_msg::Msg::Configure(configure))))
        .await
        .ok()?;
    let topology_hash = {
        let st = state.lock().await;
        let mut topology_hash = Vec::new();
        for msg in st.requirements() {
            if let coord_msg::Msg::Topology(t) = &msg {
                topology_hash.clone_from(&t.hash);
            }
            let _ = tx.send(Ok(coord(msg))).await;
        }
        topology_hash
    };
    // A solver that calibrates gets its `Calibrate` after the topology and
    // before any job. The events side holds back its jobs until it answers.
    if let Some(calibrate) = events.calibration(&miner_id, &caps, &topology_hash).await {
        tx.send(Ok(coord(coord_msg::Msg::Calibrate(calibrate))))
            .await
            .ok()?;
    }

    // Register this session's outbound channel so the supervisor can push an
    // in-band Shutdown/cancel while it runs; dropped when the loop exits.
    {
        let mut st = state.lock().await;
        let sessions = st.sessions_mut();
        sessions.register_outbound(&miner_id, tx.clone());
        let _ = sessions
            .cancel_timings
            .insert(miner_id.clone(), Arc::clone(cancel_timing));
    }

    Some(SessionLink {
        miner_id,
        tx: tx.clone(),
    })
}

/// Drop the session's outbound channel from the registry.
async fn deregister<S: SessionHost>(state: &Mutex<S>, miner_id: &str) {
    state
        .lock()
        .await
        .sessions_mut()
        .deregister_outbound(miner_id);
}

/// Start the dispatcher task and return the sender of credit grants to it.
///
/// The dispatcher is the only writer of `Job`s for this session. Job sends
/// must not happen on the read path. `tx.send().await` blocks once the
/// outbound channel fills, and the message loop is the only reader of the
/// miner's `Result`s — so blocking there stops us consuming the results that
/// would free the miner's credits, while the miner (symmetrically blocked
/// writing those results) stops reading jobs. Both peers park permanently.
///
/// The wakeup sender is registered alongside the dispatcher; see
/// `wake_dispatcher`.
async fn spawn_dispatcher<S: SessionHost, E: SessionEvents>(
    state: &Mutex<S>,
    events: &Arc<E>,
    link: &SessionLink,
) -> mpsc::Sender<u32> {
    let (grants, mut grant_rx) = mpsc::channel::<u32>(GRANT_CHANNEL_DEPTH);
    state
        .lock()
        .await
        .sessions_mut()
        .register_wakeup(&link.miner_id, grants.clone());
    let events = Arc::clone(events);
    let tx = link.tx.clone();
    let miner_id = link.miner_id.clone();
    drop(tokio::spawn(async move {
        while let Some(credits) = grant_rx.recv().await {
            if !dispatch_granted(events.as_ref(), &miner_id, credits, &tx).await {
                return;
            }
        }
    }));
    grants
}

/// Message loop: hand each miner message to `events` until the stream ends, a
/// handler ends the session, or `settled` does.
async fn message_loop<E: SessionEvents>(
    inbound: &mut (impl tokio_stream::Stream<Item = Result<MinerMsg, Status>> + Unpin),
    link: &SessionLink,
    grants: &mpsc::Sender<u32>,
    events: &E,
    cancel_timing: &CancelTiming,
) {
    while let Some(Ok(msg)) = inbound.next().await {
        let flow = handle_message(msg, link, grants, events, cancel_timing).await;
        if flow == Flow::End || events.settled(link).await == Flow::End {
            break;
        }
    }
}

/// Route one miner message to its handler.
async fn handle_message<E: SessionEvents>(
    msg: MinerMsg,
    link: &SessionLink,
    grants: &mpsc::Sender<u32>,
    events: &E,
    cancel_timing: &CancelTiming,
) -> Flow {
    let miner_id = link.miner_id.as_str();
    match msg.msg {
        Some(miner_msg::Msg::Ready(_)) => {
            events.ready(miner_id).await;
            Flow::Continue
        }
        Some(miner_msg::Msg::JobRequest(req)) => {
            on_job_request(miner_id, req.credits, grants).await
        }
        Some(miner_msg::Msg::Result(result)) => events.result(link, result).await,
        Some(miner_msg::Msg::Reject(rej)) => events.reject(link, rej).await,
        Some(miner_msg::Msg::Status(s)) => on_status(miner_id, &s, events, cancel_timing).await,
        Some(miner_msg::Msg::Fatal(f)) => events.fatal(link, &f).await,
        // The handshake already consumed one Hello. A second one means the
        // miner restarted its session without reconnecting.
        Some(miner_msg::Msg::Hello(_)) => {
            tracing::warn!(miner = %miner_id, "miner sent Hello mid-session; ignoring");
            Flow::Continue
        }
        Some(miner_msg::Msg::Capabilities(caps)) => {
            events.capabilities(miner_id, &caps).await;
            Flow::Continue
        }
        Some(miner_msg::Msg::LeaseDone(done)) => events.lease_done(link, done).await,
        Some(miner_msg::Msg::CalibrateDone(done)) => {
            events.calibrate_done(miner_id, &done).await;
            Flow::Continue
        }
        None => on_unrecognized(miner_id),
    }
}

/// The only source of dispatch credit. Routed through the dispatcher so a
/// job send never blocks the read path.
async fn on_job_request(miner_id: &str, credits: u32, grants: &mpsc::Sender<u32>) -> Flow {
    tracing::debug!(miner = %miner_id, credits, "miner requested work");
    if grants.send(credits).await.is_err() {
        Flow::End
    } else {
        Flow::Continue
    }
}

/// Close out a pending cancel the status acknowledges, then report it.
async fn on_status<E: SessionEvents>(
    miner_id: &str,
    status: &quip_proto::v1::Status,
    events: &E,
    cancel_timing: &CancelTiming,
) -> Flow {
    if let Some(latency) = cancel_timing.acknowledge(status.abandoned_generation) {
        log_cancel_acknowledged(miner_id, status.abandoned_generation, &latency);
    }
    events.status(miner_id, status).await;
    Flow::Continue
}

/// An empty `msg` is a message this build cannot name: either a field number
/// the miner uses and this coordinator does not, or the reverse. Version skew
/// between the two arrives here and nowhere else, so it must not be silent.
fn on_unrecognized(miner_id: &str) -> Flow {
    tracing::warn!(
        miner = %miner_id,
        "unrecognized message from miner; check the miner and coordinator protocol versions"
    );
    Flow::Continue
}

/// Report how long one miner took to acknowledge a `Cancel`, split into the
/// intervals [`CancelLatency`] describes. An interval the transport never
/// observed prints as `-`.
fn log_cancel_acknowledged(miner_id: &str, abandoned_generation: u64, latency: &CancelLatency) {
    let ms = |d: Option<Duration>| {
        d.map_or_else(
            || "-".to_owned(),
            |d| format!("{:.1}", d.as_secs_f64() * 1000.0),
        )
    };
    tracing::info!(
        miner = %miner_id,
        max_generation = latency.max_generation,
        abandoned_generation,
        send_wait_ms = %ms(latency.send_wait),
        queue_delay_ms = %ms(latency.queue_delay),
        ack_wait_ms = %ms(latency.ack_wait),
        total_ms = %ms(Some(latency.total)),
        "miner acknowledged cancel"
    );
}
