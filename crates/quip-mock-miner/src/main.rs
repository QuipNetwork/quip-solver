//! Reference mock miner binary for protocol conformance testing.
//!
//! Implements the gRPC miner session loop against a coordinator, with a trivial
//! all-+1 sampler used only to exercise handshake, rejects, and result shape.

use clap::Parser;
use quip_proto::v1::miner_service_client::MinerServiceClient;
use quip_proto::v1::{
    coord_msg, ising_problem, miner_msg, Algorithm, Backend, CalibrateDone, CalibrateOutcome,
    Capabilities, CoefficientEncoding, CoordMsg, Fatal, IsingProblem, Job, JobKind, JobRequest,
    MinerMsg, Ready, Reject, RejectReason, Result as JobResult, SamplerMeta, SetTarget, Solution,
    Status, Topology,
};
use quip_protocol::scoring::energy_milli;
use quip_protocol::session::{
    build_hello, check_welcome, ExitCode, SessionConfig, PROTOCOL_VERSION,
};
use quip_protocol::wire::{decode_i32_le, encode_spins_packed};
use std::process::ExitCode as ProcessExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Endpoint, Uri};

#[derive(Parser)]
#[command(version = concat!(env!("CARGO_PKG_VERSION"), " protocol 2"))]
struct Cli {
    #[arg(long)]
    quip_coordinator: Option<String>,
    #[arg(long)]
    miner_id: Option<String>,
    #[arg(long)]
    capabilities: bool,
    #[arg(long)]
    check: bool,
    #[arg(long, default_value = "info")]
    log_level: String,
    /// List the `calibrate` feature and answer `Calibrate` this way. A job
    /// that arrives before the `Calibrate` ends the session with a `Fatal`.
    #[arg(long, value_enum)]
    calibrate: Option<CalibrateMode>,
}

/// How the mock answers a `Calibrate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum CalibrateMode {
    /// `CalibrateDone { outcome: DONE }`.
    Done,
    /// `CalibrateDone { outcome: FAILED }`.
    Failed,
    /// `CalibrateDone { outcome: DEADLINE_PASSED }`.
    Deadline,
    /// Never answers.
    Silent,
}

/// The solver-contract feature name of a solver that calibrates.
const CALIBRATE_FEATURE: &str = "calibrate";

/// The reply to a `Calibrate` in `mode`, or `None` for `silent`.
fn calibrate_reply(mode: CalibrateMode) -> Option<MinerMsg> {
    let outcome = match mode {
        CalibrateMode::Done => CalibrateOutcome::Done,
        CalibrateMode::Failed => CalibrateOutcome::Failed,
        CalibrateMode::Deadline => CalibrateOutcome::DeadlinePassed,
        CalibrateMode::Silent => return None,
    };
    Some(miner(miner_msg::Msg::CalibrateDone(CalibrateDone {
        outcome: outcome as i32,
        summary: Some(format!("mock calibrate {mode:?}")),
    })))
}

fn print_capabilities() {
    // schema lives in quip-protocol; mock advertises a permissive envelope
    #[expect(
        clippy::print_stdout,
        reason = "CLI --capabilities prints JSON to stdout for the coordinator"
    )]
    {
        println!(
            r#"{{"backend":"mock","algorithm":"sa","supported_kinds":["ISING_SAMPLE"],"max_nodes":100000,"max_edges":1000000}}"#
        );
    }
}

/// The envelope this mock advertises in `Hello` and on `GetCapabilities`.
/// A mock that calibrates also lists the `calibrate` feature.
fn mock_capabilities(calibrate: Option<CalibrateMode>) -> Capabilities {
    Capabilities {
        supported_kinds: vec![JobKind::IsingSample as i32, JobKind::IsingGenerate as i32],
        max_nodes: 100_000,
        max_edges: 1_000_000,
        features: calibrate
            .map(|_| vec![CALIBRATE_FEATURE.to_owned()])
            .unwrap_or_default(),
        protocol_version: PROTOCOL_VERSION,
        stream_width: 1,
        native_topology_hash: None,
        encodings: vec![CoefficientEncoding::I32 as i32],
        generators: vec![quip_proto::v1::GeneratorAlgorithm::Blake3Chacha8V1 as i32],
        backend: Backend::Mock as i32,
        algorithm: Algorithm::Sa as i32,
        ..Capabilities::default()
    }
}

/// Map a session/CLI failure to a documented exit code (64/69/70/77).
fn coded_exit(code: ExitCode) -> ProcessExitCode {
    // ExitCode discriminants are 0..=77; all fit in u8.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "ExitCode values are documented 0/64/69/70/77 and fit in u8"
    )]
    {
        ProcessExitCode::from(code.as_i32() as u8)
    }
}

#[tokio::main]
async fn main() -> ProcessExitCode {
    match run().await {
        Ok(()) => ProcessExitCode::SUCCESS,
        Err(code) => coded_exit(code),
    }
}

async fn run() -> Result<(), ExitCode> {
    let cli = Cli::parse();
    if cli.capabilities {
        print_capabilities();
        return Ok(());
    }
    if cli.check {
        // Mock is always runnable on this host; a real miner would probe CUDA/Metal
        // and return EnvIncompatible (69) when the backend cannot start.
        return Ok(());
    }
    let uri = cli.quip_coordinator.ok_or(ExitCode::ConfigInvalid)?;
    let miner_id = cli.miner_id.unwrap_or_else(|| "mock-0".into());
    run_session(&uri, &miner_id, cli.calibrate).await
}

fn now_unix_ms() -> u64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "unix epoch millis fit in u64 for practical wall-clock times"
    )]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
}

fn miner(msg: miner_msg::Msg) -> MinerMsg {
    MinerMsg { msg: Some(msg) }
}

fn status_msg(miner_id: &str, abandoned_generation: u64) -> MinerMsg {
    miner(miner_msg::Msg::Status(Status {
        miner_id: miner_id.into(),
        utilization: 0.0,
        jobs_done: 0,
        abandoned_generation,
        sampler_stats: std::collections::HashMap::default(),
        headroom: None,
        limit_reached: false,
    }))
}

fn fatal_msg(code: ExitCode, reason: impl Into<String>) -> MinerMsg {
    #[expect(
        clippy::cast_sign_loss,
        reason = "ExitCode values are non-negative documented codes 0/64/69/70/77"
    )]
    let exit_code = code.as_i32() as u32;
    miner(miner_msg::Msg::Fatal(Fatal {
        exit_code,
        reason: reason.into(),
        restart_required: true,
    }))
}

/// Milli-int-encoded field -> float vector; an empty field decodes to an empty vec.
fn decode_milli_f64(bytes: &[u8]) -> Result<Vec<f64>, quip_protocol::wire::WireError> {
    Ok(decode_i32_le(bytes)?
        .iter()
        .map(|&v| f64::from(v) / 1000.0)
        .collect())
}

/// Session-cached topology (mirrors quip-solver-core): resolves `TopologyHash`
/// jobs to dense edges, mapping native (possibly sparse) node ids to positions.
struct SessionTopo {
    hash: Vec<u8>,
    edges: Vec<(u32, u32)>,
    pos: std::collections::HashMap<u32, usize>,
}

impl SessionTopo {
    fn from_proto(t: &Topology) -> Self {
        let mut pos = std::collections::HashMap::with_capacity(t.nodes.len());
        for (i, &node) in t.nodes.iter().enumerate() {
            let _ = pos.insert(node, i);
        }
        let edges = t.edges.as_ref().map_or_else(Vec::new, |e| {
            e.u.iter().zip(&e.v).map(|(&u, &v)| (u, v)).collect()
        });
        Self {
            hash: t.hash.clone(),
            edges,
            pos,
        }
    }
}

fn resolve_edges(
    ising: &IsingProblem,
    topo: Option<&SessionTopo>,
) -> Result<Vec<(usize, usize)>, RejectReason> {
    match &ising.graph {
        Some(ising_problem::Graph::Edges(e)) => Ok(e
            .u
            .iter()
            .zip(&e.v)
            .map(|(&u, &v)| (u as usize, v as usize))
            .collect()),
        Some(ising_problem::Graph::TopologyHash(h)) => {
            let topo = topo.ok_or(RejectReason::TopologyMissing)?;
            if *h != topo.hash {
                return Err(RejectReason::TopologyMismatch);
            }
            let mut out = Vec::with_capacity(topo.edges.len());
            for &(u, v) in &topo.edges {
                let pu = *topo.pos.get(&u).ok_or(RejectReason::Malformed)?;
                let pv = *topo.pos.get(&v).ok_or(RejectReason::Malformed)?;
                out.push((pu, pv));
            }
            Ok(out)
        }
        None => Ok(Vec::new()),
    }
}

fn reject(job_id: Vec<u8>, reason: RejectReason) -> MinerMsg {
    miner(miner_msg::Msg::Reject(Reject {
        job_id,
        reason: reason as i32,
    }))
}

/// A reject plus a `JobRequest` for one replacement credit. A reject is
/// terminal for the job just like a completion, so it must refund a credit to
/// the coordinator's consume-on-dispatch pool — otherwise every reject leaks a
/// slot and the pipeline starves. Mirrors the `Result` + `JobRequest` pair on
/// the success path.
fn reject_and_replace(job_id: Vec<u8>, reason: RejectReason) -> Vec<MinerMsg> {
    vec![
        reject(job_id, reason),
        miner(miner_msg::Msg::JobRequest(JobRequest { credits: 1 })),
    ]
}

/// Validate a job and produce the reply(s): a `Reject` on bad input, otherwise a
/// `Result` (all-+1 spins) followed by a `JobRequest` for one more credit.
fn handle_job(job: Job, topo: Option<&SessionTopo>) -> Vec<MinerMsg> {
    let job_id = job.job_id.clone();

    // UNSUPPORTED_KIND: only ISING_SAMPLE is implemented by this reference miner.
    if job.kind != JobKind::IsingSample as i32 {
        return reject_and_replace(job_id, RejectReason::UnsupportedKind);
    }

    let ising = job.ising.unwrap_or_default();

    if ising.encoding != CoefficientEncoding::I32 as i32 || ising.scale != 1000 {
        return reject_and_replace(job_id, RejectReason::Malformed);
    }

    // MALFORMED: h field is not a valid i32-LE array (length not a multiple of 4).
    let Ok(h) = decode_milli_f64(&ising.h) else {
        return reject_and_replace(job_id, RejectReason::Malformed);
    };

    // MALFORMED: j field must also be a valid i32-LE array (mirror h handling).
    let Ok(j) = decode_milli_f64(&ising.j) else {
        return reject_and_replace(job_id, RejectReason::Malformed);
    };

    // EXPIRED: the deadline has already passed.
    // deadline_ms == 0 means "no deadline" (only mempool/chain jobs carry one).
    if job.deadline_ms != 0 && job.deadline_ms < now_unix_ms() {
        return reject_and_replace(job_id, RejectReason::Expired);
    }

    let edges = match resolve_edges(&ising, topo) {
        Ok(e) => e,
        Err(reason) => return reject_and_replace(job_id, reason),
    };
    let n = h.len();

    // MALFORMED: an edge endpoint indexes past the node count (mirrors
    // quip-solver-core::parse_ising, which rejects out-of-bounds inline edges
    // instead of silently skipping them during scoring).
    if edges.iter().any(|&(u, v)| u >= n || v >= n) {
        return reject_and_replace(job_id, RejectReason::Malformed);
    }

    let spins = vec![1i8; n];
    let energy = energy_milli(&spins, &h, &j, &edges);
    let result = JobResult {
        job_id,
        solutions: vec![Solution {
            spins: encode_spins_packed(&spins),
            energy_milli: energy,
            values: vec![],
        }],
        salt: vec![],
        nonce: vec![],
        // The reference miner produces a single trivial read with no annealing;
        // report that faithfully so results carry SamplerMeta like real miners.
        meta: Some(SamplerMeta {
            reads: 1,
            sweeps: 0,
            device_access_time_us: 0,
            ..Default::default()
        }),
    };
    vec![
        miner(miner_msg::Msg::Result(result)),
        miner(miner_msg::Msg::JobRequest(JobRequest { credits: 1 })),
    ]
}

/// Run a lease the way the default rc3 session does: draw each salt's
/// problem, sample it (all +1), keep a winner that meets the target, then
/// report `LeaseDone` and refund the lease's credit.
fn handle_lease(job: Job, topo: Option<&Topology>, target: Option<&SetTarget>) -> Vec<MinerMsg> {
    use quip_protocol::lease::{LeaseSpec, TopologyView};
    use quip_protocol::target::{meets_target, Target};

    let Job {
        job_id, generator, ..
    } = job;
    let Some(target) = target.filter(|t| t.max_proof_solutions > 0) else {
        return reject_and_replace(job_id, RejectReason::TargetMissing);
    };
    let Some(topo) = topo else {
        return reject_and_replace(job_id, RejectReason::TopologyMissing);
    };
    let Some(spec) = generator
        .as_ref()
        .and_then(|g| LeaseSpec::from_proto(g).ok())
    else {
        return reject_and_replace(job_id, RejectReason::Malformed);
    };
    if generator
        .as_ref()
        .is_some_and(|g| g.topology_hash != topo.hash)
    {
        return reject_and_replace(job_id, RejectReason::TopologyMismatch);
    }
    let Ok(view) = TopologyView::from_proto(topo) else {
        return reject_and_replace(job_id, RejectReason::Malformed);
    };
    let target = Target::from_proto(target);
    let mut out = Vec::new();
    let mut best = i64::MAX;
    let mut done = 0u64;
    for i in 0..spec.salt_count {
        let (Some(salt), Some(nonce)) = (spec.salt(i), spec.nonce(i)) else {
            break;
        };
        let Ok((h, j)) = view.draw(nonce) else {
            return reject_and_replace(job_id, RejectReason::Malformed);
        };
        let spins = vec![1i8; view.num_nodes];
        let energy = quip_protocol::scoring::energy_from_milli(&spins, &h, &j, &view.edges);
        done += 1;
        best = best.min(energy);
        if meets_target(&[(spins.as_slice(), energy)], &target).is_ok() {
            out.push(miner(miner_msg::Msg::Result(JobResult {
                job_id: job_id.clone(),
                solutions: vec![Solution {
                    spins: encode_spins_packed(&spins),
                    energy_milli: energy,
                    values: vec![],
                }],
                meta: Some(SamplerMeta {
                    reads: 1,
                    ..Default::default()
                }),
                salt: salt.to_vec(),
                nonce: nonce.to_vec(),
            })));
        }
    }
    out.push(miner(miner_msg::Msg::LeaseDone(
        quip_proto::v1::LeaseDone {
            job_id,
            salts_done: done,
            best_energy_milli: best,
        },
    )));
    out.push(miner(miner_msg::Msg::JobRequest(JobRequest { credits: 1 })));
    out
}

enum LoopAction {
    Continue,
    Break,
}

struct SessionState<'a> {
    miner_id: &'a str,
    calibrate: Option<CalibrateMode>,
    config: Option<SessionConfig>,
    grace_ms: u64,
    session_err: Option<ExitCode>,
    session_topo: Option<SessionTopo>,
    raw_topo: Option<Topology>,
    session_target: Option<SetTarget>,
    abandoned: u64,
    calibrated: bool,
}

impl<'a> SessionState<'a> {
    fn new(miner_id: &'a str, calibrate: Option<CalibrateMode>) -> Self {
        Self {
            miner_id,
            calibrate,
            config: None,
            grace_ms: 5000,
            session_err: None,
            session_topo: None,
            raw_topo: None,
            session_target: None,
            abandoned: 0,
            calibrated: false,
        }
    }

    fn idle_timeout(&self) -> Duration {
        let secs = u64::from(self.config.as_ref().map_or(300, |c| c.idle_timeout_s));
        Duration::from_secs(secs)
    }
}

async fn connect_and_handshake(
    uri: &str,
    miner_id: &str,
    calibrate: Option<CalibrateMode>,
) -> Result<(mpsc::Sender<MinerMsg>, tonic::Streaming<CoordMsg>), ExitCode> {
    // Resolve token before any network I/O so a missing QUIP_SESSION_TOKEN
    // always maps to exit 77 (never InternalFatal from a connect failure).
    let hello = build_hello(miner_id, mock_capabilities(calibrate)).map_err(ExitCode::from)?;

    let path = uri.strip_prefix("unix://").unwrap_or(uri).to_string();
    let channel = Endpoint::try_from("http://[::]:50051") // dummy authority, unused for UDS
        .map_err(|_| ExitCode::InternalFatal)?
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let p = path.clone();
            async move {
                let s = tokio::net::UnixStream::connect(p).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
            }
        }))
        .await
        .map_err(|_| ExitCode::InternalFatal)?;
    let mut client = MinerServiceClient::new(channel);

    let (tx, rx) = mpsc::channel::<MinerMsg>(16);
    // Send Hello before opening the inbound stream so the coordinator's handshake
    // has something to read immediately.
    tx.send(miner(miner_msg::Msg::Hello(hello)))
        .await
        .map_err(|_| ExitCode::InternalFatal)?;

    let inbound = client
        .session(ReceiverStream::new(rx))
        .await
        .map_err(|_| ExitCode::InternalFatal)?
        .into_inner();
    Ok((tx, inbound))
}

async fn on_welcome(
    w: &quip_proto::v1::Welcome,
    tx: &mpsc::Sender<MinerMsg>,
    state: &mut SessionState<'_>,
) -> LoopAction {
    if let Err(e) = check_welcome(w) {
        let reason = e.to_string();
        let code = ExitCode::from(e);
        let _ = tx.send(fatal_msg(code, reason)).await;
        state.session_err = Some(code);
        return LoopAction::Break;
    }
    LoopAction::Continue
}

async fn on_configure(
    c: &quip_proto::v1::Configure,
    tx: &mpsc::Sender<MinerMsg>,
    state: &mut SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    let session = SessionConfig::from_configure(state.miner_id.into(), c);
    // Ready grants nothing. The first JobRequest opens the pipeline, as the
    // miner SDK does.
    let credits = session.queue_depth;
    state.config = Some(session);
    tx.send(miner(miner_msg::Msg::Ready(Ready {})))
        .await
        .map_err(|_| ExitCode::InternalFatal)?;
    tx.send(miner(miner_msg::Msg::JobRequest(JobRequest { credits })))
        .await
        .map_err(|_| ExitCode::InternalFatal)?;
    Ok(LoopAction::Continue)
}

async fn on_job(
    job: Job,
    tx: &mpsc::Sender<MinerMsg>,
    state: &mut SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    // The solver contract sends `Calibrate` before the first job to a solver
    // that lists the feature. A job first is a coordinator bug, and this mock
    // exists to catch it.
    if state.calibrate.is_some() && !state.calibrated {
        let _ = tx
            .send(fatal_msg(ExitCode::InternalFatal, "Job before Calibrate"))
            .await;
        state.session_err = Some(ExitCode::InternalFatal);
        return Ok(LoopAction::Break);
    }
    let replies = if job.kind == JobKind::IsingGenerate as i32 {
        handle_lease(job, state.raw_topo.as_ref(), state.session_target.as_ref())
    } else {
        handle_job(job, state.session_topo.as_ref())
    };
    for reply in replies {
        tx.send(reply).await.map_err(|_| ExitCode::InternalFatal)?;
    }
    Ok(LoopAction::Continue)
}

async fn on_cancel(
    c: &quip_proto::v1::Cancel,
    tx: &mpsc::Sender<MinerMsg>,
    state: &mut SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    // No jobs buffered in this mock. Acknowledge via Status with the new
    // watermark, as the miner SDK does.
    state.abandoned = state.abandoned.max(c.max_generation);
    tx.send(status_msg(state.miner_id, state.abandoned))
        .await
        .map_err(|_| ExitCode::InternalFatal)?;
    Ok(LoopAction::Continue)
}

async fn on_ping(
    tx: &mpsc::Sender<MinerMsg>,
    state: &SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    tx.send(status_msg(state.miner_id, state.abandoned))
        .await
        .map_err(|_| ExitCode::InternalFatal)?;
    Ok(LoopAction::Continue)
}

async fn on_get_capabilities(
    tx: &mpsc::Sender<MinerMsg>,
    state: &SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    // Answer with the same permissive envelope --capabilities prints.
    tx.send(miner(miner_msg::Msg::Capabilities(mock_capabilities(
        state.calibrate,
    ))))
    .await
    .map_err(|_| ExitCode::InternalFatal)?;
    Ok(LoopAction::Continue)
}

fn on_shutdown(s: quip_proto::v1::Shutdown, state: &mut SessionState<'_>) -> LoopAction {
    state.grace_ms = if s.grace_ms == 0 {
        5000
    } else {
        u64::from(s.grace_ms)
    };
    LoopAction::Break
}

async fn on_calibrate(
    tx: &mpsc::Sender<MinerMsg>,
    state: &mut SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    state.calibrated = true;
    if let Some(reply) = state.calibrate.and_then(calibrate_reply) {
        tx.send(reply).await.map_err(|_| ExitCode::InternalFatal)?;
    }
    Ok(LoopAction::Continue)
}

async fn dispatch_coord_msg(
    msg: Option<coord_msg::Msg>,
    tx: &mpsc::Sender<MinerMsg>,
    state: &mut SessionState<'_>,
) -> Result<LoopAction, ExitCode> {
    match msg {
        Some(coord_msg::Msg::Welcome(w)) => Ok(on_welcome(&w, tx, state).await),
        Some(coord_msg::Msg::Configure(c)) => on_configure(&c, tx, state).await,
        Some(coord_msg::Msg::Topology(t)) => {
            state.session_topo = Some(SessionTopo::from_proto(&t));
            state.raw_topo = Some(t);
            Ok(LoopAction::Continue)
        }
        Some(coord_msg::Msg::Job(job)) => on_job(job, tx, state).await,
        Some(coord_msg::Msg::Cancel(c)) => on_cancel(&c, tx, state).await,
        Some(coord_msg::Msg::Ping(_)) => on_ping(tx, state).await,
        Some(coord_msg::Msg::GetCapabilities(_)) => on_get_capabilities(tx, state).await,
        Some(coord_msg::Msg::Shutdown(s)) => Ok(on_shutdown(s, state)),
        Some(coord_msg::Msg::SetTarget(target)) => {
            state.session_target = Some(target);
            Ok(LoopAction::Continue)
        }
        Some(coord_msg::Msg::Calibrate(_)) => on_calibrate(tx, state).await,
        None => Ok(LoopAction::Continue),
    }
}

async fn run_session(
    uri: &str,
    miner_id: &str,
    calibrate: Option<CalibrateMode>,
) -> Result<(), ExitCode> {
    let (tx, mut inbound) = connect_and_handshake(uri, miner_id, calibrate).await?;
    let mut state = SessionState::new(miner_id, calibrate);

    loop {
        let next = tokio::time::timeout(state.idle_timeout(), inbound.message()).await;
        let cm: CoordMsg = match next {
            // idle timeout with no job, or coordinator closed the stream -> clean exit
            Err(_) | Ok(Ok(None)) => break,
            Ok(Ok(Some(cm))) => cm,
            Ok(Err(_)) => return Err(ExitCode::InternalFatal),
        };
        if matches!(
            dispatch_coord_msg(cm.msg, &tx, &mut state).await?,
            LoopAction::Break
        ) {
            break;
        }
    }

    // Signal end-of-outbound so tonic flushes every buffered reply, then drain
    // inbound until the coordinator closes its side. Without this the process
    // (and its runtime) can tear down before queued Results reach the socket.
    // Bounded by grace_ms: a coordinator that never closes its side (or dies)
    // must not hang this drain forever.
    drop(tx);
    let drain = async {
        while inbound.message().await?.is_some() {}
        Ok::<(), tonic::Status>(())
    };
    let _ = tokio::time::timeout(Duration::from_millis(state.grace_ms), drain).await;
    match state.session_err {
        Some(code) => Err(code),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quip_protocol::wire::encode_i32_le;

    fn lease_topology() -> Topology {
        Topology {
            hash: vec![9; 32],
            nodes: vec![0, 1, 2, 3],
            edges: Some(quip_proto::v1::EdgeList {
                u: vec![0, 1, 2, 0],
                v: vec![1, 2, 3, 3],
            }),
            allowed_h_milli: vec![-1000, 0, 1000],
            allowed_j_milli: vec![-1000, 1000],
        }
    }

    fn lease(count: u64) -> Job {
        Job {
            job_id: b"lease:x".to_vec(),
            kind: JobKind::IsingGenerate as i32,
            generation: 1,
            generator: Some(quip_proto::v1::IsingProblemGenerator {
                algorithm: quip_proto::v1::GeneratorAlgorithm::Blake3Chacha8V1 as i32,
                topology_hash: vec![9; 32],
                last_proof_block_hash: vec![7; 32],
                miner_account: vec![1; 32],
                base_salt: vec![0; 32],
                salt_start: 5,
                salt_count: count,
                family: None,
                topology_order_digest: vec![],
            }),
            ..Default::default()
        }
    }

    fn open_target() -> SetTarget {
        SetTarget {
            max_energy_milli: i64::MAX / 2,
            min_solutions: 1,
            min_diversity_milli: 0,
            max_proof_solutions: 32,
            ..Default::default()
        }
    }

    #[test]
    fn lease_reports_each_winner_then_one_done_and_one_credit() {
        let topo = lease_topology();
        let msgs = handle_lease(lease(3), Some(&topo), Some(&open_target()));
        let results = msgs
            .iter()
            .filter(|m| matches!(m.msg, Some(miner_msg::Msg::Result(_))))
            .count();
        assert_eq!(results, 3);
        let n = msgs.len();
        assert!(matches!(
            &msgs.get(n.saturating_sub(2)).expect("LeaseDone message").msg,
            Some(miner_msg::Msg::LeaseDone(d)) if d.salts_done == 3
        ));
        assert!(matches!(
            &msgs.get(n.saturating_sub(1)).expect("credit message").msg,
            Some(miner_msg::Msg::JobRequest(r)) if r.credits == 1
        ));
    }

    #[test]
    fn lease_without_target_is_rejected_target_missing() {
        let msgs = handle_lease(lease(3), Some(&lease_topology()), None);
        assert_eq!(
            first_reject_reason(&msgs),
            Some(RejectReason::TargetMissing as i32)
        );
    }

    #[test]
    fn lease_with_zero_salts_is_malformed() {
        let msgs = handle_lease(lease(0), Some(&lease_topology()), Some(&open_target()));
        assert_eq!(
            first_reject_reason(&msgs),
            Some(RejectReason::Malformed as i32)
        );
    }

    fn sample_job(job_id: &[u8], kind: JobKind, j_bytes: Vec<u8>) -> Job {
        Job {
            job_id: job_id.to_vec(),
            generator: None,
            iqm: None,
            kind: kind as i32,
            generation: 1,
            deadline_ms: now_unix_ms() + 60_000,
            ising: Some(IsingProblem {
                encoding: CoefficientEncoding::I32 as i32,
                scale: 1000,
                graph: Some(ising_problem::Graph::Edges(quip_proto::v1::EdgeList {
                    u: vec![0],
                    v: vec![1],
                })),
                h: encode_i32_le(&[1000, -1000]),
                j: j_bytes,
                num_reads: 1,
                num_sweeps: 0,
                anneal_time_us: 0,
                ..Default::default()
            }),
            provenance: None,
        }
    }

    fn first_reject_reason(msgs: &[MinerMsg]) -> Option<i32> {
        msgs.iter().find_map(|m| match &m.msg {
            Some(miner_msg::Msg::Reject(r)) => Some(r.reason),
            _ => None,
        })
    }

    fn first_msg_job_id(msgs: &[MinerMsg]) -> &[u8] {
        msgs.first()
            .and_then(|m| match &m.msg {
                Some(miner_msg::Msg::Reject(r)) => Some(r.job_id.as_slice()),
                _ => None,
            })
            .unwrap_or(b"")
    }

    #[test]
    fn calibrate_modes_answer_with_their_outcome() {
        for (mode, outcome) in [
            (CalibrateMode::Done, Some(CalibrateOutcome::Done)),
            (CalibrateMode::Failed, Some(CalibrateOutcome::Failed)),
            (
                CalibrateMode::Deadline,
                Some(CalibrateOutcome::DeadlinePassed),
            ),
            (CalibrateMode::Silent, None),
        ] {
            let got = calibrate_reply(mode).and_then(|m| match m.msg {
                Some(miner_msg::Msg::CalibrateDone(d)) => {
                    CalibrateOutcome::try_from(d.outcome).ok()
                }
                _ => None,
            });
            assert_eq!(got, outcome, "{mode:?}");
        }
        assert_eq!(
            mock_capabilities(Some(CalibrateMode::Silent)).features,
            vec![CALIBRATE_FEATURE.to_owned()]
        );
        assert!(mock_capabilities(None).features.is_empty());
    }

    #[test]
    fn gate_circuit_rejects_unsupported_kind() {
        let msgs = handle_job(
            sample_job(b"gate", JobKind::GateCircuit, encode_i32_le(&[500])),
            None,
        );
        assert_eq!(
            first_reject_reason(&msgs),
            Some(RejectReason::UnsupportedKind as i32)
        );
        assert_eq!(first_msg_job_id(&msgs), b"gate");
    }

    #[test]
    fn malformed_j_rejects_malformed() {
        let msgs = handle_job(
            sample_job(
                b"bad-j",
                JobKind::IsingSample,
                vec![0x01, 0x02, 0x03], // len 3, not a multiple of 4
            ),
            None,
        );
        assert_eq!(
            first_reject_reason(&msgs),
            Some(RejectReason::Malformed as i32)
        );
        assert_eq!(first_msg_job_id(&msgs), b"bad-j");
    }

    #[test]
    fn out_of_bounds_edge_rejects_malformed() {
        // h has 2 nodes (indices 0, 1); the inline edge references node 2,
        // which is out of bounds and must be rejected rather than silently
        // skipped during scoring.
        let mut job = sample_job(b"oob-edge", JobKind::IsingSample, encode_i32_le(&[500]));
        job.ising.as_mut().unwrap().graph =
            Some(ising_problem::Graph::Edges(quip_proto::v1::EdgeList {
                u: vec![0],
                v: vec![2],
            }));
        let msgs = handle_job(job, None);
        assert_eq!(
            first_reject_reason(&msgs),
            Some(RejectReason::Malformed as i32)
        );
        assert_eq!(first_msg_job_id(&msgs), b"oob-edge");
    }
}
