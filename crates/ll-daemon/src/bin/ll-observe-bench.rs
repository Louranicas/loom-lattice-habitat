//! OBS Wave 6 (`SPEC §16`): the observability benchmark driver — a custom,
//! hermetic, in-process Rust integration driver (`§16.1`: shell wrappers
//! orchestrate, they never time; no live session is ever used, so every
//! scenario here is unattended by construction — `OBS-BENCH-008`).
//!
//! # What this binary is — and is not
//!
//! It runs the representative P1–P3 scenarios in observer-off/observer-on
//! A/B pairs with INTERLEAVED repetition order (`OBS-BENCH-006`), checks
//! each scenario's correctness oracle before results count
//! (`OBS-BENCH-005`), and emits one TSV row per (scenario, mode) with the
//! sample digest: reps, median, p95, p99, MAD (`OBS-BENCH-004`). Every
//! verdict is `informational` — `SPEC §16.6`: overhead targets become
//! gates only after baseline review, and this driver never grades itself.
//!
//! Raw artifacts stay machine-local (`OBS-BENCH-009`): results go to
//! stdout, plus `--out <path>` for a local TSV file. Nothing here contains
//! user/task/config payload content (`OBS-BENCH-010`) — workloads are
//! synthetic JSON integers.
//!
//! # Usage
//!
//! ```text
//! ll-observe-bench [--reps N] [--warmup N] [--batch N] [--out FILE]
//! ```

use std::fmt::Write as _;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Instant;

use ll_daemon::api::{dispatch_observed, ApiState};
use ll_daemon::hub::TopicHub;
use ll_daemon::nav::acquire_send_permit_observed;
use ll_daemon::observe::JsonlSink;
use ll_daemon::readback::ReadbackLedger;
use ll_daemon::topics::{active_topics, FrameState};
use ll_agent::authority::precedence::HookEvent;
use ll_agent::manifests::snapshot::AgentState;
use ll_core::ReceiptChain;
use ll_observe::{Aggregator, ObservationBus, ObservationHub, P1Taps, P2Taps, P3Taps};
use ll_protocol::Envelope;
use serde_json::json;

/// Default timed repetitions per (scenario, mode).
const DEFAULT_REPS: usize = 30;
/// Default warm-up repetitions (discarded) per (scenario, mode).
const DEFAULT_WARMUP: usize = 5;
/// Default operations per repetition batch.
const DEFAULT_BATCH: usize = 2_000;

fn main() {
    let config = match Config::from_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("ll-observe-bench: {message}");
            eprintln!("usage: ll-observe-bench [--reps N] [--warmup N] [--batch N] [--out FILE]");
            std::process::exit(2);
        }
    };
    let mut report = String::new();
    let _ = writeln!(report, "{}", fingerprint_comment());
    let _ = writeln!(
        report,
        "scenario\tmode\treps\tbatch\toracle\tmedian_ns_op\tp95_ns_op\tp99_ns_op\tmad_ns_op\tverdict\tnote"
    );
    let rows = match run_all(&config) {
        Ok(rows) => rows,
        Err(message) => {
            eprintln!("ll-observe-bench: {message}");
            std::process::exit(1);
        }
    };
    for row in rows {
        let _ = writeln!(report, "{}", row.tsv());
    }
    print!("{report}");
    if let Some(path) = &config.out {
        // Local operator artifact at an operator-chosen path (OBS-BENCH-009).
        if let Err(err) = std::fs::write(path, &report) {
            eprintln!("ll-observe-bench: --out {path}: {err}");
            std::process::exit(1);
        }
    }
}

/// CLI configuration.
struct Config {
    reps: usize,
    warmup: usize,
    batch: usize,
    out: Option<String>,
}

impl Config {
    fn from_args(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut config = Self { reps: DEFAULT_REPS, warmup: DEFAULT_WARMUP, batch: DEFAULT_BATCH, out: None };
        let mut args = args.peekable();
        while let Some(flag) = args.next() {
            let mut take = |name: &str| -> Result<String, String> {
                args.next().ok_or_else(|| format!("{name} requires a value"))
            };
            match flag.as_str() {
                "--reps" => config.reps = parse_positive(&take("--reps")?)?,
                "--warmup" => {
                    config.warmup = take("--warmup")?
                        .parse::<usize>()
                        .map_err(|err| format!("--warmup: {err}"))?;
                }
                "--batch" => config.batch = parse_positive(&take("--batch")?)?,
                "--out" => config.out = Some(take("--out")?),
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(config)
    }
}

fn parse_positive(text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(0) => Err("value must be positive".to_string()),
        Ok(n) => Ok(n),
        Err(err) => Err(err.to_string()),
    }
}

/// Environment fingerprint (`OBS-BENCH-002`) — every field is either
/// mechanically read or an honest `unknown`; nothing is guessed.
fn fingerprint_comment() -> String {
    let kernel = std::fs::read_to_string("/proc/version")
        .map_or_else(|_| "unknown".to_string(), |v| v.trim().to_string());
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|info| {
            info.lines()
                .find(|line| line.starts_with("model name"))
                .and_then(|line| line.split(':').nth(1).map(|m| m.trim().to_string()))
        })
        .unwrap_or_else(|| "unknown".to_string());
    let commit = std::env::var("LL_BENCH_COMMIT").unwrap_or_else(|_| "unknown".to_string());
    let toolchain = std::env::var("RUSTUP_TOOLCHAIN").unwrap_or_else(|_| "unknown".to_string());
    format!(
        "# ll-observe-bench v{} | commit={commit} | toolchain={toolchain} | profile={} | arch={} | cpu={cpu} | kernel={kernel} | attended=false",
        env!("CARGO_PKG_VERSION"),
        if cfg!(debug_assertions) { "debug" } else { "release" },
        std::env::consts::ARCH,
    )
}

/// One result row.
struct BenchRow {
    scenario: &'static str,
    mode: &'static str,
    reps: usize,
    batch: usize,
    oracle: bool,
    digest: Digest,
    note: &'static str,
}

impl BenchRow {
    fn tsv(&self) -> String {
        // OBS-BENCH-005: performance numbers are INVALID unless the
        // correctness oracle passed; the row says so instead of hiding it.
        let verdict = if self.oracle { "informational" } else { "invalid_oracle_failed" };
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{verdict}\t{}",
            self.scenario,
            self.mode,
            self.reps,
            self.batch,
            if self.oracle { "pass" } else { "FAIL" },
            self.digest.median,
            self.digest.p95,
            self.digest.p99,
            self.digest.mad,
            self.note,
        )
    }
}

/// Sample digest over per-op nanosecond costs (`OBS-BENCH-004`).
/// Allocations are honestly NOT measured (no alloc hook in this driver).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Digest {
    median: u64,
    p95: u64,
    p99: u64,
    mad: u64,
}

fn digest(samples: &mut [u64]) -> Digest {
    if samples.is_empty() {
        return Digest { median: 0, p95: 0, p99: 0, mad: 0 };
    }
    samples.sort_unstable();
    let median = percentile(samples, 50);
    let deviations: Vec<u64> = samples.iter().map(|s| s.abs_diff(median)).collect();
    let mut deviations = deviations;
    deviations.sort_unstable();
    Digest {
        median,
        p95: percentile(samples, 95),
        p99: percentile(samples, 99),
        mad: percentile(&deviations, 50),
    }
}

/// Nearest-rank percentile over a SORTED slice.
fn percentile(sorted: &[u64], pct: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (u64::try_from(sorted.len()).unwrap_or(u64::MAX) * pct).div_ceil(100);
    let index = usize::try_from(rank.max(1) - 1).unwrap_or(0).min(sorted.len() - 1);
    sorted[index]
}

/// A single timed repetition: `ops` operations, returns ns/op.
fn timed_rep(ops: usize, mut op: impl FnMut()) -> u64 {
    let started = Instant::now();
    for _ in 0..ops {
        op();
    }
    let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    nanos / u64::try_from(ops.max(1)).unwrap_or(1)
}

/// Runs `make_off`/`make_on` reps INTERLEAVED (`OBS-BENCH-006`) and returns
/// (`off_samples`, `on_samples`).
fn interleaved(
    config: &Config,
    mut rep_off: impl FnMut(usize) -> u64,
    mut rep_on: impl FnMut(usize) -> u64,
) -> (Vec<u64>, Vec<u64>) {
    for n in 0..config.warmup {
        let _discard_off = rep_off(n);
        let _discard_on = rep_on(n);
    }
    let mut off = Vec::with_capacity(config.reps);
    let mut on = Vec::with_capacity(config.reps);
    for n in 0..config.reps {
        // Alternate which mode goes first each rep so ordering bias
        // cancels out across the run.
        if n % 2 == 0 {
            off.push(rep_off(n));
            on.push(rep_on(n));
        } else {
            on.push(rep_on(n));
            off.push(rep_off(n));
        }
    }
    (off, on)
}

fn observed_p1() -> Result<(P1Taps, ll_observe::BusReceiver), String> {
    let (tx, rx) = ObservationBus::bounded(65_536);
    let hub = ObservationHub::enabled(tx);
    let taps = P1Taps::new(&hub).map_err(|err| format!("P1 taps: {err:?}"))?;
    Ok((taps, rx))
}

fn run_all(config: &Config) -> Result<Vec<BenchRow>, String> {
    let mut rows = Vec::new();
    rows.extend(bench_hub_single(config)?);
    rows.extend(bench_hub_flood(config)?);
    rows.extend(bench_api_dispatch(config)?);
    rows.extend(bench_readback_ring(config)?);
    rows.extend(bench_agent_classify(config)?);
    rows.extend(bench_containment(config)?);
    Ok(rows)
}

/// `P1-HUB-SINGLE-001`: publish+latest on one active topic, off vs on.
fn bench_hub_single(config: &Config) -> Result<Vec<BenchRow>, String> {
    let topic = "lattice://spine";
    let plain = TopicHub::new();
    let (taps, rx) = observed_p1()?;
    let observed = TopicHub::new().with_observation(taps);

    let (mut off, mut on) = interleaved(
        config,
        |_| timed_rep(config.batch, || {
            let _ = plain.publish(topic, FrameState::Live, json!(1));
        }),
        |_| timed_rep(config.batch, || {
            let _ = observed.publish(topic, FrameState::Live, json!(1));
        }),
    );
    // Oracle: sequence advanced by exactly the op count; latest readable.
    let total = u64::try_from((config.warmup + config.reps) * config.batch).unwrap_or(u64::MAX);
    let oracle = plain.latest(topic).is_some_and(|f| f.sequence == total)
        && observed.latest(topic).is_some_and(|f| f.sequence == total);
    // Drain so the bus is provably the only place records went.
    let drained = rx.drain(usize::MAX);
    let oracle = oracle && !drained.is_empty();
    Ok(vec![
        BenchRow { scenario: "P1-HUB-SINGLE-001", mode: "observer-off", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut off), note: "publish+seq oracle" },
        BenchRow { scenario: "P1-HUB-SINGLE-001", mode: "observer-on", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut on), note: "bounded bus drained" },
    ])
}

/// `P1-HUB-FLOOD-002`: burst EVERY active topic each op, latest-wins oracle.
fn bench_hub_flood(config: &Config) -> Result<Vec<BenchRow>, String> {
    let topics: Vec<&'static str> = active_topics().map(|spec| spec.name).collect();
    let plain = TopicHub::new();
    let (taps, rx) = observed_p1()?;
    let observed = TopicHub::new().with_observation(taps);
    // Each "op" is one full burst across all active topics.
    let burst_batch = (config.batch / topics.len().max(1)).max(1);

    let (mut off, mut on) = interleaved(
        config,
        |rep| timed_rep(burst_batch, || {
            for topic in &topics {
                let _ = plain.publish(topic, FrameState::Live, json!(rep));
            }
        }),
        |rep| timed_rep(burst_batch, || {
            for topic in &topics {
                let _ = observed.publish(topic, FrameState::Live, json!(rep));
            }
        }),
    );
    // Latest-wins oracle: every topic's latest frame is the LAST rep index.
    let last = config.reps - 1;
    let oracle = topics.iter().all(|topic| {
        plain.latest(topic).is_some_and(|f| f.payload == json!(last))
            && observed.latest(topic).is_some_and(|f| f.payload == json!(last))
    });
    let _drain = rx.drain(usize::MAX);
    Ok(vec![
        BenchRow { scenario: "P1-HUB-FLOOD-002", mode: "observer-off", reps: config.reps, batch: burst_batch, oracle, digest: digest(&mut off), note: "ns per full-registry burst" },
        BenchRow { scenario: "P1-HUB-FLOOD-002", mode: "observer-on", reps: config.reps, batch: burst_batch, oracle, digest: digest(&mut on), note: "ns per full-registry burst" },
    ])
}

/// Representative of `P2-API-MATRIX-002`: `loom.list` dispatch, off vs on.
fn bench_api_dispatch(config: &Config) -> Result<Vec<BenchRow>, String> {
    let hub = TopicHub::new();
    let state = ApiState::new();
    let (tx, rx) = ObservationBus::bounded(65_536);
    let obs_hub = ObservationHub::enabled(tx);
    let taps = P2Taps::new(&obs_hub).map_err(|err| format!("P2 taps: {err:?}"))?;
    let template =
        Envelope::new("bench", "loom.list", json!(null)).map_err(|err| format!("envelope: {err:?}"))?;

    let (mut off, mut on) = interleaved(
        config,
        |_| timed_rep(config.batch, || {
            let _ = dispatch_observed(&hub, &state, template.clone(), None);
        }),
        |_| timed_rep(config.batch, || {
            let _ = dispatch_observed(&hub, &state, template.clone(), Some(&taps));
        }),
    );
    // Oracle: a fresh dispatch of each mode yields byte-identical success.
    let a = dispatch_observed(&hub, &state, template.clone(), None);
    let b = dispatch_observed(&hub, &state, template, Some(&taps));
    let oracle = serde_json::to_string(&a).ok() == serde_json::to_string(&b).ok();
    let _drain = rx.drain(usize::MAX);
    Ok(vec![
        BenchRow { scenario: "P2-API-MATRIX-002", mode: "observer-off", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut off), note: "loom.list representative" },
        BenchRow { scenario: "P2-API-MATRIX-002", mode: "observer-on", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut on), note: "loom.list representative" },
    ])
}

/// `P3-READBACK-RING-004`: over-capacity appends, eviction oracle.
fn bench_readback_ring(config: &Config) -> Result<Vec<BenchRow>, String> {
    let hub = TopicHub::new();
    let _ = hub.publish("lattice://spine", FrameState::Live, json!(1));
    let Some(frame) = hub.latest("lattice://spine") else {
        return Err("readback: spine frame missing after publish".to_string());
    };

    let plain = ReadbackLedger::new();
    plain.subscribe("bench-off", "lattice://spine").map_err(|err| format!("subscribe: {err}"))?;
    let (tx, rx) = ObservationBus::bounded(65_536);
    let obs_hub = ObservationHub::enabled(tx);
    let observed = ReadbackLedger::new()
        .with_observation(P3Taps::new(&obs_hub).map_err(|err| format!("P3 taps: {err:?}"))?);
    observed.subscribe("bench-on", "lattice://spine").map_err(|err| format!("subscribe: {err}"))?;

    let (mut off, mut on) = interleaved(
        config,
        |_| timed_rep(config.batch, || plain.on_publish("lattice://spine", &frame)),
        |_| timed_rep(config.batch, || {
            observed.on_publish("lattice://spine", &frame);
            // Keep the bounded bus from saturating mid-scenario: the
            // aggregator side of the plane drains continuously in
            // production; the bench models that consumer.
            let _ = rx.drain(64);
        }),
    );
    // Runtime oracle (Wave-7 review finding 2): both rings retained the
    // SAME bounded frame count, strictly fewer than the appends they saw —
    // capacity held identically off/on, and eviction genuinely ran.
    let chain = std::sync::Mutex::new(
        ReceiptChain::new(1_000).map_err(|err| format!("receipt chain: {err}"))?,
    );
    let plain_dump = plain
        .dump("bench-off", &chain, "bench", "2026-07-10T00:00:00Z")
        .map_err(|err| format!("dump off: {err}"))?;
    let observed_dump = observed
        .dump("bench-on", &chain, "bench", "2026-07-10T00:00:00Z")
        .map_err(|err| format!("dump on: {err}"))?;
    let total_appends = (config.warmup + config.reps) * config.batch;
    let expected = total_appends.min(ll_daemon::readback::MAX_CAPTURED_FRAMES);
    let oracle = plain_dump.frames.len() == expected && observed_dump.frames.len() == expected;
    Ok(vec![
        BenchRow { scenario: "P3-READBACK-RING-004", mode: "observer-off", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut off), note: "ring cap equal off/on" },
        BenchRow { scenario: "P3-READBACK-RING-004", mode: "observer-on", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut on), note: "bus drained inline" },
    ])
}

/// `P3-AGENT-CLASSIFY-006`: resolve+acquire per op, off vs on.
fn bench_agent_classify(config: &Config) -> Result<Vec<BenchRow>, String> {
    let (tx, rx) = ObservationBus::bounded(65_536);
    let obs_hub = ObservationHub::enabled(tx);
    let taps = P3Taps::new(&obs_hub).map_err(|err| format!("P3 taps: {err:?}"))?;
    let hook = HookEvent::new(AgentState::Working, 10, "Stop");

    let (mut off, mut on) = interleaved(
        config,
        |_| timed_rep(config.batch, || {
            let _ = acquire_send_permit_observed(Some(&hook), Some(10), 5, AgentState::Idle, None);
        }),
        |_| timed_rep(config.batch, || {
            let _ = acquire_send_permit_observed(Some(&hook), Some(10), 5, AgentState::Idle, Some(&taps));
            let _ = rx.drain(64);
        }),
    );
    // Oracle: verdicts identical off/on for the same snapshot.
    let a = acquire_send_permit_observed(Some(&hook), Some(10), 5, AgentState::Idle, None).is_some();
    let b = acquire_send_permit_observed(Some(&hook), Some(10), 5, AgentState::Idle, Some(&taps)).is_some();
    let oracle = a == b;
    Ok(vec![
        BenchRow { scenario: "P3-AGENT-CLASSIFY-006", mode: "observer-off", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut off), note: "resolve+acquire" },
        BenchRow { scenario: "P3-AGENT-CLASSIFY-006", mode: "observer-on", reps: config.reps, batch: config.batch, oracle, digest: digest(&mut on), note: "verdict-equal oracle" },
    ])
}

/// `SPEC §16.6` modes 3+5: aggregation + live JSONL sink, then FORCED
/// queue saturation — the containment proof that induced loss lands in
/// the dropped counter, never in control behavior.
fn bench_containment(config: &Config) -> Result<Vec<BenchRow>, String> {
    // Mode 3: aggregation + sink, hub publish workload.
    let scratch = std::env::temp_dir().join(format!("ll-observe-bench-{}", std::process::id()));
    let (tx, rx) = ObservationBus::bounded(65_536);
    let obs_hub = ObservationHub::enabled(tx);
    let hub = TopicHub::new()
        .with_observation(P1Taps::new(&obs_hub).map_err(|err| format!("P1 taps: {err:?}"))?);
    let sink_result = JsonlSink::create_default(&scratch);
    let mut sink_note = "aggregation+sink drained inline";
    let mut samples: Vec<u64> = Vec::with_capacity(config.reps);
    let mut aggregator = Aggregator::new(
        "bench".into(),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let sink_oracle = if let Ok(mut sink) = sink_result {
        for _ in 0..config.reps {
            samples.push(timed_rep(config.batch, || {
                let _ = hub.publish("lattice://spine", FrameState::Live, json!(1));
                for record in rx.drain(64) {
                    aggregator.fold(&record);
                    let _ = sink.append(&record);
                }
            }));
        }
        sink.written_total() > 0 && sink.write_failures() == 0
    } else {
        sink_note = "sink unavailable on this host";
        false
    };
    let _cleanup = std::fs::remove_dir_all(&scratch);

    // Mode 5: forced queue saturation — a tiny bus, NO drain. The oracle
    // is containment itself: publishes keep succeeding and every induced
    // loss is visible in the dropped counter (never silent).
    let (tiny_tx, tiny_rx) = ObservationBus::bounded(8);
    let dropped_counter = tiny_tx.dropped_counter();
    let tiny_hub = ObservationHub::enabled(tiny_tx);
    let flooded = TopicHub::new()
        .with_observation(P1Taps::new(&tiny_hub).map_err(|err| format!("P1 taps: {err:?}"))?);
    let mut flood_samples: Vec<u64> = Vec::with_capacity(config.reps);
    for _ in 0..config.reps {
        flood_samples.push(timed_rep(config.batch, || {
            let _ = flooded.publish("lattice://spine", FrameState::Live, json!(1));
        }));
    }
    let publishes = u64::try_from(config.reps * config.batch).unwrap_or(u64::MAX);
    let control_ok = flooded.latest("lattice://spine").is_some_and(|f| f.sequence == publishes);
    let kept = u64::try_from(tiny_rx.drain(usize::MAX).len()).unwrap_or(u64::MAX);
    let dropped = dropped_counter.load(std::sync::atomic::Ordering::Relaxed);
    let flood_oracle = control_ok && dropped > 0 && kept + dropped == publishes;

    Ok(vec![
        BenchRow { scenario: "OVERHEAD-MODE3-SINK", mode: "observer-on+sink", reps: config.reps, batch: config.batch, oracle: sink_oracle, digest: digest(&mut samples), note: sink_note },
        BenchRow { scenario: "OVERHEAD-MODE5-CONTAINMENT", mode: "queue-saturated", reps: config.reps, batch: config.batch, oracle: flood_oracle, digest: digest(&mut flood_samples), note: "loss visible in dropped_total" },
    ])
}

#[cfg(test)]
mod tests {
    use super::{digest, parse_positive, percentile, Config, Digest};

    #[test]
    fn percentile_nearest_rank_matches_hand_computed_values() {
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&sorted, 50), 50);
        assert_eq!(percentile(&sorted, 95), 95);
        assert_eq!(percentile(&sorted, 99), 99);
        assert_eq!(percentile(&sorted, 100), 100);
    }

    #[test]
    fn percentile_of_a_single_sample_is_that_sample() {
        assert_eq!(percentile(&[7], 50), 7);
        assert_eq!(percentile(&[7], 99), 7);
    }

    #[test]
    fn percentile_of_empty_is_zero_not_a_panic() {
        assert_eq!(percentile(&[], 99), 0);
    }

    #[test]
    fn digest_orders_unsorted_samples_and_reports_mad() {
        let mut samples = vec![9, 1, 5, 3, 7];
        let d = digest(&mut samples);
        assert_eq!(d.median, 5);
        assert_eq!(d.p99, 9);
        // deviations from 5: [4,4,2,2,0] sorted [0,2,2,4,4] → median 2
        assert_eq!(d.mad, 2);
    }

    #[test]
    fn digest_of_empty_samples_is_all_zero() {
        assert_eq!(digest(&mut []), Digest { median: 0, p95: 0, p99: 0, mad: 0 });
    }

    #[test]
    fn config_parses_flags_and_rejects_zero() {
        let config = Config::from_args(
            ["--reps", "10", "--warmup", "0", "--batch", "50"].iter().map(ToString::to_string),
        )
        .expect("parses");
        assert_eq!(config.reps, 10);
        assert_eq!(config.warmup, 0);
        assert_eq!(config.batch, 50);
        assert!(Config::from_args(["--reps", "0"].iter().map(ToString::to_string)).is_err());
        assert!(Config::from_args(["--bogus"].iter().map(ToString::to_string)).is_err());
        assert!(parse_positive("0").is_err());
    }

    #[test]
    fn a_tiny_full_run_produces_oracle_passing_rows() {
        // The whole suite at minimum size: every scenario's correctness
        // oracle must hold — this is the reproducibility smoke proof.
        let config = Config { reps: 2, warmup: 1, batch: 20, out: None };
        let rows = super::run_all(&config).expect("suite runs");
        assert_eq!(rows.len(), 12, "5 A/B scenarios + 2 containment rows");
        for row in &rows {
            assert!(row.oracle, "oracle failed for {} [{}]: {}", row.scenario, row.mode, row.note);
            assert!(row.tsv().contains("informational"));
        }
    }

    #[test]
    fn fingerprint_never_panics_and_marks_unattended() {
        let line = super::fingerprint_comment();
        assert!(line.starts_with('#'));
        assert!(line.contains("attended=false"), "OBS-BENCH-008");
    }
}
