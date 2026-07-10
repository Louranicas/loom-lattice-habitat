//! `render_budget` — hermetic perf-budget bench for the `ll-glass` render kit.
//!
//! T8.3 (`gates/gate-map.snapshot.toml`'s `GATE-LL-SEAL.live_criteria`: "glass render <50ms,
//! spine push <400ms, daemon RSS <100MB, MVP-loop overhead <1s excl. actuator; 30-min soak PASS,
//! zero breaker flaps on healthy substrate"). This bench owns the "glass render <50ms" half: it
//! times the real render-kit pipeline ([`ll_glass::renderkit::render_spine`],
//! [`ll_glass::renderkit::collapse`], [`ll_glass::renderkit::render_rows`]) — the exact three
//! calls every bay Glass module composes on top of
//! (`crates/ll-glass/src/modules/support.rs::build_frame`) — over the four canonical P1 fixture
//! corpora ([`ll_glass::fixtures::healthy`], [`ll_glass::fixtures::degraded`],
//! [`ll_glass::fixtures::stale`], [`ll_glass::fixtures::flood`]).
//!
//! # Why zero new dependencies (`harness = false`, no `criterion`)
//!
//! `just gate` runs `cargo-deny`; this bench needs nothing beyond `std::time::Instant` and
//! `std::hint::black_box`, so a plain `fn main()` (`[[bench]] harness = false` in
//! `Cargo.toml`) is strictly superior to adding `criterion` as a dev-dependency for a workspace
//! whose LL-GENESIS build law defaults to zero new deps. If a future fiber judges `criterion`
//! (statistical regression detection, HTML reports, outlier classification) genuinely worth its
//! weight, that is a disclosed, deliberate addition on top of this file — not what ships here.
//!
//! # Hermetic vs. live — read this before treating a number below as a verdict
//!
//! This bench proves *order-of-magnitude* compliance on whatever host happens to run
//! `cargo bench` — a loaded CI runner or a laptop mid-build is not the provisioned burn-in
//! substrate the LIVE 30-min soak (`scripts/soak.sh`) exercises. Accordingly this bench:
//!
//! - always PRINTS the honest median/p95 numbers it measured, never suppressing them;
//! - only EXITS non-zero (a real regression signal) when a corpus's p95 blows past
//!   [`LIVE_BUDGET_MS`] multiplied by [`HERMETIC_HEADROOM_MULTIPLIER`] — a wide tripwire that
//!   catches "something is badly wrong" (an accidental O(n^2), an infinite retry loop) without
//!   ever flaking on ordinary host load;
//! - never asserts the exact live `<50ms` budget as a hermetic pass/fail line — that assertion
//!   is `scripts/soak.sh`'s job, run against a real, provisioned substrate.
//!
//! `cargo test -p ll-glass` (the gate-stage test lane) carries its own, independent, even more
//! generously-headroomed budget assertions in `tests/perf_budget.rs` — this bench is the
//! statistically-reported companion a human runs with `cargo bench`, not a gate-blocking check
//! itself (`just gate` does not invoke `cargo bench`).

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use ll_glass::fixtures::{degraded, flood, healthy, stale, FixtureError, GlassFixture};
use ll_glass::renderkit::{collapse, render_rows, render_spine, RenderError};

/// Warm-up passes run (and discarded) before every corpus's measured loop, letting allocator
/// caches and branch predictors settle before timing starts.
const WARMUP_ITERS: usize = 200;

/// Measured passes per corpus. The whole render-kit pipeline is pure, allocation-light
/// computation with no IO and no clock reads (`ll_glass`'s own crate-level boundary law: "no
/// IO, no PTY, no HTTP, no clock"), so even a few thousand iterations complete in a small
/// fraction of a second — large enough for a stable p95 to emerge on a loaded host without
/// making `cargo bench` itself slow.
const MEASURED_ITERS: usize = 5_000;

/// The LIVE `GATE-LL-SEAL` budget this bench honors in spirit
/// (`gates/gate-map.snapshot.toml`'s `live_criteria`: "glass render <50ms"). The exact number is
/// only ever asserted against a real, provisioned substrate by the live 30-min soak
/// (`scripts/soak.sh`) — see this file's own module docs for why this hermetic bench does not
/// assert it directly.
const LIVE_BUDGET_MS: f64 = 50.0;

/// Headroom multiplier applied to [`LIVE_BUDGET_MS`] before this hermetic bench treats a
/// measurement as a real regression rather than ordinary host noise. A shared CI runner or a
/// laptop mid-rebuild can easily run one to two orders of magnitude slower than the provisioned
/// burn-in substrate the live soak measures against; 20x keeps this tripwire meaningful (it still
/// catches an accidental O(n^2) or a runaway retry loop) without ever flaking on host load alone.
const HERMETIC_HEADROOM_MULTIPLIER: f64 = 20.0;

/// One measured corpus's timing summary, in microseconds.
struct Sample {
    /// The fixture corpus name (`"healthy"`, `"degraded"`, `"stale"`, or `"flood"`).
    label: &'static str,
    /// Median (p50) wall-clock time for one full render-kit pass, in microseconds.
    median_us: f64,
    /// 95th-percentile wall-clock time for one full render-kit pass, in microseconds.
    p95_us: f64,
}

/// Errors this bench's own measurement loop can surface — always a defect in the render kit or
/// its fixtures (a fixture that fails to build, or a fixture whose alarms/rows the render kit
/// itself refuses), never a perf-budget breach (that is reported separately, on `stdout`/via the
/// process exit code, not as an `Err`).
enum BenchError {
    /// A P1 fixture corpus failed to build.
    Fixture {
        /// The corpus name that failed.
        label: &'static str,
        /// The underlying fixture-construction error.
        source: FixtureError,
    },
    /// The render kit itself refused a fixture's alarms or rows.
    Render {
        /// The corpus name that failed.
        label: &'static str,
        /// The underlying render-kit error.
        source: RenderError,
    },
}

impl std::fmt::Display for BenchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BenchError::Fixture { label, source } => {
                write!(f, "fixture '{label}' failed to build: {source}")
            }
            BenchError::Render { label, source } => {
                write!(f, "corpus '{label}' failed to render: {source}")
            }
        }
    }
}

/// Runs one full render-kit pass over `fixture`: spine render, alarm-budget collapse, and
/// actionable-row rendering — the same three calls every bay Glass module composes
/// (`crates/ll-glass/src/modules/support.rs::build_frame`). `black_box` on every intermediate
/// result stops the optimizer from proving the whole pass dead and eliding it.
fn render_once(fixture: &GlassFixture) -> Result<(), RenderError> {
    let spine_frame = render_spine(&fixture.spine);
    black_box(&spine_frame);
    let alarm_result = collapse(&fixture.contract, &fixture.alarms)?;
    black_box(&alarm_result);
    let rows = render_rows(&fixture.rows)?;
    black_box(&rows);
    Ok(())
}

/// Returns the `p`-th percentile (`0.0..=1.0`) of an already-sorted slice via nearest-rank
/// interpolation. Returns `0.0` for an empty slice (never reached in practice — the caller always
/// passes [`MEASURED_ITERS`] samples, a compile-time constant greater than zero — but this keeps
/// the function total rather than indexing out of bounds).
fn percentile(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let last = sorted_us.len() - 1;
    #[allow(clippy::cast_precision_loss)]
    let raw_rank = p * last as f64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let rank = (raw_rank.round() as usize).min(last);
    sorted_us[rank]
}

/// Runs [`WARMUP_ITERS`] discarded passes followed by [`MEASURED_ITERS`] timed passes of
/// [`render_once`] over `fixture`, returning the median/p95 summary.
fn measure(label: &'static str, fixture: &GlassFixture) -> Result<Sample, BenchError> {
    for _ in 0..WARMUP_ITERS {
        render_once(fixture).map_err(|source| BenchError::Render { label, source })?;
    }
    let mut samples_us = Vec::with_capacity(MEASURED_ITERS);
    for _ in 0..MEASURED_ITERS {
        let start = Instant::now();
        render_once(fixture).map_err(|source| BenchError::Render { label, source })?;
        samples_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    samples_us.sort_by(f64::total_cmp);
    Ok(Sample {
        label,
        median_us: percentile(&samples_us, 0.50),
        p95_us: percentile(&samples_us, 0.95),
    })
}

/// Builds the four canonical P1 fixture corpora, then times [`render_once`] over each via
/// [`measure`]. Returns an error the moment any corpus fails to build or render — a defect this
/// bench surfaces loudly rather than silently skipping.
fn measure_all_corpora() -> Result<Vec<Sample>, BenchError> {
    let corpora: [(&str, Result<GlassFixture, FixtureError>); 4] =
        [("healthy", healthy()), ("degraded", degraded()), ("stale", stale()), ("flood", flood())];
    let mut samples = Vec::with_capacity(corpora.len());
    for (label, fixture_result) in corpora {
        let fixture = fixture_result.map_err(|source| BenchError::Fixture { label, source })?;
        samples.push(measure(label, &fixture)?);
    }
    Ok(samples)
}

fn main() -> ExitCode {
    let samples = match measure_all_corpora() {
        Ok(samples) => samples,
        Err(err) => {
            eprintln!("[bench] render_budget FAIL: {err}");
            return ExitCode::from(2);
        }
    };

    let hermetic_budget_ms = LIVE_BUDGET_MS * HERMETIC_HEADROOM_MULTIPLIER;
    let mut breached = false;
    for sample in &samples {
        let label = sample.label;
        let median_ms = sample.median_us / 1_000.0;
        let p95_ms = sample.p95_us / 1_000.0;
        println!(
            "[bench] ll-glass render · {label:<8} median={median_ms:.4}ms p95={p95_ms:.4}ms (n={MEASURED_ITERS}, live_budget={LIVE_BUDGET_MS}ms)"
        );
        if p95_ms > hermetic_budget_ms {
            breached = true;
            eprintln!(
                "[bench] render_budget BREACH: corpus '{label}' p95={p95_ms:.4}ms exceeds the hermetic tripwire {hermetic_budget_ms:.1}ms ({HERMETIC_HEADROOM_MULTIPLIER}x the live GATE-LL-SEAL budget {LIVE_BUDGET_MS}ms) — this does NOT mean the live budget is breached, only that this host is far enough outside normal noise to be worth a human look"
            );
        }
    }

    if breached {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
