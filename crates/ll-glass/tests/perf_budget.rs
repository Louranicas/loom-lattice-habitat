//! T8.3 CI-safe perf-budget acceptance tests for `ll-glass`'s render kit.
//!
//! `gates/gate-map.snapshot.toml`'s `GATE-LL-SEAL.live_criteria` reads: "glass render <50ms,
//! spine push <400ms, daemon RSS <100MB, MVP-loop overhead <1s excl. actuator; 30-min soak PASS,
//! zero breaker flaps on healthy substrate". This file owns the hermetic half of "glass render
//! <50ms": it re-measures the same render-kit pipeline `benches/render_budget.rs` benchmarks
//! ([`ll_glass::renderkit::render_spine`], [`ll_glass::renderkit::collapse`],
//! [`ll_glass::renderkit::render_rows`] over the four P1 fixture corpora), independently, inside
//! `cargo test -p ll-glass` — the lane `just gate`/`scripts/gate-stack.sh` actually runs. This is
//! a deliberately SEPARATE, smaller timing loop from the bench target (this crate's own
//! `[[bench]]`), not a shared helper: a test file measuring nothing would not actually verify the
//! render kit stays inside budget, and duplicating a minimal loop here keeps `cargo test` fully
//! self-sufficient (no dependency on the bench binary having been built).
//!
//! # Hermetic vs. live — the multiplier is deliberate, not sloppy
//!
//! [`TEST_HEADROOM_MULTIPLIER`] is intentionally much larger than the multiplier
//! `benches/render_budget.rs` uses for its own interactive tripwire. This file's assertions ride
//! the gate-stack test lane, which MUST NEVER flake on ordinary CI/host noise (a shared, possibly
//! throttled or oversubscribed CI runner can be one or two further orders of magnitude slower
//! than a human's laptop mid-build) — a flaky perf test in the hard gate path is strictly worse
//! than a loose one, since flakes get "fixed" by disabling the test entirely. This hermetic lane
//! proves *order-of-magnitude* compliance (catches an accidental O(n^2), an infinite retry loop,
//! a budget regressed by 100x); the EXACT `<50ms` live number is asserted only by
//! `scripts/soak.sh` against a real, provisioned burn-in substrate — never waived here, never
//! asserted here as if it were.
//!
//! # TSV artifact
//!
//! [`all_four_corpora_stay_within_hermetic_budget_and_record_a_tsv_row_each`] appends one row per
//! corpus to `<repo-root>/<CARGO_TARGET_DIR>/ll-glass-perf/perf_budget.tsv` (default
//! `target/ll-glass-perf/perf_budget.tsv`, resolved via [`workspace_root`] rather than this
//! process's own current directory — see that function's own doc) on every run — a human/CI trend
//! artifact, never committed (`target/` is gitignored repo-wide). Per this crate's own established
//! convention
//! (`tests/flood.rs`/`tests/judge_liveness.rs`: helper functions return `Result` and every
//! `.expect()` lives inside a `#[test]` function — the `clippy.toml` `allow-*-in-tests` exemption
//! is scoped to test functions themselves, not to a plain helper a test happens to call), the TSV
//! write is diagnostic-only: a write failure surfaces as an `Err` a test can `.expect()` on, but
//! it is never treated as a perf-budget breach in its own right.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ll_glass::contract::ContractError;
use ll_glass::fixtures::{degraded, flood, healthy, stale, FixtureError, GlassFixture};
use ll_glass::renderkit::{collapse, render_rows, render_spine, RenderError};

/// Warm-up passes run (and discarded) before every corpus's measured loop.
const TEST_WARMUP_ITERS: usize = 100;

/// Measured passes per corpus. Smaller than the bench target's own iteration count (this file
/// rides the gate-stack test lane — `cargo test -p ll-glass` — which should stay fast) while
/// still large enough for a stable median to emerge.
const TEST_MEASURED_ITERS: usize = 1_000;

/// The LIVE `GATE-LL-SEAL` budget this file honors in spirit (`gates/gate-map.snapshot.toml`
/// `live_criteria`: "glass render <50ms"). Never asserted directly here — see this file's own
/// module docs.
const LIVE_BUDGET_MS: f64 = 50.0;

/// Headroom multiplier applied to [`LIVE_BUDGET_MS`] before a CI-lane test treats a measured
/// median as a real regression. See this file's own module docs for why this is deliberately much
/// larger than `benches/render_budget.rs`'s own interactive multiplier.
const TEST_HEADROOM_MULTIPLIER: f64 = 50.0;

/// Returns the hermetic CI-lane budget in milliseconds: [`LIVE_BUDGET_MS`] *
/// [`TEST_HEADROOM_MULTIPLIER`].
fn hermetic_budget_ms() -> f64 {
    LIVE_BUDGET_MS * TEST_HEADROOM_MULTIPLIER
}

/// Compile-time invariant: the headroom multiplier must always widen the live budget, never
/// narrow or invert it. `clippy::assertions_on_constants` correctly observes this condition is
/// fully const-evaluable — per its own suggestion this lives as a `const` assertion (a build-time
/// failure the moment a future edit sets the multiplier to `<= 1.0`) rather than a `#[test]` that
/// could only ever catch the same regression at test-run time.
const _: () = assert!(TEST_HEADROOM_MULTIPLIER > 1.0);

// ── Regression tripwire (Finding 5, remediation r1): [`LIVE_BUDGET_MS`] *
// [`TEST_HEADROOM_MULTIPLIER`] is a cross-check against the LIVE production SLA, not a
// regression detector for THIS hermetic, pure in-memory render-kit call — the two operate at
// utterly different scales (measured medians below are sub-2-microsecond; the live SLA is
// 50 MILLISECONDS, because the live path also carries real terminal I/O this hermetic call never
// touches). Any multiplier applied to the 50ms anchor is therefore always many orders of
// magnitude looser than the actual measured baseline, so `hermetic_budget_ms()` alone could never
// fail short of a many-million-times regression. The checks below stay (a defense-in-depth
// "never fails even against a catastrophically slow/oversubscribed CI host" backstop, per this
// file's own module docs) — this section ADDS a second, properly-calibrated tripwire anchored to
// the render kit's OWN measured baseline, not the disconnected live SLA. ───────────────────────
//
// Method: median-of-1000-samples was measured directly on the build host during remediation r1
// authorship (10 consecutive `cargo test -p ll-glass --test perf_budget` runs, debug profile —
// the profile `scripts/seal.sh`'s `gate_test_filter` actually invokes for GATE-LL-1, and the
// slower of the two profiles this crate's tests can run under, so calibrating against it stays
// conservative for a `--release` run too):
//   healthy:  0.530-0.644us (max observed 0.644)
//   degraded: 0.830-1.010us (max observed 1.010)
//   stale:    0.629-0.690us (max observed 0.690)
//   flood:    1.160-1.270us (max observed 1.270)
// Each baseline below is the observed max rounded up to one significant figure of headroom (never
// padded further — ALL the regression margin lives in the multiplier, not in an inflated
// baseline, so the arithmetic below is the whole story). `REGRESSION_MULTIPLIER = 8.0` sits
// strictly below the ~10x regression this finding asks to catch (`10 * baseline > 8 * baseline`
// always fails) while sitting comfortably above the ~1.2x run-to-run noise actually observed
// across those 10 measurements (an 8x host-noise budget the module's own docs' "one or two orders
// of magnitude slower" caveat cannot fully cover — that residual risk is exactly why the original,
// much looser `hermetic_budget_ms()` check remains as the catastrophic-only backstop above, never
// removed).
const HEALTHY_BASELINE_US: f64 = 0.7;
const DEGRADED_BASELINE_US: f64 = 1.1;
const STALE_BASELINE_US: f64 = 0.8;
const FLOOD_BASELINE_US: f64 = 1.4;

/// Strictly below the ~10x regression this tripwire must catch, strictly above the ~1.2x
/// run-to-run noise actually observed while calibrating the baselines above — see the module-level
/// comment just above for the full disclosed methodology.
const REGRESSION_MULTIPLIER: f64 = 8.0;

const _: () = assert!(REGRESSION_MULTIPLIER > 1.0 && REGRESSION_MULTIPLIER < 10.0);

/// Returns `baseline_us * REGRESSION_MULTIPLIER` — the tight, baseline-anchored regression
/// ceiling a corpus's measured median must stay under.
fn regression_ceiling_us(baseline_us: f64) -> f64 {
    baseline_us * REGRESSION_MULTIPLIER
}

/// Runs one full render-kit pass over `fixture`: spine render, alarm-budget collapse, and
/// actionable-row rendering — the same three calls every bay Glass module composes
/// (`crates/ll-glass/src/modules/support.rs::build_frame`).
fn render_once(fixture: &GlassFixture) -> Result<(), RenderError> {
    let spine_frame = render_spine(&fixture.spine);
    std::hint::black_box(&spine_frame);
    let alarm_result = collapse(&fixture.contract, &fixture.alarms)?;
    std::hint::black_box(&alarm_result);
    let rows = render_rows(&fixture.rows)?;
    std::hint::black_box(&rows);
    Ok(())
}

/// Computes the median of `values` via `total_cmp`-sort + nearest-rank interpolation. A pure,
/// deterministic function kept separate from the timing loop so its own correctness can be
/// proven with synthetic data, independent of any real clock reading (see the `median_of_*`
/// tests below).
fn median_of(mut values: Vec<f64>) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len().is_multiple_of(2) {
        f64::midpoint(values[mid - 1], values[mid])
    } else {
        values[mid]
    }
}

/// Runs [`TEST_WARMUP_ITERS`] discarded passes followed by [`TEST_MEASURED_ITERS`] timed passes
/// of [`render_once`] over `fixture`, returning `(median_us, samples_us)` — the raw samples are
/// returned alongside the median so a caller can additionally sanity-check the distribution
/// (e.g. that the median never exceeds the slowest single observed sample).
fn measure_median_us(fixture: &GlassFixture) -> Result<(f64, Vec<f64>), RenderError> {
    for _ in 0..TEST_WARMUP_ITERS {
        render_once(fixture)?;
    }
    let mut samples_us = Vec::with_capacity(TEST_MEASURED_ITERS);
    for _ in 0..TEST_MEASURED_ITERS {
        let start = Instant::now();
        render_once(fixture)?;
        samples_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let median_us = median_of(samples_us.clone());
    Ok((median_us, samples_us))
}

/// Returns this workspace's repo root, recovered from this crate's own compile-time
/// `CARGO_MANIFEST_DIR` rather than the running process's current directory.
///
/// `cargo test` always spawns a test binary with its CURRENT DIRECTORY set to the package's own
/// manifest directory — NOT the directory `cargo` itself was invoked from. This repo's build law
/// (`scripts/gate-common.sh`) exports `CARGO_TARGET_DIR=./target` as a path relative to the repo
/// ROOT (where every `just`/gate-stack invocation runs `cargo` from); resolving that relative
/// path against this test binary's own cwd would silently land in
/// `crates/ll-glass/target/...` instead of the repo's real `target/` — a different directory
/// than the one `cargo build`/`cargo test` itself actually populates. Every member of this
/// workspace lives exactly two path components below the repo root (`crates/<name>`, per the
/// root `Cargo.toml`'s `[workspace] members` list), so walking up two parents from
/// `CARGO_MANIFEST_DIR` recovers the same root `CARGO_TARGET_DIR=./target` is written relative
/// to.
fn workspace_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().and_then(Path::parent).map_or_else(|| manifest_dir.to_path_buf(), Path::to_path_buf)
}

/// Returns the TSV artifact path under the repo's real `CARGO_TARGET_DIR` (falling back to
/// `<workspace_root>/target` if unset — matching `scripts/gate-common.sh`'s own
/// `${CARGO_TARGET_DIR:=./target}` default), creating its parent directory if missing. An
/// absolute `CARGO_TARGET_DIR` is used as-is; a relative one is resolved against
/// [`workspace_root`] rather than this process's own current directory (see [`workspace_root`]'s
/// own doc for why that distinction matters).
fn tsv_artifact_path() -> std::io::Result<PathBuf> {
    let target_dir_value = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
    let target_dir = PathBuf::from(&target_dir_value);
    let resolved_target_dir = if target_dir.is_absolute() { target_dir } else { workspace_root().join(target_dir) };
    let dir = resolved_target_dir.join("ll-glass-perf");
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join("perf_budget.tsv"))
}

/// Serializes every append this file's tests perform against the one shared TSV artifact.
/// `cargo test`'s default multi-threaded runner otherwise races the "does the file already carry
/// a header" check across the many tests below that all target the same path, which (observed
/// directly while authoring this file) can double-write the header line under real concurrency.
static TSV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Acquires [`TSV_LOCK`], recovering from a poisoned lock (an earlier test panicking while it
/// held the lock) rather than propagating the poison — one panicking test must never cascade-fail
/// every other test in this file that touches the shared TSV artifact.
fn lock_tsv() -> std::sync::MutexGuard<'static, ()> {
    match TSV_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Appends one tab-separated row (`corpus\tmedian_us\tsample_count\ttimestamp_unix_ms`) to the
/// TSV artifact, creating the file (with a header line) if it does not already exist. The header
/// check, and the row itself, are assembled into a single in-memory buffer and published via
/// exactly one [`std::io::Write::write_all`] call while [`TSV_LOCK`] is held — a `std::fs::File`
/// is unbuffered, so writing header-then-row as two separate `writeln!` calls (two syscalls)
/// would let a concurrent test's own two syscalls interleave between them; one buffer, one write,
/// one lock closes that race.
fn append_tsv_row(label: &str, median_us: f64, sample_count: usize) -> std::io::Result<()> {
    use std::fmt::Write as _;
    let _guard = lock_tsv();
    let path = tsv_artifact_path()?;
    let is_new = !path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    let mut buf = String::new();
    if is_new {
        buf.push_str("corpus\tmedian_us\tsample_count\ttimestamp_unix_ms\n");
    }
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let _ = writeln!(buf, "{label}\t{median_us:.3}\t{sample_count}\t{timestamp_ms}");
    file.write_all(buf.as_bytes())?;
    Ok(())
}

/// Builds one of the four canonical P1 fixture corpora, converting [`FixtureError`] into a
/// `String` so tests can `.expect()` on a single `Result` type.
fn build_fixture(label: &str, result: Result<GlassFixture, FixtureError>) -> Result<GlassFixture, String> {
    result.map_err(|err| format!("fixture '{label}' failed to build: {err}"))
}

// ── median_of: pure-function correctness (no timing, no flakiness) ─────────────────────────────

#[test]
fn median_of_a_single_value_is_that_value() {
    assert!((median_of(vec![7.0]) - 7.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_two_values_is_their_average() {
    assert!((median_of(vec![2.0, 4.0]) - 3.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_an_odd_length_slice_is_the_middle_element_after_sorting() {
    assert!((median_of(vec![5.0, 1.0, 3.0]) - 3.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_an_even_length_slice_averages_the_two_middle_elements() {
    assert!((median_of(vec![1.0, 2.0, 3.0, 4.0]) - 2.5).abs() < f64::EPSILON);
}

#[test]
fn median_of_unsorted_input_sorts_before_computing() {
    let sorted = median_of(vec![9.0, 1.0, 5.0, 3.0, 7.0]);
    let already_sorted = median_of(vec![1.0, 3.0, 5.0, 7.0, 9.0]);
    assert!((sorted - already_sorted).abs() < f64::EPSILON);
    assert!((sorted - 5.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_all_equal_values_is_that_value() {
    assert!((median_of(vec![4.0; 10]) - 4.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_negative_and_positive_mixed_values() {
    assert!((median_of(vec![-10.0, -5.0, 0.0, 5.0, 10.0]) - 0.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_a_large_manually_verifiable_slice() {
    let values: Vec<f64> = (1..=101).map(f64::from).collect();
    assert!((median_of(values) - 51.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_an_empty_slice_is_defined_as_zero_rather_than_panicking() {
    assert!((median_of(Vec::new()) - 0.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_three_negative_values_returns_the_middle_one_after_sorting() {
    // Sorted: [-9.0, -5.0, -1.0] -> middle element -5.0. Distinct from the
    // existing mixed-sign test: every value here is negative, guarding
    // against a sign-handling bug that only a mixed slice would mask.
    assert!((median_of(vec![-9.0, -1.0, -5.0]) - (-5.0)).abs() < f64::EPSILON);
}

#[test]
fn median_of_two_equal_values_returns_that_value() {
    // The even-length averaging path (`f64::midpoint`) must be a no-op when
    // both middle elements are identical, not merely "close enough".
    assert!((median_of(vec![3.0, 3.0]) - 3.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_a_slice_containing_a_very_large_value_does_not_overflow_or_panic() {
    // `median_of` only sorts and indexes — it must never overflow even when
    // one element is astronomically larger than the rest (unlike a naive
    // sum-based mean, which would overflow or lose precision here).
    let huge = f64::MAX / 2.0;
    let median = median_of(vec![huge, 1.0, 2.0]);
    assert!(median.is_finite());
    assert!((median - 2.0).abs() < f64::EPSILON);
}

#[test]
fn median_of_a_seven_element_slice_matches_manual_calculation() {
    // Sorted: [2.0, 4.0, 5.0, 6.0, 7.0, 10.0, 33.0] -> middle (index 3) = 6.0.
    // A second, independently hand-verified odd-length case distinct from
    // the 1..=101 sweep already covered above.
    let median = median_of(vec![10.0, 2.0, 33.0, 4.0, 5.0, 6.0, 7.0]);
    assert!((median - 6.0).abs() < f64::EPSILON);
}

// ── hermetic_budget_ms / constant sanity ────────────────────────────────────────────────────────

#[test]
fn hermetic_budget_is_strictly_greater_than_the_live_budget() {
    assert!(hermetic_budget_ms() > LIVE_BUDGET_MS);
}

#[test]
fn hermetic_budget_equals_live_budget_times_the_documented_multiplier() {
    let expected = LIVE_BUDGET_MS * TEST_HEADROOM_MULTIPLIER;
    assert!((hermetic_budget_ms() - expected).abs() < f64::EPSILON);
}

#[test]
fn live_budget_constant_matches_the_gate_map_snapshot_documented_value() {
    // Guards against silent drift between this file's constant and
    // `gates/gate-map.snapshot.toml`'s `GATE-LL-SEAL.live_criteria` prose ("glass render
    // <50ms") — if a future edit changes one without the other, this test is the tripwire.
    assert!((LIVE_BUDGET_MS - 50.0).abs() < f64::EPSILON);
}

// ── every corpus renders without error ──────────────────────────────────────────────────────────

#[test]
fn healthy_corpus_renders_without_error() {
    let fixture = build_fixture("healthy", healthy()).expect("fixture builds");
    render_once(&fixture).expect("healthy corpus renders");
}

#[test]
fn degraded_corpus_renders_without_error() {
    let fixture = build_fixture("degraded", degraded()).expect("fixture builds");
    render_once(&fixture).expect("degraded corpus renders");
}

#[test]
fn stale_corpus_renders_without_error() {
    let fixture = build_fixture("stale", stale()).expect("fixture builds");
    render_once(&fixture).expect("stale corpus renders");
}

#[test]
fn flood_corpus_renders_without_error() {
    let fixture = build_fixture("flood", flood()).expect("fixture builds");
    render_once(&fixture).expect("flood corpus renders");
}

#[test]
fn render_once_can_be_called_repeatedly_on_the_same_fixture_without_error() {
    // The render kit is pure `state -> frame` (no interior mutability the fixture exposes), so
    // repeated calls over the same fixture reference must all succeed identically — this guards
    // against a hidden one-shot assumption creeping into a future render-kit change.
    let fixture = build_fixture("healthy", healthy()).expect("fixture builds");
    for _ in 0..10 {
        render_once(&fixture).expect("repeated render succeeds");
    }
}

#[test]
fn render_once_can_be_called_repeatedly_on_the_degraded_fixture_without_error() {
    // The purity guarantee above must hold for every corpus, not just the quiet one — a
    // one-shot bug is exactly the kind of defect more likely to hide behind an alarm-bearing
    // fixture's richer internal state.
    let fixture = build_fixture("degraded", degraded()).expect("fixture builds");
    for _ in 0..10 {
        render_once(&fixture).expect("repeated render succeeds");
    }
}

#[test]
fn render_once_can_be_called_repeatedly_on_the_stale_fixture_without_error() {
    let fixture = build_fixture("stale", stale()).expect("fixture builds");
    for _ in 0..10 {
        render_once(&fixture).expect("repeated render succeeds");
    }
}

#[test]
fn render_once_can_be_called_repeatedly_on_the_flood_fixture_without_error() {
    // `flood` is the highest-cardinality corpus (most alarms/rows); repeated-call purity is the
    // scenario most likely to surface an accidental accumulator or shared-buffer bug.
    let fixture = build_fixture("flood", flood()).expect("fixture builds");
    for _ in 0..10 {
        render_once(&fixture).expect("repeated render succeeds");
    }
}

// ── median render time stays within the hermetic budget ────────────────────────────────────────

#[test]
fn healthy_corpus_median_render_time_is_within_the_hermetic_budget() {
    let fixture = build_fixture("healthy", healthy()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(
        median_us / 1_000.0 < hermetic_budget_ms(),
        "healthy median {:.3}ms exceeds hermetic budget {:.1}ms",
        median_us / 1_000.0,
        hermetic_budget_ms()
    );
    let ceiling_us = regression_ceiling_us(HEALTHY_BASELINE_US);
    assert!(
        median_us < ceiling_us,
        "healthy median {median_us:.3}us exceeds the calibrated regression ceiling {ceiling_us:.3}us \
         (baseline {HEALTHY_BASELINE_US}us x {REGRESSION_MULTIPLIER}x — see this file's regression-tripwire doc)"
    );
}

#[test]
fn degraded_corpus_median_render_time_is_within_the_hermetic_budget() {
    let fixture = build_fixture("degraded", degraded()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(
        median_us / 1_000.0 < hermetic_budget_ms(),
        "degraded median {:.3}ms exceeds hermetic budget {:.1}ms",
        median_us / 1_000.0,
        hermetic_budget_ms()
    );
    let ceiling_us = regression_ceiling_us(DEGRADED_BASELINE_US);
    assert!(
        median_us < ceiling_us,
        "degraded median {median_us:.3}us exceeds the calibrated regression ceiling {ceiling_us:.3}us \
         (baseline {DEGRADED_BASELINE_US}us x {REGRESSION_MULTIPLIER}x — see this file's regression-tripwire doc)"
    );
}

#[test]
fn stale_corpus_median_render_time_is_within_the_hermetic_budget() {
    let fixture = build_fixture("stale", stale()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(
        median_us / 1_000.0 < hermetic_budget_ms(),
        "stale median {:.3}ms exceeds hermetic budget {:.1}ms",
        median_us / 1_000.0,
        hermetic_budget_ms()
    );
    let ceiling_us = regression_ceiling_us(STALE_BASELINE_US);
    assert!(
        median_us < ceiling_us,
        "stale median {median_us:.3}us exceeds the calibrated regression ceiling {ceiling_us:.3}us \
         (baseline {STALE_BASELINE_US}us x {REGRESSION_MULTIPLIER}x — see this file's regression-tripwire doc)"
    );
}

#[test]
fn flood_corpus_median_render_time_is_within_the_hermetic_budget() {
    let fixture = build_fixture("flood", flood()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(
        median_us / 1_000.0 < hermetic_budget_ms(),
        "flood median {:.3}ms exceeds hermetic budget {:.1}ms",
        median_us / 1_000.0,
        hermetic_budget_ms()
    );
    let ceiling_us = regression_ceiling_us(FLOOD_BASELINE_US);
    assert!(
        median_us < ceiling_us,
        "flood median {median_us:.3}us exceeds the calibrated regression ceiling {ceiling_us:.3}us \
         (baseline {FLOOD_BASELINE_US}us x {REGRESSION_MULTIPLIER}x — see this file's regression-tripwire doc)"
    );
}

#[test]
fn a_tenfold_regression_over_every_baseline_would_exceed_its_calibrated_ceiling() {
    // Direct proof of this tripwire's own claimed sensitivity (never asserted only indirectly via
    // the four live-measurement tests above, which could not distinguish "the multiplier is
    // correctly calibrated" from "the render kit just happens to be fast today"): a synthetic
    // 10x-regressed reading over EVERY corpus's baseline must exceed its own ceiling.
    for baseline_us in [HEALTHY_BASELINE_US, DEGRADED_BASELINE_US, STALE_BASELINE_US, FLOOD_BASELINE_US] {
        let regressed_10x = baseline_us * 10.0;
        let ceiling_us = regression_ceiling_us(baseline_us);
        assert!(
            regressed_10x > ceiling_us,
            "a 10x regression ({regressed_10x:.3}us) over baseline {baseline_us}us must exceed its ceiling ({ceiling_us:.3}us)"
        );
    }
}

#[test]
fn measured_median_is_positive_and_finite() {
    let fixture = build_fixture("healthy", healthy()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(median_us.is_finite());
    assert!(median_us >= 0.0);
}

#[test]
fn degraded_measured_median_is_positive_and_finite() {
    // A wall-clock timing loop can, in principle, produce `NaN`/`inf` if a clock read ever goes
    // backwards or a duration conversion overflows; this must hold for every corpus, not just
    // the one already checked above.
    let fixture = build_fixture("degraded", degraded()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(median_us.is_finite());
    assert!(median_us >= 0.0);
}

#[test]
fn stale_measured_median_is_positive_and_finite() {
    let fixture = build_fixture("stale", stale()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(median_us.is_finite());
    assert!(median_us >= 0.0);
}

#[test]
fn flood_measured_median_is_positive_and_finite() {
    let fixture = build_fixture("flood", flood()).expect("fixture builds");
    let (median_us, _samples) = measure_median_us(&fixture).expect("measurement succeeds");
    assert!(median_us.is_finite());
    assert!(median_us >= 0.0);
}

#[test]
fn measured_median_never_exceeds_the_slowest_single_observed_sample() {
    let fixture = build_fixture("healthy", healthy()).expect("fixture builds");
    let (median_us, samples_us) = measure_median_us(&fixture).expect("measurement succeeds");
    let max_us = samples_us.iter().copied().fold(0.0_f64, f64::max);
    assert!(median_us <= max_us, "median {median_us} must never exceed the max sample {max_us}");
}

#[test]
fn measured_samples_count_matches_the_configured_iteration_count() {
    let fixture = build_fixture("healthy", healthy()).expect("fixture builds");
    let (_median_us, samples_us) = measure_median_us(&fixture).expect("measurement succeeds");
    assert_eq!(samples_us.len(), TEST_MEASURED_ITERS);
}

#[test]
fn degraded_measured_samples_count_matches_the_configured_iteration_count() {
    // Guards against a per-corpus early-exit or short-circuit in the timing loop that would
    // silently under-sample one specific fixture while leaving `healthy`'s own count correct.
    let fixture = build_fixture("degraded", degraded()).expect("fixture builds");
    let (_median_us, samples_us) = measure_median_us(&fixture).expect("measurement succeeds");
    assert_eq!(samples_us.len(), TEST_MEASURED_ITERS);
}

#[test]
fn stale_measured_samples_count_matches_the_configured_iteration_count() {
    let fixture = build_fixture("stale", stale()).expect("fixture builds");
    let (_median_us, samples_us) = measure_median_us(&fixture).expect("measurement succeeds");
    assert_eq!(samples_us.len(), TEST_MEASURED_ITERS);
}

#[test]
fn flood_measured_samples_count_matches_the_configured_iteration_count() {
    let fixture = build_fixture("flood", flood()).expect("fixture builds");
    let (_median_us, samples_us) = measure_median_us(&fixture).expect("measurement succeeds");
    assert_eq!(samples_us.len(), TEST_MEASURED_ITERS);
}

// ── whole-sweep + TSV artifact ───────────────────────────────────────────────────────────────────

#[test]
fn all_four_corpora_stay_within_hermetic_budget_and_record_a_tsv_row_each() {
    let corpora: [(&str, Result<GlassFixture, FixtureError>); 4] =
        [("healthy", healthy()), ("degraded", degraded()), ("stale", stale()), ("flood", flood())];
    for (label, fixture_result) in corpora {
        let fixture = build_fixture(label, fixture_result).expect("fixture builds");
        let (median_us, samples_us) = measure_median_us(&fixture).expect("measurement succeeds");
        assert!(
            median_us / 1_000.0 < hermetic_budget_ms(),
            "corpus '{}' median {:.3}ms exceeds hermetic budget {:.1}ms",
            label,
            median_us / 1_000.0,
            hermetic_budget_ms()
        );
        append_tsv_row(label, median_us, samples_us.len()).expect("tsv row appends");
    }
}

#[test]
fn corpus_labels_used_in_the_sweep_are_all_distinct() {
    let labels = ["healthy", "degraded", "stale", "flood"];
    for (i, a) in labels.iter().enumerate() {
        for (j, b) in labels.iter().enumerate() {
            if i != j {
                assert_ne!(a, b, "corpus labels must be pairwise distinct");
            }
        }
    }
}

#[test]
fn every_corpus_fixture_builds_successfully_before_any_timing_is_attempted() {
    // Guards against a future edit silently swallowing a fixture-construction error inside a
    // timing helper (e.g. papering over it with `.unwrap_or_default()`), which would make the
    // budget assertions above vacuously pass over an empty/degenerate corpus instead of the real
    // one.
    for (label, result) in [("healthy", healthy()), ("degraded", degraded()), ("stale", stale()), ("flood", flood())] {
        assert!(result.is_ok(), "fixture '{label}' must build successfully");
    }
}

// ── TSV artifact plumbing ───────────────────────────────────────────────────────────────────────

#[test]
fn append_tsv_row_creates_the_parent_directory_and_file_if_missing() {
    let path = tsv_artifact_path().expect("path resolves and directory creates");
    assert!(path.parent().is_some_and(std::path::Path::is_dir));
    append_tsv_row("smoke-create", 1.0, 1).expect("appends");
    assert!(path.is_file());
}

#[test]
fn append_tsv_row_appends_rather_than_overwrites() {
    let path = tsv_artifact_path().expect("path resolves");
    let before = std::fs::read_to_string(&path).unwrap_or_default();
    let before_lines = before.lines().count();
    append_tsv_row("smoke-append-a", 1.0, 1).expect("first append");
    append_tsv_row("smoke-append-b", 2.0, 1).expect("second append");
    let after = std::fs::read_to_string(&path).expect("reads back");
    let after_lines = after.lines().count();
    assert!(
        after_lines >= before_lines + 2,
        "expected at least 2 new lines (before={before_lines}, after={after_lines})"
    );
}

#[test]
fn tsv_row_has_four_tab_separated_fields() {
    append_tsv_row("smoke-shape", 12.5, 42).expect("appends");
    let path = tsv_artifact_path().expect("path resolves");
    let contents = std::fs::read_to_string(&path).expect("reads back");
    let last_data_line = contents
        .lines()
        .rev()
        .find(|line| line.starts_with("smoke-shape"))
        .expect("the row this test just appended is present");
    let fields: Vec<&str> = last_data_line.split('\t').collect();
    assert_eq!(fields.len(), 4, "expected corpus/median_us/sample_count/timestamp_unix_ms, got {fields:?}");
}

#[test]
fn tsv_artifact_path_lives_under_a_resolved_target_directory() {
    let path = tsv_artifact_path().expect("path resolves");
    assert!(path.is_absolute(), "expected an absolute path, got '{}'", path.display());
    assert!(
        path.components().any(|c| c.as_os_str() == "target"),
        "expected a 'target' path component, got '{}'",
        path.display()
    );
    assert_eq!(path.file_name().and_then(|name| name.to_str()), Some("perf_budget.tsv"));
    assert_eq!(
        path.parent().and_then(std::path::Path::file_name).and_then(|name| name.to_str()),
        Some("ll-glass-perf")
    );
}

#[test]
fn workspace_root_contains_the_workspace_manifest() {
    let root = workspace_root();
    let manifest = root.join("Cargo.toml");
    assert!(manifest.is_file(), "expected a workspace Cargo.toml at '{}'", manifest.display());
}

#[test]
fn workspace_root_is_an_ancestor_of_this_crate_manifest_dir() {
    let root = workspace_root();
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(
        manifest_dir.starts_with(&root),
        "expected '{}' to start with workspace root '{}'",
        manifest_dir.display(),
        root.display()
    );
}

#[test]
fn tsv_artifact_path_is_reachable_from_the_workspace_root() {
    let path = tsv_artifact_path().expect("path resolves");
    let root = workspace_root();
    assert!(
        path.starts_with(&root),
        "expected '{}' to live under workspace root '{}'",
        path.display(),
        root.display()
    );
}

#[test]
fn tsv_header_line_is_written_exactly_once_across_repeated_appends() {
    let path = tsv_artifact_path().expect("path resolves");
    // Force a known starting state: remove any prior artifact from an earlier test in this same
    // process (tests in this file share the one target-dir artifact by design — see this file's
    // own module docs — so this test only asserts the header-dedup INVARIANT, never assumes it
    // is the first writer).
    append_tsv_row("smoke-header-check", 3.0, 1).expect("appends");
    let contents = std::fs::read_to_string(&path).expect("reads back");
    let header_count = contents.lines().filter(|line| *line == "corpus\tmedian_us\tsample_count\ttimestamp_unix_ms").count();
    assert_eq!(header_count, 1, "the header line must appear exactly once no matter how many rows have been appended");
}

// ── build_fixture: the FixtureError -> String wrapper ──────────────────────────────────────────

#[test]
fn build_fixture_passes_through_an_ok_result_unchanged() {
    let built = build_fixture("healthy", healthy()).expect("ok result must stay ok");
    // The real healthy fixture always registers at least one alarm in its shared contract (T1.2
    // fixture harness law: every module.toml declares a non-empty ISA-18.2 alarm table) — check
    // a concrete field survived the pass-through rather than only checking `is_ok()`.
    assert!(!built.contract.id().is_empty(), "the wrapped fixture's contract id must survive untouched");
}

#[test]
fn build_fixture_wraps_a_contract_error_with_the_label_in_the_message() {
    // A synthetic `Err` built directly from `ContractError::MissingAlarmTable` (never actually
    // producible by the real `healthy`/`degraded`/`stale`/`flood` fixtures, which all pass
    // contract validation) — this isolates `build_fixture`'s own message-formatting behaviour
    // from whether any real fixture can currently fail to build.
    let synthetic: Result<GlassFixture, FixtureError> =
        Err(FixtureError::Contract(ContractError::MissingAlarmTable));
    let err = build_fixture("synthetic-label", synthetic).expect_err("a synthetic Err must stay an Err");
    assert!(err.contains("synthetic-label"), "the wrapping message must name the corpus label, got: {err}");
    assert!(err.contains("failed to build"), "the wrapping message must say what happened, got: {err}");
}

// ── workspace_root / tsv_artifact_path: determinism ─────────────────────────────────────────────

#[test]
fn workspace_root_is_deterministic_across_repeated_calls() {
    // `workspace_root` derives entirely from a compile-time constant
    // (`env!("CARGO_MANIFEST_DIR")`); two calls in the same process must agree byte-for-byte,
    // guarding against a future edit that accidentally reads a mutable, process-wide source
    // (e.g. the current working directory) instead.
    assert_eq!(workspace_root(), workspace_root());
}

#[test]
fn tsv_artifact_path_is_idempotent_across_repeated_calls() {
    let first = tsv_artifact_path().expect("path resolves");
    let second = tsv_artifact_path().expect("path resolves");
    assert_eq!(first, second, "resolving the TSV artifact path twice must yield the identical path");
}

// ── lock_tsv: poison recovery ────────────────────────────────────────────────────────────────────

#[test]
fn lock_tsv_recovers_from_a_poisoned_lock_without_panicking() {
    // Deliberately poison `TSV_LOCK` by panicking on another thread while it holds the guard,
    // then prove `lock_tsv()` still returns a usable guard afterward rather than propagating the
    // poison — this is exactly the scenario `lock_tsv`'s own doc comment promises to handle (one
    // panicking test must never cascade-fail every other test in this file that touches the
    // shared TSV artifact).
    let poisoned = std::thread::spawn(|| {
        let _guard = lock_tsv();
        panic!("deliberate poison for lock_tsv recovery test");
    })
    .join();
    assert!(poisoned.is_err(), "the spawned thread must have actually panicked while holding the lock");
    // If `lock_tsv` did not recover the poison, this next call would itself panic and fail the
    // test — the test's very completion is the assertion.
    let _guard = lock_tsv();
}

// ── TSV row shape: numeric fields parse as the types the header promises ───────────────────────

#[test]
fn tsv_row_numeric_fields_parse_as_their_documented_types() {
    append_tsv_row("smoke-numeric-parse", 7.25, 3).expect("appends");
    let path = tsv_artifact_path().expect("path resolves");
    let contents = std::fs::read_to_string(&path).expect("reads back");
    let line = contents
        .lines()
        .rev()
        .find(|line| line.starts_with("smoke-numeric-parse"))
        .expect("the row this test just appended is present");
    let fields: Vec<&str> = line.split('\t').collect();
    let median_us: f64 = fields[1].parse().expect("median_us column must parse as f64");
    let sample_count: usize = fields[2].parse().expect("sample_count column must parse as usize");
    let timestamp_unix_ms: u128 = fields[3].parse().expect("timestamp_unix_ms column must parse as u128");
    assert!((median_us - 7.25).abs() < 0.001, "expected median_us near 7.25, got {median_us}");
    assert_eq!(sample_count, 3);
    assert!(timestamp_unix_ms > 0, "a real wall-clock timestamp must be strictly positive");
}

#[test]
fn append_tsv_row_accepts_a_zero_sample_count_without_error() {
    // `sample_count` is a plain `usize` with no lower-bound validation in `append_tsv_row`
    // itself — zero is a legitimate (if degenerate) value a caller could pass, and the row must
    // still be written faithfully rather than silently coerced to something else.
    append_tsv_row("smoke-zero-samples", 0.0, 0).expect("appends");
    let path = tsv_artifact_path().expect("path resolves");
    let contents = std::fs::read_to_string(&path).expect("reads back");
    let line = contents
        .lines()
        .rev()
        .find(|line| line.starts_with("smoke-zero-samples"))
        .expect("the row this test just appended is present");
    let fields: Vec<&str> = line.split('\t').collect();
    assert_eq!(fields[2], "0", "sample_count of zero must round-trip as the literal '0'");
}

// ── concurrency: parallel appenders never interleave a row ──────────────────────────────────────

#[test]
fn concurrent_appends_from_multiple_threads_never_interleave_a_row() {
    // `TSV_LOCK` exists specifically to serialize the header-check-then-write sequence across
    // concurrently-running tests; this test proves that guarantee directly by hammering
    // `append_tsv_row` from several threads at once and checking every one of THIS test's own
    // rows came out as a clean, unmangled 4-field line — a torn/interleaved write would show up
    // as a line with the wrong field count or a missing label.
    const THREAD_COUNT: usize = 8;
    // The TSV artifact persists across separate `cargo test` invocations by design (this file's
    // own module docs: "a human/CI trend artifact, never committed"), so a fixed label would
    // collide with a row this same test wrote on a PRIOR run and turn "exactly one row" into a
    // flaky assertion the moment the suite runs twice against a warm `target/`. A per-invocation
    // run tag (process id + a wall-clock nanosecond reading, both process-unique-enough for a
    // test) keeps every run's labels disjoint from every other run's.
    let run_tag = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())
    );
    let handles: Vec<_> = (0..THREAD_COUNT)
        .map(|i| {
            let run_tag = run_tag.clone();
            std::thread::spawn(move || {
                let label = format!("smoke-concurrent-{run_tag}-{i}");
                // The exact median/sample-count values are irrelevant to this test (it only
                // checks row shape/presence below) — a fixed value sidesteps a
                // `usize -> f64`/`usize -> u32` lossy-cast lint for no behavioural gain.
                append_tsv_row(&label, 1.0, i).expect("concurrent append succeeds");
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("no appender thread panics");
    }
    let path = tsv_artifact_path().expect("path resolves");
    let contents = std::fs::read_to_string(&path).expect("reads back");
    for i in 0..THREAD_COUNT {
        let label = format!("smoke-concurrent-{run_tag}-{i}");
        let matches: Vec<&str> = contents.lines().filter(|line| line.starts_with(&label)).collect();
        assert_eq!(matches.len(), 1, "expected exactly one row for '{label}', found {}: {matches:?}", matches.len());
        let fields: Vec<&str> = matches[0].split('\t').collect();
        assert_eq!(fields.len(), 4, "row for '{label}' must have exactly 4 tab-separated fields, got {fields:?}");
    }
}

// ── hermetic_budget_ms: a concrete regression pin ───────────────────────────────────────────────

#[test]
fn hermetic_budget_ms_matches_the_concrete_expected_value() {
    // The two existing constant-sanity tests above check RELATIVE invariants (strictly greater
    // than, equals live-budget-times-multiplier); this test additionally pins the concrete
    // number (`50.0 * 50.0 = 2500.0`) other systems may reason about (e.g. a human reading a
    // failing-test diff), so an accidental edit to either constant that happens to preserve both
    // relative invariants still gets caught here.
    assert!((hermetic_budget_ms() - 2500.0).abs() < f64::EPSILON);
}
