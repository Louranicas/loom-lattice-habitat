# OBS Wave 6 — Benchmark Baseline (compact summary)

> SPEC `§16`/`§18` row 6. Driver: `crates/ll-daemon/src/bin/ll-observe-bench.rs`
> (custom hermetic in-process Rust driver, `§16.1`; no live session —
> `OBS-BENCH-008`). Raw TSV stays machine-local under `bench-results/`
> (gitignored, `OBS-BENCH-009`); this file is the compact non-sensitive
> summary. **Every verdict is `informational`** — `§16.6`: overhead targets
> become gates only after baseline review. This document IS the input to
> that review, not the review.

## Reproduce

```bash
cargo build --release -p ll-daemon --bin ll-observe-bench
LL_BENCH_COMMIT=$(git rev-parse --short HEAD) \
  ./target/release/ll-observe-bench --reps 30 --warmup 5 --batch 2000 \
  --out bench-results/baseline-$(git rev-parse --short HEAD)-release.tsv
```

## Baseline (commit `3e74ae0`, release, Ryzen 7 7800X3D, kernel 6.8.0-124, 2026-07-10)

Per-op **median ns** (nearest-rank; MAD ≤ 22 ns on every row; 30 reps ×
2000-op batches, off/on interleaved per `OBS-BENCH-006`; all 12 correctness
oracles PASS — `OBS-BENCH-005`):

| Scenario | off | on | Δ per op | Workload note |
|---|---|---|---|---|
| `P1-HUB-SINGLE-001` | 123 | 277 | +154 ns | publish+seq oracle, bus drained |
| `P1-HUB-FLOOD-002` | 1 618 | 3 662 | +2 044 ns | one op = full 17-topic burst (~+120 ns/publish) |
| `P2-API-MATRIX-002` | 110 | 300 | +190 ns | `loom.list` representative |
| `P3-READBACK-RING-004` | 23 | 291 | +268 ns | on-mode includes inline bus drain |
| `P3-AGENT-CLASSIFY-006` | 19 | 402 | +383 ns | on-mode includes detail alloc + drain |
| `OVERHEAD-MODE3-SINK` | — | 1 677 | — | aggregation + live JSONL sink, 0 write failures |
| `OVERHEAD-MODE5-CONTAINMENT` | — | 239 | — | 8-slot bus saturated: control sequence exact, `kept + dropped == publishes` |

## Honest reading (for the Wave 7 review)

- **Absolute tap cost is ~150–400 ns/op** (record construction + bounded
  emit + inline consumer drain). Against a bare in-memory call measured in
  isolation that is a large *relative* multiplier (e.g. classify 19 → 402 ns);
  against the real workloads these taps observe (socket round-trips,
  receipt minting, disk I/O — µs to ms) it is well under the provisional
  2 % throughput objective. The §16.6 percentages only become meaningful —
  and only become GATES — when measured against end-to-end scenarios in
  the review.
- **Containment is proven, not assumed** (`mode 5`): with an 8-slot bus and
  no consumer, control behavior stayed exact (sequence oracle) and every
  induced loss was visible in `dropped_total` (`kept + dropped ==
  publishes`, zero silent loss).
- **Not measured (disclosed, not hidden):** allocations/op (no alloc hook
  in the driver), RSS/thread trends (soak class), and the attended
  `P1-ZELLIJ-PIPE-007` scenario (requires a human session — Luke's lane).
  The remaining §16.3–16.5 scenario matrix beyond these six
  representatives is Wave-7 review scope.
