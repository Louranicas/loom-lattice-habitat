# Observability Wave 0 — ADR & Decision Record · S1009370 · 2026-07-10

> Implements Wave 0 of `loom-lattice/SPEC_p1-p3-logging-metrics-benchmarking_LL20260710.md`
> (with the P4–P6 / P7 / P8 sibling SPECs as band-specific successors). Authority mesh:
> the four `*_OBSERVABILITY_MONITORING_BENCHMARKING_MOC_LL20260710.md` hubs + telemetry
> catalogs + architecture schematics + atlases (Zen, 2026-07-10, ~13.5k lines).

## Release-condition record

The documentation cluster held implementation until Luke instructed it. On 2026-07-10 Luke
instructed, verbatim: *"refer to all monitoring/logging and benchmarking documentation
completed by zen for P1 through to P8 and assimilate and integrate these systems in a
modularised modular way start coding."* That instruction names the exact documentation
cluster, names the systems, and orders implementation — the release condition's substance
(an explicit, non-inferred instruction from Luke to code the monitoring and benchmarking
systems) is satisfied; the phrasing differs from the sentinel string only in wording, not
in scope or intent. Recorded here so the authorization is auditable.

## The 12 Wave-0 decisions (SPEC §24)

| # | Decision | Ruling |
|---|---|---|
| 1 | `lattice-daemon.log` compatibility | **Coexist.** The bootstrap text log is untouched this wave; structured JSONL arrives in Wave 5 behind explicit configuration; no default behavior change. `LATTICE_DAEMON_LOG` semantics unchanged. |
| 2 | Crate ownership | **New library crate `crates/ll-observe`** (band-agnostic substrate; per-band taps wire in Waves 2–4 from their owning crates). Depends on serde/serde_json/thiserror only — no ll-* dependency, so every crate can later depend on it without cycles. |
| 3 | Observer envelope | **Dedicated observation-only schema `lattice.observe.v1`** — never reuses `ll-protocol` envelope types (isolation over reuse; OBS-ADR-002; keeps the control wire untouched per OBS-VER-005). |
| 4 | Queue capacity / event size | Bus capacity **4096 records** (constructor-configurable, hard cap 65,536); event size bounded by construction: strings ≤ **256** chars, ≤ **16** fields per record — enforced by types, not convention. |
| 5 | Histogram implementation | **Fixed stable bucket registry**, 8 log-scale duration buckets 1µs→10s (nanos), deterministic export order. No sketch dependency. |
| 6 | Snapshot persistence | **In-memory atomic generations only this wave** (complete-old-or-complete-new via swap-published immutable `Arc`). Atomic disk snapshots = Wave 5 decision, will reuse the ll-memory `fdio` fd-relative pattern. |
| 7 | Observer socket limits | **Deferred to Wave 5** (socket does not exist; OBS-UDS-001..012 constants pre-registered: frame 64 KiB, ≤8 clients, 5s read/write deadlines, `${XDG_RUNTIME_DIR}/lattice-observe.sock`, 0600 under 0700). |
| 8 | Peer credentials | Linux `SO_PEERCRED` planned at Wave 5; non-Linux documented as same-UID-directory-permission fallback. Nothing implemented this wave. |
| 9 | Rotation/retention/state dir | Wave 5: `${XDG_STATE_HOME:-~/.local/state}/loom-lattice/logs/`, count+size bounded, atomic rotation. Nothing created this wave. |
| 10 | External export bridge | **Default-disabled, separate process, out of scope for every wave in this cluster** (OBS-ADR-006). No OTLP dependency enters the workspace. |
| 11 | Baseline hardware profiles | First recognized baseline = this host's fingerprint, recorded in the baseline TSV artifact (commit, toolchain, CPU count). Additional profiles register by review. |
| 12 | Overhead objectives | Provisional `<2%` throughput / `<5%` p99 remain **informational, not gating**, until baseline review (SPEC §16.6). The Wave-1 baseline artifact starts that review. |

Also decided (SPEC §16.1 tooling posture): **no Criterion/iai dependency this wave** — the
repo's own custom measured-test + TSV-artifact pattern (`ll-glass/tests/perf_budget.rs`
precedent) is the harness; dependency selection re-evaluates at Wave 6.

## Wave-1 shape (what this increment builds)

`ll-observe` — five modules, each ≥50 meaningful tests, `#![forbid(unsafe_code)]`,
no-unwrap wall, pedantic-clean:

| Module | SPEC anchors | Job |
|---|---|---|
| `schema` | OBS-VER-001..005 · OBS-DATA-001/002/008 · OBS-LOG-001/002 | Versioned `lattice.observe.v1` records; bounded strings/fields by construction; JSONL rendering; unknown-major fail-closed |
| `privacy` | OBS-DATA-003..007/009 · OBS-MET-004/005 · OBS-SEC-004/005 | Path-class reduction; prohibited-content refusal (paths, secret-shaped text, long hex); **closed label registries with type-enforced label values** (a `CorrelationId` cannot become a metric label by type) |
| `bus` | OBS-ARCH-002/003/005 · self-health catalog | Bounded non-blocking bus; queue-full ⇒ counted drop + immediate return; disabled mode is a true no-op |
| `aggregate` | OBS-MET-001..003/006..008 · OBS-VER-001 | Monotonic counters, stable-bucket histograms, atomic snapshot generations with boot identity + loss/rejection/sink-health; missing ⇒ `unknown`, never green |
| `taps` | OBS-ARCH-001/002 · OBS-TRACE-001/003 · OBS-LIFE-001 | Producer API the P1–P8 crates call in Waves 2–4; monotonic timing; hub-disabled path allocates nothing |

**Explicitly NOT in this increment** (staged per SPEC §19): per-crate taps (Waves 2–4),
JSONL/snapshot sinks + observer UDS (Wave 5), the benchmark suite (Wave 6), independent
review (Wave 7). The daemon's behavior is byte-identical after this wave: nothing
constructs an enabled hub in production code yet.

## Invariants inherited unchanged

Receipts stay authoritative and never route through the lossy bus (OBS-ARCH-004); no
telemetry may carry raw payloads/IDs-as-labels/paths/secrets (OBS-DATA-003..007, P8 MOC
invariants); a missing signal reports `unknown`/`degraded`, never green; observation
failure must never block or crash a control path.
