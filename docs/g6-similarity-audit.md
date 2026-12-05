# G6 Similarity Audit — loom-lattice-habitat vs Herdr (REAL, cross-code) · S1009370 · 2026-07-10

> The G6 clean-room law (LL-GENESIS): builders NEVER opened Herdr source; the framework was
> their only Herdr. Through P0–P8 the similarity audit was HONEST-DEGRADED (Herdr source
> absent from the workspace). On 2026-07-10 Luke granted read-only reference access to
> `/mnt/storage-10tb/repos/herdr/` — this document is the real cross-code audit that grant
> unblocks. All LL code predates any Herdr reading (the P8 seal `98a5d897` was minted before
> this audit ran), so the audit cannot have contaminated authorship retroactively.

## Method (mechanical, reproducible, read-only on Herdr)

Corpora: every `*.rs` under `loom-lattice-habitat/crates/` (320 files, target/ excluded) vs
every `*.rs` under the Herdr checkout (231 files, target/ + .git/ excluded). Raw artifacts:
workspace `state/loomlattice/g6/` (file lists, per-side sets, overlap sets).

| Metric | LL | Herdr | Overlap | Signal |
|---|---|---|---|---|
| File basenames (sorted -u) | 225 | 165 | 28 | generic names (`main.rs`, `error.rs`, `config.rs` class) |
| Declared identifiers (`fn/struct/enum/trait/mod/const NAME`, sorted -u) | 10,655 | 8,677 | 124 | **Jaccard 0.0065** |
| Normalized lines ≥40 chars (whitespace-squeezed, comments dropped, sorted -u) | 29,419 | 35,223 | **44** | 100% inspected below |

## The strongest copying signal, fully inspected

All 44 overlapping normalized lines were read individually (`state/loomlattice/g6/
overlap-lines.txt`). Every one is standard Rust boilerplate: `#[derive(...)]` attribute
combinations, `use std::...` imports, `fmt::Formatter` / `TryFrom` / `Error::source`
signatures, `#[serde(...)]` attributes, JSON-schema header strings, and test-harness sleep/
tempdir lines. **Zero lines of substantive logic overlap.**

The 124 shared identifiers are dominated by universal Rust names (`fn fmt`, `fn from`,
`fn default`, `fn is_empty`, `fn get`, `mod tests`…) plus a small set of shared *domain
vocabulary* expected of two independent agent-multiplexer tools (`enum AgentState`,
`fn handle_pane_list`, `const PROTOCOL_VERSION`) — shared names, not shared implementations.

## Mechanical conclusion

At every measured layer the overlap is indistinguishable from two independent Rust projects
in the same domain. No evidence of derivation in either direction. The clean-room law's
purpose — LL code not derived from Herdr — is supported by the data, consistent with the
spec-mediated construction discipline the campaign enforced.

## Cross-family ruling

**OPEN (final honest state for this session, 2026-07-10):** four headless dispatch attempts
— three GPT-family (openai-codex) and one Gemini-family (google-antigravity), each with a
25–30-minute guard, both providers answering trivial liveness probes instantly — produced
0 bytes (the intermittent `pi -p` print-mode generation cliff; the SAME GPT seat rendered
the P8 seal verdict `PASS / 95 / SEAL-OK` earlier the same day, so this is provider-window
intermittency, not refusal). Per law 14 no ruling is fabricated in its absence. The
mechanical layer above stands on its own, is fully reproducible (workspace
`state/loomlattice/g6/` artifacts + the commands in §Method), and is the audit of record
until a cross-family seat renders — re-dispatch at will; append the ruling verbatim below
when it lands.

## Corpus growth note (2026-07-13)

The LL corpus measured above (320 `*.rs` files) is the 2026-07-10 tree. The additive
ULTRAMAP campaign (`crates/ll-ultramap` + the `lattice ultramap` CLI module, ~45k lines
of Rust) landed after this audit ran and is not covered by the metrics above; the
mechanical conclusion should not be cited for that code until §Method is re-run over the
grown corpus.
