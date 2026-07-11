# Independent Security Review Brief: LoomLattice Runtime Hardening

You are the independent cross-family security judge. Work read-only. Inspect the actual working
tree at `/home/louranicas/claude-code-workspace/loom-lattice-habitat`; do not rely on this brief as
proof, do not edit any file, and do not mint a receipt.

The exact frozen source-tree digest under review is:

`3fc3179f038f415e109ddd93e0994d20b5395e27d40e09ce4bf5df090e757fd7`

Verify that value with `python3 scripts/security_tree_digest.py .`. Review all `git diff` changes
and these untracked source paths (receipt artifacts are not implementation):

- `scripts/security/reasoning_memory_gateway.py`
- `scripts/security/secure_service_launch.py`
- `scripts/security/runtime_hardening.py`
- `scripts/security/tests/`
- `scripts/selftest-isolated-copy.sh`
- `scripts/security-gate.sh`
- `scripts/security-gate-selftest.sh`
- `config/systemd/`
- `docs/runbooks/reasoning-memory-hardening.md`

## Findings to adjudicate

1. Reasoning Memory previously listened on `0.0.0.0:8130`, exposed unauthenticated memory read and
   write APIs, and returned wildcard CORS.
2. Historical `GATE-LL-9-0001` lacked `reviewed_tree_sha256`; the release gate correctly refused it.
3. The supervisor held long-lived credentials inline, and Reasoning Memory shared the broad
   supervisor's home and network authority.
4. Two deleted `ll_daemon` test binaries and 7,180 socket-test directories survived under `/tmp`.

## Claimed remediation and evidence to challenge

- A systemd socket exposes only host `127.0.0.1:8130`. A managed backend listens on `18130` only in
  the service's `PrivateNetwork` namespace. The gateway path/method allowlist rejects all Origin,
  cross-site fetch metadata, non-local Host, transfer encoding, duplicate/oversized bodies, strips
  backend CORS, and caps backend time and response size.
- The combined service has no-new-privileges, empty capabilities, seccomp allowlisting, strict
  system/home protection, explicit bind mounts, and bounded restart behavior. The deployed binary
  is owner-only `0700` and deployment checks exact source hashes and modes.
- Inline HMAC, Telegram, and Anthropic values were migrated to owner-only no-follow secret files;
  named launchers load only the required values immediately before exec. Reasoning Memory is
  disabled in the broad supervisor.
- Socket tests use an RAII test-directory guard; 67 focused tests leave zero matching directories.
- The live deployment check reports every invariant true. Units are active. Probes return health
  200, Origin 403, hostile Host 421; host `127.0.0.1:18130` and LAN `:8130` refuse connection.
- `just gate-stack`, strict/pedantic Clippy, full tests, cargo-deny, cargo-audit, the 30-test Python
  hardening suite, security-tree digest tests, and isolated security-gate/verdict/seal self-tests
  passed. The stack gate's only degradation was a pre-existing optional missing autolock schema.
- Same-owner native processes can still use the allowlisted loopback API. This is disclosed as
  Low accepted RISK-009 for the current single-owner host, with Unix `SO_PEERCRED` or managed
  credentials required before multi-user or remote deployment.

## Prior independent result and remediation

An Anthropic Opus review of the prior digest completed within the extended 480-second window with
`Critical=0, High=1` and `VERDICT: FAIL / 72 / SEAL-BLOCKED`. It identified one High: three
self-tests could write chain-valid fixtures into the production GATE-LL-9 directory and relied on
an EXIT trap. It also identified a Medium secret-migration postcondition gap and Low response
header, client/backend timeout, argument preservation, and documentation gaps. No receipt was
minted from that failure.

This digest contains the following closures, which must be verified rather than assumed:

- All three receipt/state-mutating self-tests re-exec through
  `scripts/selftest-isolated-copy.sh`. It creates an owner-private repository root under `/tmp`,
  excludes generated targets, GATE-LL-8/9/seal receipts and production verdict state, preserves
  the lineage through GATE-LL-7, writes a marker, and runs the byte-identical copied self-test.
  Production inspection after every run showed only historical GATE-LL-9-0001 and r8 state.
- `security-gate.sh` requires both a numeric production `GATE-LL-9-NNNN` id and action
  `GATE-LL-9:security-seal`; self-test ids/actions are explicitly refused. The gate self-test
  includes otherwise-valid negative controls for both. The isolated suites pass 28/28, 7/7, and
  9/9, with no escaped temporary root.
- `runtime_hardening.transform_config` refuses a parsed sensitive key it cannot remove, performs
  this validation before any deployment mutation, preserves validated target arguments, validates
  existing wrapper prefixes, and `apply()` calls the complete `check()` postcondition before
  reporting success. Regression tests cover inline-table refusal and argument preservation.
- The gateway sanitizes copied Content-Type values, assigns accepted client sockets a finite body
  deadline, and reads backend responses under a total monotonic deadline. Regression tests cover
  injected header text, stalled bodies, and trickling backends.
- The final Python suite passes 40/40; isolated self-tests pass as above; security digest tests pass
  9/9; `just gate-stack` exits 0 with all executable checks passing; `cargo deny advisories` and
  `cargo audit` report no applicable vulnerability. Live runtime postconditions and network probes
  pass after redeployment.

The prior PASS re-review of the intermediate digest returned `Critical=0, High=0` and
`VERDICT: PASS / 88 / SEAL-OK`, with two non-blocking Mediums and adjacent Lows. This final digest
also closes those observations: the isolation copy uses `rsync --no-perms`, restores and verifies
owner/mode `0700`; the gate validates the receipt id; launchers validate absolute owner-only target
binaries before reading secrets and deployment makes those binaries `0700`; hash-only artifacts
are named deployment audit manifests rather than rollback backups; socket tests use randomized,
atomic `tempfile::TempDir`; and unsafe request Content-Type values are refused before proxying.

## Review requirements

- This is a bounded retry after one broad pass exhausted 480 seconds and the following bounded pass
  returned the blocking verdict summarized above.
  Inspect only the paths named above plus the tracked changes in
  `crates/ll-daemon/src/socket.rs`, `docs/risk-register.md`,
  `docs/security-hardening-2026-07-10.md`, `scripts/seal-hermetic-selftest.sh`, and
  `scripts/sho-verdict-import-selftest.sh`. Do not execute tests, scan unrelated repository paths,
  or inspect receipt history beyond the stated stale-receipt behavior. You may run exactly
  `python3 scripts/security_tree_digest.py .` to verify the digest. The operator has already
  run the commands listed in the evidence; judge the implementation and whether those claims are
  internally coherent.
- Look for bypasses, fail-open behavior, TOCTOU/symlink issues, secret leakage, socket-activation or
  namespace mistakes, unsafe backend lifecycle behavior, test gaps, misleading documentation, and
  receipt/gate integrity errors.
- Distinguish a same-owner single-host residual from the original remote High exposure, but reject
  an unsupported downgrade.
- Findings first, ordered by severity, with exact file and line references. State when no blocking
  findings exist and identify material Low residuals.
- Explicitly print `Critical=<n>, High=<n>` in the conclusion.
- Only PASS when Critical=0, High=0, the four findings are materially remediated, and the gate can
  bind a successor receipt to this exact digest. Otherwise FAIL or BLOCK.
- End the entire response with exactly one terminal line and nothing after it:
  `VERDICT: PASS / <score from 0 to 100> / SEAL-OK`
  or
  `VERDICT: FAIL / <score from 0 to 100> / SEAL-BLOCKED`
