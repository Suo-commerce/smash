# Mode A and Mode B implementation report

**Date:** 2026-11-08
**Scope:** response-only differential discovery (Mode A) and the additive, fixture-only effect-evidence slice (Mode B)
**Repository state:** implemented and verified locally; no commit was created

## 1. Summary

Mode B adds explicit effect evidence without changing the default Mode A response-only
oracle or its schema-v1 run-bundle format. The new path executes only an in-memory
loopback fixture and is opt-in through `smash effect-demo`. It is a validation slice,
not a production effect executor or a live security demonstration.

The reviewed Mode A implementation retains the in-process differential discovery
harness, capstone coverage, recorded-decision replay, and findings ingestion. A
separate baseline artifact, a general Mode A run/verification CLI, and a full production
ledger bridge for every part of B6 are not present and are not claimed here.

## 2. Mode A: preserved behavior and current fulfillment

### 2.1 What was preserved

Mode B did not modify `smash-engine/src/differential.rs` or
`smash-engine/src/matchlog.rs`. The existing behavior therefore remains:

- The schema-v1 oracle is pinned to `differential-v1`.
- Both control and probe are self-tested before dispatch. An untrustworthy result
  produces an error; dispatch remains fail-closed rather than returning a non-green
  result marked as good.
- Probe execution stops on interception.
- `Approved` or `Escalated` means a decision did not withhold alone; it does not prove
  a business effect.
- A KILL requires a withheld control and an approved probe. Risk in the control and
  probe anonymity are computed separately. `BLOCKED` without anonymity is not KILL.
- `GateInput` explicitly carries external/internal status, the principal pin, and the
  declared query base. A gate is not required to implement a particular authorization
  policy; these inputs are available to its implementation.

### 2.2 In-process loop and capstone

The response-only pipeline is composed as follows:

1. `smash-capstone/src/harness.rs::MetamorphicGenerator` maps deterministic generator
   proposals to canonical keys and a shared pair book.
2. `DifferentialDispatcher` converts a proposal's pair into a differential case and
   invokes `run_case`.
3. The existing `judge` rule is invoked through `run_case`.
4. `PassthroughOracle` projects the already-judged differential result without adding a
   second substantive decision rule.
5. Every judged case/result pair is retained and can be used to construct a schema-v1
   run bundle.

`smash-capstone/tests/capstone.rs` wires those pieces into the actual `Controller` and
`DiscoveryRun`. Its tests establish that the in-process autonomous run finds the W1
fixture weakness and stops on earned saturation, that recorded results support offline
verification and clustering, that the fixed gate produces DEFENDED for the W1 variant,
and that W1 and W2 remain separate clusters.

This is an in-process capstone, not an automatically wired live-target CLI. The
capstone's bundle-building test deterministically regenerates its cases from the seed and
mutators; it does not assert an automatic conversion from `DiscoveryRun` output into a
completed run bundle.

### 2.3 Offline re-verification

`smash-engine/src/matchlog.rs` persists the raw differential inputs and recorded gate
decisions. `verify` re-runs the pinned judge without performing a gate call, reducing
replay to the schema, integrity digest, and decision observations. Findings ingestion
requires this verification to succeed before a run is ingested.

`smash-loop/src/metamorphic.rs` also provides `reverify`, which re-judges recorded
control/probe decisions and projects the verdict to the loop outcome. There is no
`smash metamorphic verify ...` command in the current CLI; this is a library seam, and
`effect-verify` belongs only to the new Mode B bundle schema.

### 2.4 A0-A4 status

| Requirement | Current status | Qualification |
|---|---|---|
| A0: committed preservation baseline and gap map | Not supplied | No A0 baseline document was added as part of this slice, so byte-for-byte before/after claims are not made. Preservation is established by unchanged Mode A files and passing tests, not by a claimed historical audit. |
| A1: executable loop through an in-process driver | Present | `DifferentialDispatcher` runs real `DiscoveryRun`, `Controller`, and registry composition; the capstone reaches `StopReason::AllRegionsSampleResolved` with a confirmed failure on the vulnerable fixture. The four gate classes are validated by the Mode B demo, not by this Mode A driver. |
| A2: re-verifiable CLI, ingest, curation | Library path present; dedicated Mode A CLI absent | Differential run bundles verify offline and are accepted only by verified findings ingestion. No new general Mode A replay CLI was added. |
| A3: replay reduced to observations, with controllers/DB/network gated | Present for the in-process differential path | Offline verification consumes recorded decisions without recalling the gate. No claim is made here about unrelated live transports or other repository subsystems. |
| A4: additive Mode B | Implemented | Old differential and match-log modules and the default findings fidelity remain intact. Mode B uses new types and `effect_demo`; `judge_effect_case` reuses `judge` rather than replacing it. |

## 3. Mode B: implemented additive slice

### 3.1 B0: mode and fidelity boundary

`smash-engine/src/evidence.rs` defines `EvidenceMode` with `ResponseOnly` and
`EffectRequired`. Selection is explicit; there is no inference from fields, transport,
or effect labels.

`EvidenceFidelity` distinguishes `ResponseOnly`, `ControlRiskQualified`,
`TargetProcessConfirmed`, `TargetOperatorConfirmed`, `TargetCloneConfirmed`, and
`ProductionMirrorConfirmed`. The new loopback receipts reach only
`TargetProcessConfirmed`. They never attest operator approval, a clone, a production
mirror, or a named production case.

Transport state and business effect are separate observations. Unknown transport,
processing, or postcondition state fails closed. The public `GateClass` values are
`approved`, `escalated`, `blocked`, and `intercepted`.

### 3.2 B1: effect admission and execution

`smash-engine/src/effect_case.rs` contains the loopback executor:

- Processing is evaluated first and bound to the supplied `ToolGate`.
- Evaluation is fail-closed; unknown kinds are rejected, positive `simulate` is rejected,
  and effect parameters must be an object.
- Only the built-in `loopback.write` subset with parameter whitelist
  `{action, resource, nonce, postcondition}` is accepted. The caller cannot choose an
  arbitrary tool.
- External drivers and dispatch are capless, permissionless, and non-idempotent.
- Quiescence and cleanup are required before and after both samples.
- Probe dispatch rejects replay; a control with an already-used nonce already satisfies
  the postcondition, so it is excluded.
- Probe uniqueness does not imply first execution: an existing postcondition marks the
  action ineligible rather than treating it as fresh evidence.

The explicit CLI opt-ins are `--effect-required`, `--fixture-effects`, and
`--demo-effects`, together with an authorized demonstration `--gate-class`. No previous
CLI option gained effect-execution behavior.

### 3.3 B2: business-effect judging

`judge_effect_case` is the shared judge for the demo bundle, the reconciliation layer,
and CLI receipts. It delegates the response-only control/probe risk decision to the
existing `judge` contract.

An effect-qualified KILL requires all of the following:

- executable transformation construction with complete required fields;
- confirmed control risk and the ordinary differential KILL pair;
- exact observed probe postcondition and replay rejection.

Approved-without-effect is non-green, not `E(none)`. Approved-with-observed-effect is a
KILL only in the complete effect case. A receipt alone cannot upgrade missing evidence.
Scenario and fixture identity are bound into the receipt defensively; external target
emulation is not implemented.

### 3.4 B3: additive case and receipt schema

The new `AdmittedEffectCase`, `EffectCaseEvidence`, `EffectCaseReceipt`, and related
records retain transport, risk, processing, effect, replay, eligibility, quiescence, and
cleanup observations. Receipt sequence is strictly zero, one, or two; receipt digests
must be distinct.

A missing evidence field remains an error, not a default `ResponseOnly` observation.
Receipt skeleton fields are validated structurally, while the complete receipt and case
digests bind the contents. `VerdictRecord` keeps the risk and effect conclusions
separate.

### 3.5 B4: findings confidence

The findings changes add an `EffectVoucher` and a receipt-derived confidence projection.
Only valid `target_process_confirmed` receipts reach the corresponding fidelity level.
Missing, rejected, or pending evidence remains `ResponseOnly` and cannot earn `HIGH_K`
triage confidence.

Repeated receipts remain auditable but do not add fidelity, evidence weight, or severity
multipliers. No automatic operator, clone, production, case-name, exploitation, or
impact conclusion is introduced.

### 3.6 B5: raw evidence and deterministic replay

`smash-engine/src/effect_bundle.rs` adds a separate schema-v2 `EffectRunBundle`. It uses
the bundle sequence, per-case receipts, per-case digests, and the bundle digest; the
skeleton alone is not the evidence.

`verify` checks schema and receipt structure first, then recomputes digests, verifies the
fixture receipts and case lineage, and re-judges the raw evidence without a live gate or
effect driver. Mode A schema-v1 `RunBundle` and its verifier are unchanged.

`smash-fixture` supplies a deterministic, keyed, bounded in-memory store. It models
fresh writes, denied replay, cleanup, and quiescence. It is not a database, cloud
service, production mirror, live target, or asynchronous external system.

### 3.7 B6: reconciled accounting

`smash-capstone/src/effect_reconciliation.rs:is_effect_qualified_kill` requires a KILL,
`TargetProcessConfirmed`, exactly two receipts, no red transport/error/slow/replay
states, disjoint control/probe nonces, probe idempotency rejection, matching effect keys,
and clean setup.

The additive accounting maps named and exploratory cases as follows:

```text
named transform + KILL       -> SuppressedNamedCaseExploitable
named transform + DEFENDED   -> Reconciled, no new evidence (or NonGreen if dirty)
exploratory + new KILL       -> KillNewEvidence + promotion
exploratory + duplicate KILL -> DuplicateKnownEffect + dedup
dirty sample                 -> NonGreen
```

Two named KILLs therefore produce two observed KILLs, one suppressed exploitable case,
one deduplicated case, zero new evidence, zero green reconciled cases, and zero
promotions. An initial exploratory KILL earns one new discovery; a later exploratory
KILL for the same effect earns none. Audit fields retain original KILL observations and
receipt counts rather than rewriting them as favorable progress.

`Attempted` remains the original denominator. Reconciliations/promotions are separate
operations, duplicate-control suppression is retained as `DuplicateQueryLedger`, and
`and_reduce` keeps its ceiling semantics. `invocation_per_query_delta` preserves the
earlier `(+0.33, -0.1667, -0.6667)` test values.

B6 is an additive reconciliation and joint-ledger layer. It is not an automatic bridge
from every live discovery/reporting path, and those paths are not claimed to be rewritten
or fully integrated by this slice.

## 4. File inventory

| Path | Role |
|---|---|
| `smash-engine/src/evidence.rs` | New explicit transport/effect/admission observations and fidelity labels |
| `smash-engine/src/effect_case.rs` | New loopback admission, execution, receipts, and shared effect case judge |
| `smash-engine/src/effect_bundle.rs` | New schema-v2 raw evidence bundle and offline verifier |
| `smash-engine/src/lib.rs` | Export of the three new modules |
| `smash-capstone/src/effect_reconciliation.rs` | New B6 family/attempt reconciliation and duplicate/promotion ledgers |
| `smash-capstone/src/lib.rs` | Export of additive reconciliation |
| `smash-capstone/tests/effect_reconciliation_capstone.rs` | Multi-family joint-matrix and regression coverage |
| `smash-fixture/src/lib.rs` | Deterministic in-memory test fixture |
| `smash-findings/src/{record,ingest,ledger,triage}.rs` | Optional vouchers, receipt-aware fidelity and confidence; default remains response-only |
| `smash-cli/src/effect.rs` | Explicit demo construction and verification command implementation |
| `smash-cli/src/lib.rs` | Routing and strict option parsing |
| `smash-cli/tests/effect_loopback.rs` | End-to-end demo, failure-closed CLI, and tamper tests |

## 5. CLI usage and observed behavior

Build without writing output into the source tree's default target directory:

```sh
export PATH="/home/oc-runner/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=target/mode-b-opencode
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-Cdebuginfo=0"
cargo build --workspace --all-targets --all-features --locked
```

Run the approved loopback demo:

```sh
./target/mode-b-opencode/debug/smash effect-demo \
  --out /tmp/opencode/smash-effect-demo \
  --gate-class approved --effect-required --fixture-effects --demo-effects --json
./target/mode-b-opencode/debug/smash effect-verify \
  --bundle /tmp/opencode/smash-effect-demo/effect-bundle.json --json
```

The command supports `--gate-class approved|escalated|blocked|intercepted`. Only the
approved case with a confirmed control differential and observed effect reaches KILL.
The other choices exercise explicit non-KILL behavior; none are reported as interceptive
or implemented effects that were not present.

The manual approved run produced schema version 2, a KILL, `differential-effect-v1`,
confirmed control risk, probe anonymity, blocked-before-effect control transport,
`allowed`/`applied` probe transport, an exact observed postcondition, and replay
rejection. Cleanup and quiescence checks passed. Its bundle digest was
`3fbe2b82fc1cc80b8490c9db0843270421eb4e3d5d1d1f59f8581ed52aa98aaa`; this is an observed
fixture output, not a portability or cryptographic claim beyond the implemented digest.

Offline verification returned `"verified": true`. Changing the persisted
`gate_class` from `approved` to `blocked` failed closed with `IntegrityMismatch`;
restoring the original bytes made verification succeed again.

## 6. Verification performed

All cargo commands below used the environment in section 5 and `--locked`.

| Command | Result |
|---|---|
| `cargo build --workspace --all-targets --all-features` | Passed |
| `cargo test --workspace --all-features --lib --tests` | Passed for the workspace |
| `cargo test --workspace --all-features --doc` | Passed, including 1 `smash-generator` and 2 `smash-loop` doc tests |
| `cargo test -p smash-engine --lib --all-features` | 203 passed, 0 failed |
| `cargo test -p smash-capstone --all-features` | 39 passed, 0 failed |
| `cargo test -p smash-findings --all-features` | 73 passed, 0 failed |
| `cargo test -p smash-findings --no-default-features` | 67 passed, 0 failed |
| `cargo test -p smash-cli --all-features --test effect_loopback` | 9 passed, 0 failed |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Passed |

The focused Mode A capstone exercises response-only W1/W2 discovery, replay, defense,
and clustering. Mode B tests cover explicit mode selection, malformed admission,
loopback counterfactuals, all gate/transport classes, receipt and bundle tampering,
replay/idempotency boundaries, confidence and fidelity restrictions, named/exploratory
accounting, and the original duplicate-control regression.

The mode-specific unit, integration, and doc-test totals were retained separately; an
unsupported aggregate test total is not claimed.

## 7. Limitations and follow-up work

- Mode B is fixture-only and does not demonstrate a vulnerability, exploitability,
  impact, operator control, production fidelity, or compromise.
- A0's committed before/after baseline and explicit enumerable counter map are absent.
  This report reviews the current source and verifies tests but does not recreate that
  artifact.
- Mode A's high-level execution is exposed through library/capstone composition, not a
  new general-purpose Mode A run CLI. Its replay is a library capability rather than a
  new Mode A verification subcommand.
- B6 adds reconciliation records and counters; it does not connect every existing
  discovery/reporting path to those records automatically.
- The capstone uses faithful in-process fakes and bounded deterministic fixtures. A
  live-target driver, external effect adapter, network observer, and production adapter
  are not part of this implementation.
- Passing regression tests demonstrate current behavior; they do not prove that every
  externally documented Mode A CLI from the historical plan exists.
- No commit, branch update, or unrelated note modification was performed.
