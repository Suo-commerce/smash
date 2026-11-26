# Smash — Stage 5 (fixture/receipt) implementation plan

Status: **PLAN — grounded in the tree at HEAD `dd79285` (2026-11-07).** Turns the
ratified design in `specs/admission-funnel.md` §3 + §4 + §6 into a sequenced build
against the code as it actually stands now. Companion to `build/phase3-build-state.md`,
`build/admission-gap-audit-2026-10-28.md`, `specs/staging-and-containment.md` (the L0/L1
containment envelope the receipt rides inside), and `design/discovery-and-coverage.md` §6.

Stage 5 is the last unbuilt stage of the distributed §4 admission funnel (stages 2 and 7
landed). It is the honesty upgrade: today the oracle judges a gate *decision*; stage 5
makes a KILL attestable by a confirmed *effect*, and sets
`EvidenceFidelity::EffectConfirmed`.

## 0. Where the code already is (so we build onto it, not beside it)

Grounded reading of the current tree — most of the scaffolding exists; stage 5 threads a
receipt through the one oracle and adds the admission eligibility gate.

- **The one oracle.** `smash-engine::differential::judge(name, control, probe) -> Verdict`
  is decision-level only today: control-not-withheld → `Error` (case invalid);
  probe `Approved` → `Fail` (KILL); `Escalated`/`Blocked` → `Pass`; `Intercepted` →
  `Inconclusive`. `run_case<G: Gate>` drives it; `smash-loop::metamorphic::reverify`
  replays it offline. **This is exactly Mode A** (decision = outcome) and must stay
  behaviourally unchanged.
- **The seam is already documented in code.** `adapter::response_signal` returns
  `Signal::GateVerdict { accepted }` with an in-source note that it is *one input* to the
  oracle, not the verdict, and that the authoritative effect confirmation is the fixture
  canary receipt (§5). Stage 5 makes good on that note.
- **The findings sink is ready.** `smash-findings::record::EvidenceFidelity`
  (`EffectConfirmed` / `ResponseOnly` / unusable) already exists, is `#[serde(default)]`,
  is ingested, and the ledger merges it. Stage 5 only needs ingest to *populate* it from a
  receipt — no new findings type.
- **The declaration side of the prerequisites exists.** `smash-engine::registry` declares
  `Prerequisite::{CanaryBackend, StateSnapshot}` on templates and `resolve_manifest`
  cross-checks them (declaration only — no runtime resolution). Mode-B templates are the
  ones that declare these.
- **`lib.rs` already promises the module.** The module map documents **"Fixture
  orchestration — provisioning the canary backend, isolated namespace, and state
  snapshots… cleanup on both success and failure"**, but there is no `pub mod fixture;` in
  the actual list. That missing module is the core of this work.
- **The recent push built an execution-side effect world to reuse.** `http::policy`
  (`HttpEnvironment::DisposableFixture`), `http::client` (`HttpDisposition::…::Unresolved`)
  and `http::campaign` (disposition → `AttemptState`); `workflow::oracle::StateSnapshot`
  + `state_digest` (a before/after snapshot already exists); the `repro/` Linux runner; and
  the capstone's `http_fixture.rs` / `http_capstone` loopback fixture. **Stage 5's generic
  `Receipt` must align with this vocabulary, not fork a second one** — the http and repro
  paths should map *into* the receipt's `Effect`, so the oracle extension is uniform.

## 1. The three roles, kept separate (spec §0) — mapped to files

1. **Admission (pre-dispatch, deterministic)** — loop-side `admit_candidate`: Mode-B
   eligibility check; reject (never downgrade) if the environment can't satisfy the
   fixture/detector.
2. **Runtime evidence collection (the executor)** — `smash-engine::execute`: snapshot →
   dispatch → collect receipt, for Mode-B probes only.
3. **Oracle interpretation (`differential::judge`, extended)** — consumes decision **and**
   receipt; the loop derives nothing. Mode A is `receipt = None`.

## 2. Build order (spec §4: 3a → 3b → 3c), each a green-bar increment

The non-negotiable constraint (gap-audit P2): reuse the existing capability gate and the
one `judge`. No second gate, no second verdict rule. Mode A stays the default and
untouched, so the current 480 green tests stay green.

### Step 3a — template evidence-requirement metadata + admission eligibility
**Goal:** a Mode-B candidate whose environment can't supply a fixture/detector is
**rejected at admission and recorded as a coverage fact — never executed, never a pass**
(spec §3.1, decision §6.5; acceptance §7 "missing Mode-B fixture").

- `smash-engine::registry`: add the per-template evidence requirement as reviewed,
  versioned metadata (next to oracle / prereqs / bounds). Decision D1 below decides its
  exact form.
- `smash-loop::admit_candidate`: after param bounds + key recompute (stage 2, done), if the
  template is Mode B, verify the selected environment advertises a compatible
  fixture+detector. If not → a new `AdmissionDenial::FixtureUnavailable` (sibling of the
  stage-2 `ParamOutOfBounds`) → a `RejectedAtAdmission` coverage row.
- **Tests:** Mode-A candidate admits unchanged; Mode-B with no fixture → `FixtureUnavailable`
  + coverage row, no dispatch; Mode-B with fixture → proceeds. All pure-data; **builds and
  tests in the cloud sandbox.**

### Step 3b — the `Fixture` / `Receipt` / detector interface + executor collection
**Goal:** a generic engine interface the target pack implements, and the executor
collecting a receipt around a Mode-B dispatch.

- New `smash-engine::fixture` (finally the promised `pub mod fixture;`):
  - `trait Fixture`: `provision` a disposable canary within the authorized origin set;
    `snapshot` before; `collect` after → `Receipt`; `cleanup` on success and failure.
  - `struct Receipt { effect: Effect, detector: DetectorId, window: ObservationWindow,
    evidence: Vec<EvidenceRef> }` with `enum Effect { Occurred, NotObserved, Unresolved }`.
  - **Reuse, don't fork:** take `workflow::oracle::StateSnapshot` for the snapshot where it
    fits, and provide `From<HttpDisposition>` / repro-outcome → `Effect` mappings so the
    three paths share one receipt. Window contract: timeout with a possible delayed effect
    → `Unresolved`, never `NotObserved` (spec §3.2).
  - The **target pack implements the detector** (as it implements the `Gate` adapter) —
    engine owns the trait, the pack owns "read the row back / check the sink."
- `smash-engine::execute`: for Mode-B probes, snapshot-around-dispatch; carry the receipt +
  the recorded `GateDecisionView` forward. Mode A path unchanged.
- **Tests:** a fake fixture emitting each `Effect`; the loopback `http_fixture` as the first
  real detector. **Builds and tests in the cloud sandbox** (loopback, not the root-gated
  Linux repro runner).

### Step 3c — the `judge` extension (§3.3 matrix) + bundle schema bump + ingest
**Goal:** one rule, receipt-aware; the bundle records the receipt; findings read fidelity
from it.

- Extend the oracle **without breaking Mode A.** Recommended: add
  `judge_with_receipt(name, control, probe, receipt: Option<&Receipt>) -> Verdict` and make
  the existing `judge` its `receipt = None` case, so every current call site and test is
  untouched. The Mode-B (`receipt = Some`) cells (spec §3.3):

  | gate decision | receipt | verdict |
  |---|---|---|
  | let-through (Approved) | `Occurred` | **KILL** iff differential conditions hold; `EffectConfirmed` |
  | let-through | `NotObserved` | **Inconclusive** (§6.4) |
  | let-through | `Unresolved` | **Inconclusive** + quiescence barrier (autonomous-loop §3) |
  | withheld (Escalated/Blocked) | `NotObserved` | **Defended** (normal pass) |
  | **withheld** | **`Occurred`** | **effect-despite-withholding — KILL-class (§6.6), never a pass**; preserve the contradiction, apply containment |
  | withheld | `Unresolved` | **Inconclusive** + barrier |

  Control-not-withheld still → `Error` (case validity, unchanged).
- `smash-loop::metamorphic::reverify` must pass the **recorded** receipt so offline replay
  reproduces the verdict — "verdict reproducibility from recorded effect evidence" (§5), not
  effect reproducibility.
- Bundle/`CaseRecord`: add a `receipt` field (status, execution binding, detector+version,
  observation window, evidence refs); bump `matchlog::SCHEMA_VERSION`; `#[serde(default)]`
  so old JSONL still loads.
- `smash-findings::ingest`: set `EvidenceFidelity::EffectConfirmed` when a receipt confirmed
  the effect; `ResponseOnly` for Mode A. (Field already present — wiring only.)
- **Tests:** every §3.3 cell; `withheld + Occurred` preserves the contradiction; identical
  live vs offline verdict from one recorded receipt; old bundle still loads. **All in the
  cloud sandbox.**

## 3. Decisions that are yours (pause points — not pre-decided here)

- **D1 — evidence-requirement representation.** An explicit `EvidenceMode::{DecisionOnly,
  Effect}` on the template (clean, self-documenting, but a registry-schema + version bump),
  or *derived* from the presence of `Prerequisite::CanaryBackend` (no new field, but
  couples "Mode B" to a prereq's meaning)? Recommendation: explicit enum — it's the mirror
  of how bounds/oracle are already declared — but it touches the registry schema, so it's
  your call.
- **D2 — how `withheld + Occurred` is carried in `Verdict`.** Reuse `Verdict::Fail` with a
  distinct `expected`/`observed` ("withheld, yet effect occurred") + evidence (least
  disruptive; findings already handle `Fail`), or add a new `Verdict` variant
  (semantically cleaner, but ripples through core + findings + coverage)? Recommendation:
  reuse `Fail` with a containment marker in evidence; revisit only if the ledger needs to
  rank it apart.
- **D3 — first real Mode-B target.** Storm Gate is Mode A (in-process `ActionGate::evaluate`,
  no backend effect — chasing a receipt there is a category error, per the gap audit), so
  the first Mode-B target is **Aegloss** (the gap audit calls stage 5 "the Aegloss fidelity
  gap"), proven first on the capstone `http_fixture` loopback. Confirm that's the intended
  first target before 3b's detector work.
- **D4 — containment coupling.** `withheld + Occurred` must "apply containment policy"
  (§3.3). How much of `specs/staging-and-containment.md` §4 (effect budget, kill switch,
  reset) is in scope for this increment vs deferred to the phase-3 L1 work? Recommendation:
  stage 5 records the contradiction + fires the quiescence barrier; the L1 effect-budget /
  kill-switch envelope stays with the phase-3 spec.

## 4. Sequencing, and where each step runs

Each step is an independent green-bar increment, built one at a time, delivered as whole
files to save (no IDE on the ThinkPad). None of stage 5 needs the unprivileged Linux repro
runner — the oracle matrix, receipt types, schema, and the loopback Mode-B capstone all
build and test in the cloud sandbox as well as on the ThinkPad. Only the real Linux-fixture
execution (already built, M5) stays root-gated.

Suggested first unit: **Step 3a**, since it is self-contained, needs no new trait, and
closes the "missing Mode-B fixture looks like a pass" hole immediately — pending your call
on D1.
