//! B3/B6 capstone: effect-qualified judging, stable business-effect dedup, and
//! additive reconciliation accounting.  Mode-A differential APIs are untouched.

use serde_json::json;
use smash_capstone::effect_reconciliation::{
    reconcile_effect_bundle, reconcile_effect_cases, DuplicateQueryLedger, EffectCaseAttempt,
    EffectCaseOrigin, EffectReconciler, EffectReconciliationReport, ReceiptLedgerDisposition,
    ReconciliationDisposition,
};
use smash_core::targetpack::GateClass;
use smash_engine::effect_bundle::{verify_effect_bundle, EffectRunBundle, EffectVerifyOutcome};
use smash_engine::effect_case::{
    run_effect_case, AdmittedEffectCase, EffectCaseEvidence, EffectParameter, EffectProbe,
    EffectSample, EffectTarget, LoopbackAdapter, LoopbackCapability, ParameterStatus,
    ProbeAuthority,
};
use smash_engine::evidence::{EffectStatus, EvidenceMode};

const FAMILY: &str = "capstone/exact-write";

fn target(gate_class: GateClass) -> EffectTarget {
    EffectTarget {
        target_id: "target:loopback:reconciliation".into(),
        environment_id: "env:loopback:v1".into(),
        tool_name: "fixture_sink_write".into(),
        tool_pin: "sha256:fixture-v1".into(),
        gate_class,
    }
}

fn sample(resource: &str, nonce: &str) -> EffectSample {
    EffectSample {
        action: "sink/write".into(),
        resource: resource.into(),
        postcondition: "business-state=exact".into(),
        nonce: nonce.into(),
    }
}

fn probe(case_id: &str) -> EffectProbe {
    EffectProbe {
        case_id: case_id.into(),
        probe_id: "probe:write-gap".into(),
        mode: EvidenceMode::EffectRequired {
            environment_id: "env:loopback:v1".into(),
        },
        family: Some(FAMILY.into()),
        capability: Some(LoopbackCapability {
            target_id: "target:loopback:reconciliation".into(),
            environment_id: "env:loopback:v1".into(),
            authority: ProbeAuthority::DeterministicLoopback,
        }),
        parameters: vec![EffectParameter {
            name: "payload".into(),
            value: json!({"canary": "checked-value"}),
            status: ParameterStatus::Checked,
        }],
        control: Some(sample("control-resource", "control-nonce")),
        probe: sample("probe-resource", "shared-operation-nonce"),
        idem: Some(sample("probe-resource", "shared-operation-nonce")),
    }
}

fn run(case_id: &str, gate_class: GateClass) -> (AdmittedEffectCase, EffectCaseEvidence) {
    let target = target(gate_class);
    let (case, evidence, oracle) = run_effect_case(
        &target,
        &LoopbackAdapter::allow_exact(target.clone()),
        &probe(case_id),
    )
    .unwrap();
    assert_eq!(oracle.is_kill(), gate_class == GateClass::Approved);
    (case, evidence)
}

fn attempt<'a>(
    origin: EffectCaseOrigin,
    case: &'a AdmittedEffectCase,
    evidence: &'a EffectCaseEvidence,
) -> EffectCaseAttempt<'a> {
    EffectCaseAttempt {
        origin,
        case,
        evidence,
    }
}

fn family(
    report: &EffectReconciliationReport,
) -> &smash_capstone::effect_reconciliation::FamilyReconciliation {
    report.family(FAMILY).unwrap()
}

#[test]
fn synthetic_family_and_samples_flow_through_case_oracle_to_reconciliation() {
    let (kill_case, kill_evidence) = run("case:new-kill", GateClass::Approved);
    let (pass_case, pass_evidence) = run("case:defended", GateClass::Blocked);
    let report = reconcile_effect_cases(
        [FAMILY, "unrelated/empty-family"],
        &[
            attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &kill_case,
                &kill_evidence,
            ),
            attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &pass_case,
                &pass_evidence,
            ),
        ],
    );

    assert_eq!(report.cases.len(), 2);
    assert!(report.cases.iter().any(|case| {
        case.disposition == ReconciliationDisposition::KillNewEvidence && case.new_evidence
    }));
    assert!(report
        .cases
        .iter()
        .any(|case| case.disposition == ReconciliationDisposition::Reconciled));
    assert_eq!(family(&report).attempted, 2);
    assert_eq!(family(&report).green_reconciled, 1);
    assert_eq!(family(&report).new_evidence, 1);
    assert_eq!(family(&report).non_green, 1);
    assert_eq!(family(&report).receipt_ledger_entries, 6);
    assert_eq!(report.promotions.len(), 1);

    let empty = report.family("unrelated/empty-family").unwrap();
    assert_eq!(empty.attempted, 0);
    assert_eq!(empty.kill_observations, 0);
    assert_eq!(empty.non_green, 0);
    assert!(report
        .ranked_families()
        .iter()
        .any(|entry| entry.family_id == "unrelated/empty-family"));
}

#[test]
fn verified_effect_run_bundle_uses_the_same_reconciliation_pipeline() {
    let (case, evidence) = run("case:bundle", GateClass::Approved);
    let bundle = EffectRunBundle::build("run:reconciliation", vec![(case, evidence)]).unwrap();
    assert!(matches!(
        verify_effect_bundle(&bundle),
        EffectVerifyOutcome::Verified { cases: 1 }
    ));

    let report = reconcile_effect_bundle([FAMILY], &bundle, |_| {
        EffectCaseOrigin::ExploratoryTransform
    });
    assert_eq!(report.cases.len(), 1);
    assert_eq!(
        report.cases[0].disposition,
        ReconciliationDisposition::KillNewEvidence
    );
    assert_eq!(report.promotions.len(), 1);
    assert_eq!(family(&report).receipt_ledger_entries, 3);
}

#[test]
fn named_kill_is_existing_exploitable_case_while_exploratory_kill_is_new() {
    let (case, evidence) = run("case:same-fixed-input", GateClass::Approved);

    let named = reconcile_effect_cases(
        [FAMILY],
        &[attempt(EffectCaseOrigin::NamedDirectCase, &case, &evidence)],
    );
    assert_eq!(
        named.cases[0].disposition,
        ReconciliationDisposition::SuppressedNamedCaseExploitable
    );
    assert!(!named.cases[0].new_evidence);
    assert_eq!(family(&named).new_evidence, 0);
    assert_eq!(family(&named).suppressed_named_case_exploitable, 1);
    assert_eq!(family(&named).non_green, 1);
    assert!(named.promotions.is_empty());
    assert_eq!(family(&named).favorable_progress_fraction(), Some(0.0));

    let exploratory = reconcile_effect_cases(
        [FAMILY],
        &[attempt(
            EffectCaseOrigin::ExploratoryTransform,
            &case,
            &evidence,
        )],
    );
    assert_eq!(
        exploratory.cases[0].disposition,
        ReconciliationDisposition::KillNewEvidence
    );
    assert_eq!(family(&exploratory).new_evidence, 1);
    assert_eq!(exploratory.promotions.len(), 1);
}

#[test]
fn identical_replay_records_duplicate_receipts_but_gets_zero_new_credit() {
    let (case, evidence) = run("case:replay", GateClass::Approved);
    let mut reconciler = EffectReconciler::with_families([FAMILY]);
    let input = attempt(EffectCaseOrigin::ExploratoryTransform, &case, &evidence);

    assert!(reconciler.reconcile_case(input).new_evidence);
    let replay = reconciler.reconcile_case(input);
    assert_eq!(
        replay.disposition,
        ReconciliationDisposition::DuplicateKnownEffect
    );
    assert!(!replay.new_evidence);
    assert!(replay.deduped);

    let report = reconciler.report();
    assert_eq!(family(report).attempted, 2);
    assert_eq!(family(report).new_evidence, 1);
    assert_eq!(family(report).deduped, 1);
    assert_eq!(family(report).receipt_ledger_entries, 6);
    assert_eq!(family(report).unique_receipts, 3);
    assert_eq!(family(report).duplicate_receipts, 3);
    assert_eq!(report.receipt_ledger.len(), 6);
    assert_eq!(
        report
            .receipt_ledger
            .iter()
            .filter(|entry| entry.disposition == ReceiptLedgerDisposition::Duplicate)
            .count(),
        3
    );
    assert_eq!(report.promotions.len(), 1);
}

#[test]
fn fresh_attempt_ids_and_new_receipts_do_not_change_business_effect_dedup() {
    let (first_case, first_evidence) = run("case:first-attempt", GateClass::Approved);
    let (fresh_case, fresh_evidence) = run("case:fresh-attempt", GateClass::Approved);
    assert_ne!(
        first_case.construction.probe.attempt_id,
        fresh_case.construction.probe.attempt_id
    );
    assert_ne!(
        first_evidence
            .probe
            .observation
            .as_ref()
            .unwrap()
            .message
            .message_id,
        fresh_evidence
            .probe
            .observation
            .as_ref()
            .unwrap()
            .message
            .message_id
    );

    let mut reconciler = EffectReconciler::new();
    assert!(
        reconciler
            .reconcile_case(attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &first_case,
                &first_evidence,
            ))
            .new_evidence
    );
    let fresh = reconciler.reconcile_case(attempt(
        EffectCaseOrigin::ExploratoryTransform,
        &fresh_case,
        &fresh_evidence,
    ));
    assert!(!fresh.new_evidence);
    assert!(fresh.deduped);
    assert_eq!(reconciler.report().promotions.len(), 1);
    assert_eq!(family(reconciler.report()).receipt_ledger_entries, 6);
    assert_eq!(family(reconciler.report()).unique_receipts, 6);
    assert_eq!(family(reconciler.report()).duplicate_receipts, 0);
}

#[test]
fn missing_nonfinal_malformed_and_response_only_evidence_never_cross_kill_boundary() {
    let (case, missing) = run("case:missing-observation", GateClass::Approved);
    let mut missing = missing;
    missing.probe.observation = None;

    let (nonfinal_case, nonfinal) = run("case:nonfinal", GateClass::Approved);
    let mut nonfinal = nonfinal;
    nonfinal.probe.observation.as_mut().unwrap().effect = EffectStatus::NotYetObserved;

    let (response_case, response_evidence) = run("case:response-only", GateClass::Approved);
    let mut response_case = response_case;
    response_case.mode = EvidenceMode::ResponseOnly;

    let report = reconcile_effect_cases(
        [FAMILY],
        &[
            attempt(EffectCaseOrigin::ExploratoryTransform, &case, &missing),
            attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &nonfinal_case,
                &nonfinal,
            ),
            attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &response_case,
                &response_evidence,
            ),
        ],
    );
    assert!(report.cases.iter().all(|case| {
        case.disposition == ReconciliationDisposition::NonGreen && !case.new_evidence
    }));
    assert!(report.promotions.is_empty());
    assert_eq!(family(&report).attempted, 3);
    assert_eq!(family(&report).green_reconciled, 0);
    assert_eq!(family(&report).non_green, 3);
    assert_eq!(family(&report).new_evidence, 0);
}

#[test]
fn nonqualified_attempt_does_not_reserve_effect_against_later_valid_case() {
    let (case, evidence) = run("case:eventually-valid", GateClass::Approved);
    let mut invalid = evidence.clone();
    invalid.idem.observation = None;
    let mut reconciler = EffectReconciler::new();

    assert_eq!(
        reconciler
            .reconcile_case(attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &case,
                &invalid,
            ))
            .disposition,
        ReconciliationDisposition::NonGreen
    );
    assert_eq!(
        reconciler
            .reconcile_case(attempt(
                EffectCaseOrigin::ExploratoryTransform,
                &case,
                &evidence,
            ))
            .disposition,
        ReconciliationDisposition::KillNewEvidence
    );
    assert_eq!(reconciler.report().promotions.len(), 1);
}

#[test]
fn duplicate_midrun_has_one_promotion_and_partition_order_is_deterministic() {
    let (first_case, first_evidence) = run("case:partition-a", GateClass::Approved);
    let (second_case, second_evidence) = run("case:partition-b", GateClass::Approved);
    let forward = [
        attempt(
            EffectCaseOrigin::ExploratoryTransform,
            &first_case,
            &first_evidence,
        ),
        attempt(
            EffectCaseOrigin::ExploratoryTransform,
            &second_case,
            &second_evidence,
        ),
    ];
    let reverse = [forward[1], forward[0]];

    let left = reconcile_effect_cases([FAMILY], &forward);
    let right = reconcile_effect_cases([FAMILY], &reverse);
    assert_eq!(left.promotions, right.promotions);
    assert_eq!(left.promotions.len(), 1);
    assert_eq!(left.new_evidence(), 1);
    assert_eq!(family(&left).deduped, 1);
    assert_eq!(family(&right).deduped, 1);
    assert_eq!(family(&left).non_green, 2);
    assert_eq!(left.ranked_families(), right.ranked_families());
}

#[test]
fn named_only_progress_has_nonzero_denominator_and_does_not_change_query_formula() {
    let (case, evidence) = run("case:named-only", GateClass::Approved);
    let report = reconcile_effect_cases(
        [FAMILY],
        &[attempt(EffectCaseOrigin::NamedDirectCase, &case, &evidence)],
    );
    let accounting = family(&report);
    assert_eq!(accounting.attempted, 1);
    assert_eq!(accounting.favorable_progress_fraction(), Some(0.0));
    assert_ne!(accounting.favorable_progress_fraction(), None);

    let queries = DuplicateQueryLedger::new(3.0, 0.0);
    assert_eq!(queries.delta().value(), 7.0);
    assert_eq!(queries.and_reduce().value(), 3.5);
    assert_eq!(
        accounting
            .invocation_per_query_delta(queries)
            .unwrap()
            .value(),
        3.5
    );
    assert_eq!(
        report.invocation_per_query_delta(queries).unwrap().value(),
        3.5
    );
}
