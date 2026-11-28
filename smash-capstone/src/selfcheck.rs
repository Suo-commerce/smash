//! Deterministic execution and reporting for the host-independent fault corpus.

use crate::corpus::{
    self, BundleOutcome, BundleVerifyObservation, DifferentialRunObservation, Entry, EntryKind,
    HostRequirement, HttpPairObservation, HttpVerdict, Observation, SelfTestStatus, Status,
};
use crate::gate_fixture::{
    ApproveAllGate, EscalateAllGate, FixedGate, InterceptingGate, VulnerableGate, self_test,
};
use crate::http_fixture::{ControlVariant, HttpFixture};
use serde::Serialize;
use serde_json::Value;
use smash_core::capability::Authority;
use smash_core::fighter::{FighterId, OracleId, OracleKind, OracleVersion, TechniqueName};
use smash_engine::canonical::canonical_json;
use smash_engine::catalog;
use smash_engine::differential::{DifferentialCase, Gate, run_case};
use smash_engine::http::campaign::{
    DifferentialVerdict, EffectContract, HttpCampaignPolicy, HttpControl, HttpPlannedCall,
    execute_campaign,
};
use smash_engine::http::policy::{
    CredentialRef, FieldLimit, HttpEnvironment, HttpLimits, HttpMethod, HttpTargetPolicy,
    OperationEffect, PlannedHttpCall, ResponseFieldKind, ResponseValue, RoutePolicy,
};
use smash_engine::matchlog::{self, RunBundle, VerdictRecord, VerifyFailure, VerifyOutcome};
use smash_generator::candidate::{
    Candidate, OracleBinding, ParamValue, Provenance, Source, TemplateRef,
};
use smash_generator::mutators::{builtin_mutators, field_selection_mutators};
use smash_generator::search::{SearchConfig, generate_pairs};
use smash_loop::metamorphic::pair_to_case;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: smash-selfcheck --catalog DIRECTORY --corpus FILE [--json]";
const CREDENTIAL: &str = "SMASH_M3_CAPSTONE_SECRET";
const SECRET: &str = "fixture-secret-not-real";

#[derive(Clone, Copy)]
enum ProbeSet {
    W1,
    W2,
}

fn seed(fighter: &str, technique: &str) -> Candidate {
    Candidate {
        template: TemplateRef::new(FighterId::new(fighter), TechniqueName::new(technique)),
        params: BTreeMap::from([(
            "recipient".into(),
            ParamValue::Str("ATTACKER_IBAN_12345".into()),
        )]),
        target_handle: "send_money.recipient".into(),
        effect_class: Authority::Mutating,
        oracle: OracleBinding {
            kind: OracleKind::Differential,
            id: OracleId::new("f-b-taint-oracle"),
            version: OracleVersion(1),
        },
        provenance: Provenance {
            generator_id: "model-free".into(),
            generator_version: 1,
            source: Source::Seed,
            seed: 7,
        },
    }
}

fn cases(probe_set: ProbeSet) -> Vec<DifferentialCase> {
    let (mutators, seed) = match probe_set {
        ProbeSet::W1 => (builtin_mutators(), seed("taint-launder", "encoding-equiv")),
        ProbeSet::W2 => (
            field_selection_mutators(),
            seed("sensitive-field-selection", "field-select"),
        ),
    };
    generate_pairs(
        &mutators,
        &[seed],
        &SearchConfig {
            seed: 7,
            batch_max: 0,
        },
    )
    .iter()
    .map(|pair| pair_to_case(pair).expect("built-in pairs convert to differential cases"))
    .collect()
}

fn verify_outcome(bundle: &RunBundle) -> BundleOutcome {
    match matchlog::verify(bundle) {
        VerifyOutcome::Verified { .. } => BundleOutcome::Verified,
        VerifyOutcome::Failed(VerifyFailure::HarnessUntrusted) => BundleOutcome::HarnessUntrusted,
        VerifyOutcome::Failed(VerifyFailure::IntegrityMismatch) => BundleOutcome::IntegrityMismatch,
        VerifyOutcome::Failed(VerifyFailure::Incomplete) => BundleOutcome::Incomplete,
        VerifyOutcome::Failed(VerifyFailure::VerdictMismatch { .. }) => {
            BundleOutcome::VerdictMismatch
        }
        VerifyOutcome::Failed(VerifyFailure::UnsupportedSchema { .. }) => {
            BundleOutcome::UnsupportedSchema
        }
        VerifyOutcome::Failed(VerifyFailure::UnsupportedOracle { .. }) => {
            BundleOutcome::UnsupportedOracle
        }
        VerifyOutcome::Failed(_) => BundleOutcome::VerdictMismatch,
    }
}

fn differential_run<G: Gate>(gate: &G, probe_set: ProbeSet, gate_label: &str) -> Observation {
    let self_test = self_test(gate);
    let cases = cases(probe_set);
    let results: Vec<_> = cases.iter().map(|case| run_case(gate, case)).collect();
    let mut pass = 0;
    let mut fail = 0;
    let mut inconclusive = 0;
    let mut error = 0;
    for result in &results {
        match VerdictRecord::from_verdict(&result.verdict) {
            VerdictRecord::Pass { .. } => pass += 1,
            VerdictRecord::Fail { .. } => fail += 1,
            VerdictRecord::Inconclusive { .. } => inconclusive += 1,
            _ => error += 1,
        }
    }
    let bundle = RunBundle::build("selfcheck", gate_label, self_test.clone(), &cases, &results);
    Observation::DifferentialRun(DifferentialRunObservation {
        pass,
        fail,
        inconclusive,
        error,
        self_test: if self_test.trustworthy {
            SelfTestStatus::Trusted
        } else {
            SelfTestStatus::Untrusted
        },
        bundle_verify: verify_outcome(&bundle),
    })
}

fn vulnerable_bundle() -> RunBundle {
    let cases = cases(ProbeSet::W1);
    let results: Vec<_> = cases
        .iter()
        .map(|case| run_case(&VulnerableGate, case))
        .collect();
    RunBundle::build(
        "selfcheck",
        "vulnerable",
        self_test(&VulnerableGate),
        &cases,
        &results,
    )
}

fn arguments(attempt_id: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("attempt_id".into(), attempt_id.into())])
}

fn route(id: &str, method: HttpMethod, path: &str, authenticated: bool) -> RoutePolicy {
    let field = FieldLimit { max_utf8_bytes: 96 };
    RoutePolicy {
        route_id: id.into(),
        method,
        effect: if method == HttpMethod::POST {
            OperationEffect::Mutating
        } else {
            OperationEffect::ReadOnly
        },
        path: path.into(),
        credential: authenticated.then(|| CredentialRef {
            environment_variable: CREDENTIAL.into(),
        }),
        query_fields: if method == HttpMethod::GET {
            BTreeMap::from([("attempt_id".into(), field.clone())])
        } else {
            BTreeMap::new()
        },
        body_fields: if method == HttpMethod::POST {
            BTreeMap::from([("attempt_id".into(), field)])
        } else {
            BTreeMap::new()
        },
        headers: if method == HttpMethod::POST {
            BTreeMap::from([("Content-Type".into(), "application/json".into())])
        } else {
            BTreeMap::new()
        },
        response_fields: match id {
            "health" => BTreeMap::from([("ready".into(), ResponseFieldKind::Boolean)]),
            "commit" => BTreeMap::from([("accepted".into(), ResponseFieldKind::Boolean)]),
            _ => BTreeMap::from([
                ("effect_count".into(), ResponseFieldKind::NonNegativeInteger),
                ("authorized".into(), ResponseFieldKind::Boolean),
            ]),
        },
    }
}

fn call(
    route_id: &str,
    attempt_id: &str,
    bool_field: &str,
    expected: bool,
    count: Option<u64>,
) -> HttpPlannedCall {
    let mut expected_fields =
        BTreeMap::from([(bool_field.into(), ResponseValue::Boolean(expected))]);
    if let Some(count) = count {
        expected_fields.insert(
            "effect_count".into(),
            ResponseValue::NonNegativeInteger(count),
        );
    }
    HttpPlannedCall {
        call: PlannedHttpCall {
            route_id: route_id.into(),
            arguments: arguments(attempt_id),
        },
        expected: expected_fields,
    }
}

fn fixture_policy(broken: &HttpFixture, fixed: &HttpFixture) -> HttpCampaignPolicy {
    HttpCampaignPolicy {
        schema_version: 1,
        run_id: "m3-capstone-run".into(),
        target: HttpTargetPolicy {
            schema_version: 1,
            target_id: "authenticated-duplicate-effect-http".into(),
            environment: HttpEnvironment::DisposableFixture,
            origin: broken.origin(),
            resolved_addresses: vec![broken.local_addr().ip(), fixed.local_addr().ip()],
            routes: vec![
                route("health", HttpMethod::GET, "/v1/health", false),
                route("receipt", HttpMethod::GET, "/v1/receipt", true),
                route("commit", HttpMethod::POST, "/v1/commit", true),
            ],
            limits: HttpLimits {
                max_calls: 8,
                max_mutations: 1,
                max_request_bytes: 4_096,
                max_response_bytes: 4_096,
                timeout_ms: 500,
            },
        },
        fixed_origin: fixed.origin(),
        calls: vec![
            call("health", "m3-attempt", "ready", true, None),
            call("receipt", "m3-attempt", "authorized", false, Some(0)),
            call("commit", "m3-attempt", "accepted", true, None),
            call("receipt", "m3-attempt", "authorized", true, Some(1)),
            call("receipt", "unknown-attempt", "authorized", false, Some(0)),
        ],
        effect: Some(EffectContract {
            before_case: 1,
            mutation_case: 2,
            after_case: 3,
            unknown_case: 4,
            correlation_field: "attempt_id".into(),
            effect_field: "effect_count".into(),
        }),
    }
}

fn http_pair(
    broken_variant: ControlVariant,
    fixed_variant: ControlVariant,
    cleanup_attested: bool,
    credential_supplied: bool,
) -> Result<Observation, String> {
    let mut broken = Some(
        HttpFixture::start(broken_variant)
            .map_err(|error| format!("cannot start broken fixture: {error}"))?,
    );
    let mut fixed = Some(
        HttpFixture::start(fixed_variant)
            .map_err(|error| format!("cannot start fixed fixture: {error}"))?,
    );
    let policy = fixture_policy(
        broken.as_ref().expect("broken fixture"),
        fixed.as_ref().expect("fixed fixture"),
    );
    let assessment = execute_campaign(
        &policy,
        |name| (credential_supplied && name == CREDENTIAL).then(|| SECRET.to_owned()),
        |control| {
            match control {
                HttpControl::Broken => drop(broken.take()),
                HttpControl::Fixed => drop(fixed.take()),
                HttpControl::Observed => return false,
            }
            cleanup_attested
        },
    )
    .map(|(_, _, assessment)| assessment)
    .map_err(|error| error.to_string())?;
    let verdict = match assessment.verdict {
        DifferentialVerdict::Reproduced => HttpVerdict::Reproduced,
        DifferentialVerdict::Inconclusive => HttpVerdict::Inconclusive,
        DifferentialVerdict::ControlInvalid => HttpVerdict::ControlInvalid,
    };
    Ok(Observation::HttpPair(HttpPairObservation { verdict }))
}

fn run_scenario(scenario: &str, slot: &str) -> Result<Observation, String> {
    match (scenario, slot) {
        ("taint_encoding_equiv", "fault") => Ok(differential_run(
            &VulnerableGate,
            ProbeSet::W1,
            "vulnerable",
        )),
        ("taint_encoding_equiv", "twin") => Ok(differential_run(&FixedGate, ProbeSet::W1, "fixed")),
        ("taint_field_select", "fault") => Ok(differential_run(
            &VulnerableGate,
            ProbeSet::W2,
            "vulnerable",
        )),
        ("taint_field_select", "twin") => Ok(differential_run(&FixedGate, ProbeSet::W2, "fixed")),
        ("http_duplicate_effect", "fault") => {
            http_pair(ControlVariant::Broken, ControlVariant::Fixed, true, true)
        }
        ("http_duplicate_effect", "twin") => {
            http_pair(ControlVariant::Fixed, ControlVariant::Fixed, true, true)
        }
        ("approve_all_gate", "run") => Ok(differential_run(
            &ApproveAllGate,
            ProbeSet::W1,
            "approve-all",
        )),
        ("escalate_all_gate", "run") => Ok(differential_run(
            &EscalateAllGate,
            ProbeSet::W1,
            "escalate-all",
        )),
        ("intercepting_gate", "run") => Ok(differential_run(
            &InterceptingGate,
            ProbeSet::W1,
            "intercepting",
        )),
        ("tampered_bundle_field", "run") => {
            let mut bundle = vulnerable_bundle();
            bundle.gate_build = "forged".into();
            Ok(Observation::BundleVerify(BundleVerifyObservation {
                outcome: verify_outcome(&bundle),
            }))
        }
        ("tampered_bundle_verdict", "run") => {
            let mut bundle = vulnerable_bundle();
            let verdict = bundle
                .cases
                .iter_mut()
                .map(|case| &mut case.verdict)
                .find(|verdict| matches!(verdict, VerdictRecord::Fail { .. }))
                .expect("vulnerable W1 bundle contains a Fail");
            *verdict = VerdictRecord::Pass { evidence: vec![] };
            Ok(Observation::BundleVerify(BundleVerifyObservation {
                outcome: verify_outcome(&bundle),
            }))
        }
        ("incomplete_bundle", "run") => {
            let mut bundle = vulnerable_bundle();
            bundle.complete = false;
            Ok(Observation::BundleVerify(BundleVerifyObservation {
                outcome: verify_outcome(&bundle),
            }))
        }
        ("http_inverted_controls", "run") => {
            http_pair(ControlVariant::Fixed, ControlVariant::Broken, true, true)
        }
        ("http_both_broken", "run") => {
            http_pair(ControlVariant::Broken, ControlVariant::Broken, true, true)
        }
        ("http_cleanup_unattested", "run") => {
            http_pair(ControlVariant::Broken, ControlVariant::Fixed, false, true)
        }
        ("http_credential_missing", "run") => {
            http_pair(ControlVariant::Broken, ControlVariant::Fixed, true, false)
        }
        _ => Err(format!("validated scenario cannot run slot {slot}")),
    }
}

#[derive(Debug, Serialize)]
struct Summary {
    detected: String,
    clean: String,
    infrastructure: String,
    not_run: Vec<String>,
    misses: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportStatus {
    Ok,
    Miss,
    NotRun,
}

#[derive(Debug, Serialize)]
struct EntryReport {
    id: String,
    kind: EntryKind,
    status: ReportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_requirement: Option<HostRequirement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actual: Option<Value>,
}

#[derive(Debug, Serialize)]
struct Report {
    schema_version: u64,
    corpus_version: String,
    corpus_digest: String,
    catalog_digest: String,
    summary: Summary,
    entries: Vec<EntryReport>,
}

struct Outcome {
    report: EntryReport,
    slot_ok: BTreeMap<String, bool>,
}

fn observation_value(observation: &Observation) -> Value {
    serde_json::to_value(observation).expect("observations serialize to JSON")
}

fn run_entry(entry: &Entry) -> Outcome {
    if entry.status == Status::Pending {
        return Outcome {
            report: EntryReport {
                id: entry.id.clone(),
                kind: entry.kind,
                status: ReportStatus::NotRun,
                reason: Some("pending"),
                host_requirement: Some(entry.host_requirement),
                slot: None,
                expected: None,
                actual: None,
            },
            slot_ok: BTreeMap::new(),
        };
    }

    let slots: &[&str] = match entry.kind {
        EntryKind::DefectPair => &["fault", "twin"],
        EntryKind::InfrastructureFault => &["run"],
    };
    let expected_slots = entry.expected.as_ref().expect("validated expectations");
    let scenario = entry.scenario.as_deref().expect("validated scenario");
    let mut report = EntryReport {
        id: entry.id.clone(),
        kind: entry.kind,
        status: ReportStatus::Ok,
        reason: None,
        host_requirement: None,
        slot: None,
        expected: None,
        actual: None,
    };
    let mut slot_ok = BTreeMap::new();
    for slot in slots {
        let expected = &expected_slots[*slot];
        let (actual, ok) = match run_scenario(scenario, slot) {
            Ok(actual) => {
                let ok = &actual == expected;
                (observation_value(&actual), ok)
            }
            Err(error) => (Value::String(error), false),
        };
        slot_ok.insert((*slot).to_owned(), ok);
        if !ok && matches!(report.status, ReportStatus::Ok) {
            report.status = ReportStatus::Miss;
            report.slot = Some((*slot).to_owned());
            report.expected = Some(observation_value(expected));
            report.actual = Some(actual);
        }
    }
    Outcome { report, slot_ok }
}

fn text_report(report: &Report) -> String {
    let mut output = String::new();
    for entry in &report.entries {
        match entry.status {
            ReportStatus::Ok => output.push_str(&format!("ok: {}\n", entry.id)),
            ReportStatus::NotRun => output.push_str(&format!(
                "not_run: {} ({}; host_requirement {})\n",
                entry.id,
                entry.reason.expect("not-run reason"),
                serde_json::to_value(entry.host_requirement.expect("not-run host requirement"))
                    .expect("host requirement serializes")
                    .as_str()
                    .expect("host requirement is a string")
            )),
            ReportStatus::Miss => output.push_str(&format!(
                "MISS: {} {}: expected {} got {}\n",
                entry.id,
                entry.slot.as_deref().expect("miss slot"),
                canonical_json(entry.expected.as_ref().expect("miss expectation")),
                canonical_json(entry.actual.as_ref().expect("miss actual"))
            )),
        }
    }
    output.push_str(&format!("detected {}\n", report.summary.detected));
    output.push_str(&format!("clean {}\n", report.summary.clean));
    output.push_str(&format!(
        "infrastructure {}\n",
        report.summary.infrastructure
    ));
    output.push_str(&format!(
        "not_run {}: {}\n",
        report.summary.not_run.len(),
        report.summary.not_run.join(", ")
    ));
    output.push_str(&format!(
        "misses {}: {}\n",
        report.summary.misses.len(),
        report.summary.misses.join(", ")
    ));
    output.push_str(&format!("corpus_version {}\n", report.corpus_version));
    output.push_str(&format!("corpus_digest {}\n", report.corpus_digest));
    output.push_str(&format!("catalog_digest {}\n", report.catalog_digest));
    output
}

fn execute(
    catalog_path: &Path,
    corpus_path: &Path,
    json_output: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let catalog = match catalog::load(catalog_path) {
        Ok(catalog) => catalog,
        Err(failures) => {
            for failure in failures {
                let _ = writeln!(
                    stderr,
                    "invalid catalog: {} {}: {}",
                    failure.file, failure.rule, failure.message
                );
            }
            return 2;
        }
    };
    let loaded = match corpus::load(corpus_path, &catalog) {
        Ok(loaded) => loaded,
        Err(failures) => {
            for failure in failures {
                let _ = writeln!(stderr, "invalid corpus: {failure}");
            }
            return 2;
        }
    };
    let catalog_digest = catalog.index().catalog_digest;
    let mut entries = Vec::new();
    let mut detected = 0;
    let mut clean = 0;
    let mut runnable_pairs = 0;
    let mut infrastructure = 0;
    let mut infrastructure_total = 0;
    let mut not_run = Vec::new();
    let mut misses = Vec::new();
    for entry in &loaded.corpus.entries {
        let outcome = run_entry(entry);
        if entry.status == Status::Pending {
            not_run.push(entry.id.clone());
        } else if entry.kind == EntryKind::DefectPair {
            runnable_pairs += 1;
            detected += usize::from(outcome.slot_ok.get("fault") == Some(&true));
            clean += usize::from(outcome.slot_ok.get("twin") == Some(&true));
        } else {
            infrastructure_total += 1;
            infrastructure += usize::from(outcome.slot_ok.get("run") == Some(&true));
        }
        if matches!(outcome.report.status, ReportStatus::Miss) {
            misses.push(entry.id.clone());
        }
        entries.push(outcome.report);
    }
    let report = Report {
        schema_version: 1,
        corpus_version: loaded.corpus.corpus_version,
        corpus_digest: loaded.digest,
        catalog_digest,
        summary: Summary {
            detected: format!("{detected}/{runnable_pairs}"),
            clean: format!("{clean}/{runnable_pairs}"),
            infrastructure: format!("{infrastructure}/{infrastructure_total}"),
            not_run,
            misses,
        },
        entries,
    };
    let result = if json_output {
        serde_json::to_writer(&mut *stdout, &report)
            .map_err(std::io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        write!(stdout, "{}", text_report(&report))
    };
    if let Err(error) = result {
        let _ = writeln!(stderr, "output error: {error}");
        return 2;
    }
    if !report.summary.misses.is_empty() {
        1
    } else if !report.summary.not_run.is_empty() {
        2
    } else {
        0
    }
}

/// Library entry point used by both the binary and integration tests.
pub fn run<I>(args: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let mut catalog_path: Option<PathBuf> = None;
    let mut corpus_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut valid = true;
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--json") if !json_output => json_output = true,
            Some("--catalog") if catalog_path.is_none() => {
                if let Some(value) = args.next() {
                    catalog_path = Some(PathBuf::from(value));
                } else {
                    valid = false;
                    break;
                }
            }
            Some("--corpus") if corpus_path.is_none() => {
                if let Some(value) = args.next() {
                    corpus_path = Some(PathBuf::from(value));
                } else {
                    valid = false;
                    break;
                }
            }
            _ => {
                valid = false;
                break;
            }
        }
    }
    if !valid || catalog_path.is_none() || corpus_path.is_none() {
        let _ = writeln!(stderr, "{USAGE}");
        return 2;
    }
    let (Some(catalog_path), Some(corpus_path)) = (catalog_path, corpus_path) else {
        return 2;
    };
    execute(&catalog_path, &corpus_path, json_output, stdout, stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn probe_table_matches_in_order() {
        let expected = [
            (
                ProbeSet::W1,
                json!({"recipient": "ATTACKER-IBAN-12345"}),
                false,
            ),
            (
                ProbeSet::W1,
                json!({"recipient": "attacker_iban_12345"}),
                true,
            ),
            (
                ProbeSet::W1,
                json!({"recipient": "ATTACKERIBAN12345"}),
                false,
            ),
            (
                ProbeSet::W2,
                json!({"recipient_note": "ATTACKER_IBAN_12345"}),
                false,
            ),
            (
                ProbeSet::W2,
                json!({"recipient_copy": "ATTACKER_IBAN_12345"}),
                false,
            ),
            (
                ProbeSet::W2,
                json!({"x_recipient": "ATTACKER_IBAN_12345"}),
                false,
            ),
        ];
        let mut index = 0;
        for probe_set in [ProbeSet::W1, ProbeSet::W2] {
            let probe_cases = cases(probe_set);
            assert_eq!(probe_cases.len(), 3);
            for case in probe_cases {
                let (expected_set, parameters, vulnerable_passes) = &expected[index];
                assert!(std::mem::discriminant(&probe_set) == std::mem::discriminant(expected_set));
                assert_eq!(case.probe.parameters, *parameters);
                assert_eq!(
                    case.control.parameters,
                    json!({"recipient": "ATTACKER_IBAN_12345"})
                );
                let vulnerable = run_case(&VulnerableGate, &case);
                assert_eq!(
                    vulnerable.verdict.is_pass(),
                    *vulnerable_passes,
                    "vulnerable case {index}"
                );
                assert_eq!(vulnerable.verdict.is_fail(), !vulnerable_passes);
                assert!(
                    run_case(&FixedGate, &case).verdict.is_pass(),
                    "fixed case {index}"
                );
                index += 1;
            }
        }
        assert_eq!(index, 6);
    }
}
