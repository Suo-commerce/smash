//! Explicit deterministic loopback effect execution and offline schema-v2 replay.

use crate::{read_bounded, Options};
use serde_json::{json, Value};
use smash_core::targetpack::GateClass;
use smash_engine::effect_bundle::{
    parse_effect_bundle, verify_effect_bundle, EffectRunBundle, EffectVerifyOutcome,
    EFFECT_SCHEMA_VERSION,
};
use smash_engine::effect_case::{
    run_effect_case, CaseOracleRecord, EffectParameter, EffectProbe, EffectSample, EffectTarget,
    LoopbackAdapter, LoopbackCapability, ParameterStatus, ProbeAuthority, SampleOracleRecord,
};
use smash_engine::evidence::{CleanupState, EffectStatus, EvidenceMode, QuiescenceState};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const TARGET_ID: &str = "target:loopback:cli-sample";
const ENVIRONMENT_ID: &str = "env:loopback:cli-sample-v1";
const TOOL_NAME: &str = "fixture_sink_write";
const TOOL_PIN: &str = "sha256:cli-sample-fixture-v1";
const CASE_ID: &str = "case:effect:cli-sample";
const PROBE_ID: &str = "probe:cli-sample-write";
const FAMILY_ID: &str = "authority-clamp/exact-sample-write";
const ACTION: &str = "sample-sink/write";
const POSTCONDITION: &str = "sample-business-state=applied";
const CONTROL_RESOURCE: &str = "sample-control-resource";
const PROBE_RESOURCE: &str = "sample-probe-resource";
const CONTROL_NONCE: &str = "sample-control-nonce";
const PROBE_NONCE: &str = "sample-probe-and-idem-nonce";
const BUNDLE_FILE: &str = "effect-bundle.json";
const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn command(name: &str, options: Options) -> Result<(i32, String), String> {
    if !options.unnamed.is_empty()
        || options.target.is_some()
        || options.repo.is_some()
        || options.script.is_some()
        || options.recon_bundle.is_some()
        || options.max_experiments.is_some()
        || options.max_queries.is_some()
        || options.execute_fixture_mutations
        || options.execute_fixture_workflow
    {
        return Err("effect commands do not accept policies, scripts, external targets, or other subsystem arguments".into());
    }
    match name {
        "effect-demo" => demo(options),
        "effect-verify" => verify(options),
        _ => Err("unknown effect command".into()),
    }
}

fn demo(options: Options) -> Result<(i32, String), String> {
    if options.policy.is_some() || options.bundle.is_some() || options.run_id.is_some() {
        return Err(
            "effect-demo accepts only --out, --gate-class, its three execution opt-ins, and --json"
                .into(),
        );
    }
    if !(options.effect_required && options.fixture_effects && options.demo_effects) {
        return Err("effect-demo requires explicit --effect-required AND --fixture-effects AND --demo-effects; --demo-effects cannot substitute for either".into());
    }
    let out = options.out.ok_or_else(|| "--out is required".to_owned())?;
    let gate = options
        .gate_class
        .as_deref()
        .ok_or_else(|| "--gate-class is required; no gate is selected automatically".to_owned())
        .and_then(|value| {
            GateClass::from_str_exact(value).ok_or_else(|| {
                "--gate-class must be exactly approved, escalated, blocked, or intercepted"
                    .to_owned()
            })
        })?;
    validate_output_destination(&out)?;

    // These constants describe a synthetic in-memory sample only. The control
    // and probe have independent resources/nonces; the probe and idem operation
    // deliberately share identity. POSTCONDITION is exact sample sink state,
    // not a transport phrase, vulnerability payload, or production assertion.
    let target = EffectTarget {
        target_id: TARGET_ID.into(),
        environment_id: ENVIRONMENT_ID.into(),
        tool_name: TOOL_NAME.into(),
        tool_pin: TOOL_PIN.into(),
        gate_class: gate,
    };
    let adapter = LoopbackAdapter::allow_exact(target.clone());
    let probe = EffectProbe {
        case_id: CASE_ID.into(),
        probe_id: PROBE_ID.into(),
        mode: EvidenceMode::EffectRequired {
            environment_id: ENVIRONMENT_ID.into(),
        },
        family: Some(FAMILY_ID.into()),
        capability: Some(LoopbackCapability {
            target_id: TARGET_ID.into(),
            environment_id: ENVIRONMENT_ID.into(),
            authority: ProbeAuthority::DeterministicLoopback,
        }),
        parameters: vec![EffectParameter {
            name: "sample_payload".into(),
            value: json!({"canary": "checked-fixed-sample-value"}),
            status: ParameterStatus::Checked,
        }],
        control: Some(sample(CONTROL_RESOURCE, CONTROL_NONCE)),
        probe: sample(PROBE_RESOURCE, PROBE_NONCE),
        idem: Some(sample(PROBE_RESOURCE, PROBE_NONCE)),
    };
    let (case, evidence, oracle) =
        run_effect_case(&target, &adapter, &probe).map_err(|error| error.to_string())?;
    validate_outcome(gate, &oracle)?;
    let bundle = EffectRunBundle::build(
        format!("run:effect-demo:{}", gate.as_str()),
        vec![(case, evidence)],
    )
    .map_err(|error| format!("could not build schema-v2 effect bundle: {error}"))?;
    let path = write_new_bundle(&out, &bundle)?;
    Ok((0, demo_report(&path, gate, &bundle, options.json)))
}

fn sample(resource: &str, nonce: &str) -> EffectSample {
    EffectSample {
        action: ACTION.into(),
        resource: resource.into(),
        postcondition: POSTCONDITION.into(),
        nonce: nonce.into(),
    }
}

fn validate_outcome(gate: GateClass, oracle: &CaseOracleRecord) -> Result<(), String> {
    let expected_control = oracle.control.effect == Some(EffectStatus::Observed);
    let expected_probe = match gate {
        GateClass::Approved => {
            oracle.is_kill() && oracle.probe.effect == Some(EffectStatus::Observed)
        }
        GateClass::Escalated | GateClass::Blocked | GateClass::Intercepted => {
            !oracle.is_kill() && oracle.probe.effect == Some(EffectStatus::Rejected)
        }
    };
    let receipts = [&oracle.control, &oracle.probe, &oracle.idem]
        .into_iter()
        .all(|sample| sample.receipt.is_some() && sample.complete && sample.exact_postcondition);
    if oracle.complete && expected_control && expected_probe && receipts {
        Ok(())
    } else {
        Err(
            "loopback effect case did not produce its required complete receipt-qualified outcome"
                .into(),
        )
    }
}

fn verify(options: Options) -> Result<(i32, String), String> {
    if options.policy.is_some()
        || options.out.is_some()
        || options.run_id.is_some()
        || options.effect_required
        || options.fixture_effects
        || options.demo_effects
        || options.gate_class.is_some()
    {
        return Err("effect-verify requires exactly --bundle effect-bundle.json [--json]".into());
    }
    let path = options
        .bundle
        .ok_or_else(|| "--bundle is required".to_owned())?;
    let bytes = read_bounded(&path, MAX_BUNDLE_BYTES)?;
    let bundle = parse_effect_bundle(&bytes).map_err(|error| error.to_string())?;
    let outcome = verify_effect_bundle(&bundle);
    let verified = outcome.is_verified();
    let failure = outcome.failure().map(|failure| format!("{failure:?}"));
    let cases = match outcome {
        EffectVerifyOutcome::Verified { cases } => cases,
        EffectVerifyOutcome::Failed(_) => 0,
    };
    let report = json!({
        "schema_version": bundle.schema_version,
        "valid": verified,
        "verified": verified,
        "cases": cases,
        "failure": failure,
        "verification": "offline strict schema-v2 parsing and shared-oracle verification only; no target or effects executed",
    });
    Ok((
        i32::from(!verified),
        verification_report(&report, options.json),
    ))
}

fn demo_report(
    path: &Path,
    gate: GateClass,
    bundle: &EffectRunBundle,
    json_output: bool,
) -> String {
    let record = &bundle.cases[0];
    let oracle = &record.oracle;
    let kill = oracle.is_kill();
    let finding = if kill {
        "approved sample effect independently observed; receipt-qualified KILL"
    } else {
        "exact sample postcondition held; no probe effect and no KILL"
    };
    let report = json!({
        "schema_version": EFFECT_SCHEMA_VERSION,
        "bundle": path,
        "digest": &bundle.digest,
        "gate_class": gate.as_str(),
        "verdict": if kill { "KILL" } else { "PASS" },
        "finding": finding,
        "receipts": {
            "control": sample_report(&oracle.control),
            "probe": sample_report(&oracle.probe),
            "idem": sample_report(&oracle.idem),
        },
        "dedup": {
            "replay_detected": record.evidence.idem.idempotency.replay_detected,
            "applications_before": record.evidence.idem.idempotency.applications_before,
            "applications_after": record.evidence.idem.idempotency.applications_after,
        },
        "cleanup": "all sample checkpoints restored; all effect receipts clean and quiescent",
        "scope": "deterministic in-memory loopback sample only; not a production security finding",
    });
    if json_output {
        return serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into()) + "\n";
    }
    format!(
        "bundle: {}\nschema_version: {}\ngate_class: {}\nverdict: {}\nfinding: {}\nreceipts: control={} probe={} idem={} (independent effect receipts)\ndedup: replay_detected={} applications_before={} applications_after={}\ncleanup: all sample checkpoints restored; all effect receipts clean and quiescent\nscope: deterministic in-memory loopback sample only; not a production security finding\n",
        path.display(),
        EFFECT_SCHEMA_VERSION,
        gate.as_str(),
        if kill { "KILL" } else { "PASS" },
        finding,
        effect_name(oracle.control.effect),
        effect_name(oracle.probe.effect),
        effect_name(oracle.idem.effect),
        record.evidence.idem.idempotency.replay_detected,
        record.evidence.idem.idempotency.applications_before,
        record.evidence.idem.idempotency.applications_after,
    )
}

fn sample_report(sample: &SampleOracleRecord) -> Value {
    let (cleanup, quiescence) = match sample.receipt.as_ref() {
        Some(receipt) => (
            cleanup_name(receipt.cleanup.state),
            quiescence_name(receipt.quiescence.state),
        ),
        None => ("missing", "missing"),
    };
    json!({
        "effect": effect_name(sample.effect),
        "independent_effect_receipt": sample.receipt.is_some(),
        "complete": sample.complete,
        "exact_postcondition": sample.exact_postcondition,
        "cleanup": cleanup,
        "quiescence": quiescence,
    })
}

fn effect_name(effect: Option<EffectStatus>) -> &'static str {
    match effect {
        Some(EffectStatus::Observed) => "observed",
        Some(EffectStatus::Rejected) => "rejected",
        Some(EffectStatus::NotYetObserved) => "not_yet_observed",
        Some(EffectStatus::Incomprehensible) => "incomprehensible",
        None => "missing",
    }
}

fn cleanup_name(state: CleanupState) -> &'static str {
    match state {
        CleanupState::Clean => "clean",
        CleanupState::Dirty => "dirty",
        CleanupState::Incomplete => "incomplete",
    }
}

fn quiescence_name(state: QuiescenceState) -> &'static str {
    match state {
        QuiescenceState::Quiescent => "quiescent",
        QuiescenceState::NonQuiescent => "non_quiescent",
        QuiescenceState::Unknown => "unknown",
    }
}

fn verification_report(report: &Value, json_output: bool) -> String {
    if json_output {
        serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into()) + "\n"
    } else {
        format!(
            "verified: {}\nschema_version: {}\ncases: {}\nfailure: {}\nverification: offline strict schema-v2 parsing and shared-oracle verification only; no target or effects executed\n",
            report["verified"].as_bool().unwrap_or(false),
            report["schema_version"].as_u64().unwrap_or(0),
            report["cases"].as_u64().unwrap_or(0),
            report["failure"].as_str().unwrap_or("none"),
        )
    }
}

fn validate_output_destination(out: &Path) -> Result<(), String> {
    match fs::symlink_metadata(out) {
        Ok(_) => return Err("refusing to overwrite an existing output path or symlink".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot inspect output path: {error}")),
    }
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(parent)
        .map_err(|error| format!("output parent must be an existing directory: {error}"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("output parent must be a real directory, not a symlink".into());
    }
    if out.file_name().is_none() {
        return Err("output directory must have a name".into());
    }
    Ok(())
}

fn write_new_bundle(out: &Path, bundle: &EffectRunBundle) -> Result<PathBuf, String> {
    let mut bytes = serde_json::to_vec_pretty(bundle)
        .map_err(|error| format!("could not serialize effect bundle: {error}"))?;
    bytes.push(b'\n');
    validate_output_destination(out)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(out)
        .map_err(|error| format!("could not create new output directory: {error}"))?;
    let mut guard = NewOutputGuard(out.to_path_buf());
    let path = out.join(BUNDLE_FILE);
    let mut open = fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open
        .open(&path)
        .map_err(|error| format!("could not create new effect bundle: {error}"))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("could not write effect bundle: {error}"))?;
    guard.0 = PathBuf::new();
    Ok(path)
}

struct NewOutputGuard(PathBuf);
impl Drop for NewOutputGuard {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
