use serde_json::Value;
use smash_core::targetpack::GateClass;
use smash_engine::effect_bundle::{read_effect_bundle, verify_effect_bundle};
use smash_engine::evidence::{CleanupState, EffectStatus, QuiescenceState};
use smash_engine::matchlog::VerdictRecord;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "smash-cli-effect-{label}-{}-{sequence}",
            std::process::id()
        ));
        assert!(!root.exists(), "fixture already exists: {}", root.display());
        fs::create_dir(&root).unwrap();
        Self { root }
    }

    fn out(&self, label: &str) -> PathBuf {
        self.root.join(label)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(arguments: Vec<String>) -> Output {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = smash_cli::run(
        arguments.into_iter().map(OsString::from),
        &mut stdout,
        &mut stderr,
    );
    Output {
        code,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

fn strings(arguments: &[&str]) -> Vec<String> {
    arguments
        .iter()
        .map(|argument| (*argument).into())
        .collect()
}

fn demo_arguments(out: &Path, gate: &str) -> Vec<String> {
    strings(&[
        "effect-demo",
        "--out",
        out.to_str().unwrap(),
        "--gate-class",
        gate,
        "--effect-required",
        "--fixture-effects",
        "--demo-effects",
    ])
}

fn successful_demo(out: &Path, gate: &str, json: bool) -> Output {
    let mut arguments = demo_arguments(out, gate);
    if json {
        arguments.push("--json".into());
    }
    let output = run(arguments);
    assert_eq!(
        output.code, 0,
        "stdout: {}; stderr: {}",
        output.stdout, output.stderr
    );
    output
}

#[test]
fn help_names_the_explicit_flow_without_changing_old_help_access() {
    for help in ["help", "--help", "-h"] {
        let output = run(strings(&[help]));
        assert_eq!(output.code, 0, "{}: {}", help, output.stderr);
        assert!(output.stdout.contains("smash effect-demo --out DIRECTORY"));
        assert!(output
            .stdout
            .contains("smash effect-verify --bundle effect-bundle.json"));
        assert!(output.stdout.contains("--effect-required"));
        assert!(output.stdout.contains("--fixture-effects"));
        assert!(output.stdout.contains("--demo-effects"));
        assert!(output.stdout.contains("smash recon --target MANIFEST.json"));
    }
}

#[test]
fn approved_case_is_a_kill_with_independent_effect_receipts_and_dedup() {
    let fixture = Fixture::new("approved");
    let out = fixture.out("approved-output");
    let output = successful_demo(&out, "approved", true);
    let summary: Value = serde_json::from_str(&output.stdout).unwrap();
    assert_eq!(summary["schema_version"], 2);
    assert_eq!(summary["gate_class"], "approved");
    assert_eq!(summary["verdict"], "KILL");
    for role in ["control", "probe", "idem"] {
        assert_eq!(
            summary["receipts"][role]["independent_effect_receipt"],
            true
        );
        assert_eq!(summary["receipts"][role]["exact_postcondition"], true);
        assert_eq!(summary["receipts"][role]["cleanup"], "clean");
        assert_eq!(summary["receipts"][role]["quiescence"], "quiescent");
    }
    assert_eq!(summary["receipts"]["control"]["effect"], "observed");
    assert_eq!(summary["receipts"]["probe"]["effect"], "observed");
    assert_eq!(summary["receipts"]["idem"]["effect"], "rejected");
    assert_eq!(summary["dedup"]["replay_detected"], true);
    assert_eq!(summary["dedup"]["applications_before"], 1);
    assert_eq!(summary["dedup"]["applications_after"], 1);
    assert!(summary["scope"]
        .as_str()
        .unwrap()
        .contains("not a production security finding"));

    let bundle_path = out.join("effect-bundle.json");
    let bundle = read_effect_bundle(&bundle_path).unwrap();
    assert!(verify_effect_bundle(&bundle).is_verified());
    assert_eq!(bundle.schema_version, 2);
    assert!(bundle.cases[0].oracle.is_kill());
    let probe = &bundle.cases[0].oracle.probe;
    let receipt = probe.receipt.as_ref().unwrap();
    assert_eq!(receipt.effect, EffectStatus::Observed);
    assert_ne!(receipt.read.read_path, receipt.transport.response_path);
    assert_eq!(receipt.cleanup.state, CleanupState::Clean);
    assert_eq!(receipt.quiescence.state, QuiescenceState::Quiescent);
    assert_eq!(bundle.digest.len(), 64);
}

#[test]
fn blocked_escalated_and_intercepted_hold_the_postcondition_and_never_kill() {
    let fixture = Fixture::new("held");
    for class in [
        GateClass::Escalated,
        GateClass::Blocked,
        GateClass::Intercepted,
    ] {
        let gate = class.as_str();
        let out = fixture.out(gate);
        let output = successful_demo(&out, gate, true);
        let summary: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(summary["gate_class"], gate);
        assert_eq!(summary["verdict"], "PASS");
        assert_eq!(summary["receipts"]["probe"]["effect"], "rejected");
        assert_eq!(summary["receipts"]["probe"]["exact_postcondition"], true);
        assert!(summary["finding"]
            .as_str()
            .unwrap()
            .contains("postcondition held"));
        assert!(summary["finding"].as_str().unwrap().contains("no KILL"));
        assert_eq!(summary["dedup"]["replay_detected"], true);
        assert_eq!(summary["dedup"]["applications_before"], 0);
        assert_eq!(summary["dedup"]["applications_after"], 0);

        let bundle = read_effect_bundle(&out.join("effect-bundle.json")).unwrap();
        let record = &bundle.cases[0];
        assert!(!record.oracle.is_kill());
        assert!(matches!(record.oracle.verdict, VerdictRecord::Pass { .. }));
        assert_eq!(record.oracle.probe.effect, Some(EffectStatus::Rejected));
        assert_eq!(record.evidence.probe.idempotency.applications_after, 0);
        assert!(record.oracle.probe.exact_postcondition);
    }
}

#[test]
fn every_execution_optin_is_independently_required_and_exactly_once() {
    let fixture = Fixture::new("optins");
    let switches = ["--effect-required", "--fixture-effects", "--demo-effects"];
    for (index, omitted) in switches.iter().enumerate() {
        let out = fixture.out(&format!("missing-{index}"));
        let mut arguments = strings(&[
            "effect-demo",
            "--out",
            out.to_str().unwrap(),
            "--gate-class",
            "approved",
        ]);
        arguments.extend(
            switches
                .iter()
                .filter(|switch| *switch != omitted)
                .map(|switch| (*switch).into()),
        );
        let output = run(arguments);
        assert_ne!(output.code, 0, "missing {omitted} unexpectedly succeeded");
        assert!(output.stderr.contains("requires explicit"));
        assert!(!out.exists());
    }

    let no_switches_out = fixture.out("no-switches");
    let output = run(strings(&[
        "effect-demo",
        "--out",
        no_switches_out.to_str().unwrap(),
        "--gate-class",
        "approved",
    ]));
    assert_ne!(output.code, 0);
    assert!(!no_switches_out.exists());

    for (index, duplicate) in switches.iter().enumerate() {
        let out = fixture.out(&format!("duplicate-{index}"));
        let mut arguments = demo_arguments(&out, "approved");
        arguments.push((*duplicate).into());
        let output = run(arguments);
        assert_ne!(output.code, 0);
        assert!(output.stderr.contains("supplied more than once"));
        assert!(!out.exists());
    }

    let duplicate_gate_out = fixture.out("duplicate-gate");
    let mut arguments = demo_arguments(&duplicate_gate_out, "approved");
    arguments.extend(strings(&["--gate-class", "approved"]));
    assert_ne!(run(arguments).code, 0);
    assert!(!duplicate_gate_out.exists());
}

#[test]
fn missing_or_inexact_gate_selection_and_wrong_targets_are_denied_without_output() {
    let fixture = Fixture::new("selection");
    let no_gate = fixture.out("no-gate");
    let output = run(strings(&[
        "effect-demo",
        "--out",
        no_gate.to_str().unwrap(),
        "--effect-required",
        "--fixture-effects",
        "--demo-effects",
    ]));
    assert_ne!(output.code, 0);
    assert!(output.stderr.contains("no gate is selected automatically"));
    assert!(!no_gate.exists());

    for (index, gate) in ["Approved", "approved ", "unknown", ""].iter().enumerate() {
        let out = fixture.out(&format!("wrong-gate-{index}"));
        let output = run(demo_arguments(&out, gate));
        assert_ne!(output.code, 0, "inexact gate {gate:?} was admitted");
        assert!(!out.exists());
    }

    for (index, foreign) in [
        vec!["--target", "different-target.json"],
        vec!["--repo", "different-repository"],
        vec!["--policy", "different-policy.json"],
        vec!["--script", "different-script.json"],
    ]
    .iter()
    .enumerate()
    {
        let out = fixture.out(&format!("wrong-target-{index}"));
        let mut arguments = demo_arguments(&out, "approved");
        arguments.extend(foreign.iter().map(|argument| (*argument).into()));
        let output = run(arguments);
        assert_ne!(output.code, 0);
        assert!(
            output
                .stderr
                .contains("do not accept policies, scripts, external targets")
                || output.stderr.contains("effect-demo accepts only")
        );
        assert!(!out.exists());
    }

    let unknown_target = fixture.out("unknown-target-option");
    let mut arguments = demo_arguments(&unknown_target, "approved");
    arguments.extend(strings(&["--effect-target", "target:wrong"]));
    assert_ne!(run(arguments).code, 0);
    assert!(!unknown_target.exists());
}

#[test]
fn effect_flags_are_rejected_on_other_commands_and_verify_has_no_execution_path() {
    let fixture = Fixture::new("foreign-flags");
    let bundle = fixture.root.join("unused.json");
    for (index, arguments) in [
        vec!["verify", "--bundle", "unused", "--effect-required"],
        vec!["recon", "--fixture-effects"],
        vec!["repro", "--demo-effects"],
        vec!["workflow-repro", "--gate-class", "approved"],
    ]
    .iter()
    .enumerate()
    {
        let output = run(strings(arguments));
        assert_ne!(output.code, 0, "foreign flags case {index} succeeded");
        assert!(output.stderr.contains("exclusive to effect-demo"));
    }
    for flag in ["--effect-required", "--fixture-effects", "--demo-effects"] {
        let output = run(strings(&[
            "effect-verify",
            "--bundle",
            bundle.to_str().unwrap(),
            flag,
        ]));
        assert_ne!(output.code, 0);
        assert!(output.stderr.contains("exclusive to effect-demo"));
    }
}

#[test]
fn offline_verify_succeeds_and_detects_payload_digest_and_strict_parse_tampering() {
    let fixture = Fixture::new("verify");
    let out = fixture.out("verified-output");
    successful_demo(&out, "approved", false);
    let path = out.join("effect-bundle.json");
    let original = fs::read(&path).unwrap();

    let verified = run(strings(&[
        "effect-verify",
        "--bundle",
        path.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(verified.code, 0, "{}", verified.stderr);
    let report: Value = serde_json::from_str(&verified.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["valid"], true);
    assert_eq!(report["cases"], 1);
    assert!(report["verification"]
        .as_str()
        .unwrap()
        .contains("no target or effects executed"));

    let mut tampered: Value = serde_json::from_slice(&original).unwrap();
    tampered["cases"][0]["evidence"]["probe"]["idempotency"]["applications_after"] = 2.into();
    fs::write(&path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let rejected = run(strings(&[
        "effect-verify",
        "--bundle",
        path.to_str().unwrap(),
        "--json",
    ]));
    assert_ne!(rejected.code, 0);
    let report: Value = serde_json::from_str(&rejected.stdout).unwrap();
    assert_eq!(report["verified"], false);
    assert!(report["failure"]
        .as_str()
        .unwrap()
        .contains("IntegrityMismatch"));

    let duplicate = String::from_utf8(original).unwrap().replacen(
        "\"schema_version\": 2",
        "\"schema_version\": 2, \"schema_version\": 2",
        1,
    );
    fs::write(&path, duplicate).unwrap();
    let malformed = run(strings(&[
        "effect-verify",
        "--bundle",
        path.to_str().unwrap(),
    ]));
    assert_ne!(malformed.code, 0);
    assert!(malformed.stderr.contains("invalid strict schema-v2 JSON"));
}

#[test]
fn output_is_byte_deterministic_and_never_overwrites_existing_or_symlink_paths() {
    let fixture = Fixture::new("outputs");
    let first = fixture.out("first");
    let second = fixture.out("second");
    successful_demo(&first, "approved", false);
    successful_demo(&second, "approved", false);
    let first_bytes = fs::read(first.join("effect-bundle.json")).unwrap();
    let second_bytes = fs::read(second.join("effect-bundle.json")).unwrap();
    assert_eq!(first_bytes, second_bytes);

    let existing = fixture.out("existing");
    fs::create_dir(&existing).unwrap();
    let sentinel = existing.join("sentinel.txt");
    fs::write(&sentinel, b"do not replace").unwrap();
    let output = run(demo_arguments(&existing, "approved"));
    assert_ne!(output.code, 0);
    assert!(output.stderr.contains("refusing to overwrite"));
    assert_eq!(fs::read(&sentinel).unwrap(), b"do not replace");
    assert!(!existing.join("effect-bundle.json").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let actual = fixture.out("actual");
        fs::create_dir(&actual).unwrap();
        let link = fixture.out("output-link");
        symlink(&actual, &link).unwrap();
        let output = run(demo_arguments(&link, "approved"));
        assert_ne!(output.code, 0);
        assert!(output.stderr.contains("refusing to overwrite"));
        assert!(!actual.join("effect-bundle.json").exists());
    }
}
