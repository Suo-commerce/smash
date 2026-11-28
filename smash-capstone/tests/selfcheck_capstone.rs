//! End-to-end coverage for the host-independent fault-corpus self-check.

use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CORPUS_DIGEST: &str = "5effe92ab5acf1dc09057bc496ec8eace8993103960448112f7bc377d14a83d3";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempCorpus {
    path: PathBuf,
}

impl TempCorpus {
    fn mutated(mutate: impl FnOnce(&mut Value)) -> Self {
        let mut value: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../faults/corpus.json"
        )))
        .expect("committed corpus parses");
        mutate(&mut value);

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "smash-selfcheck-capstone-{}-{stamp}-{sequence}.json",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("create unique temporary corpus");
        serde_json::to_writer_pretty(&mut file, &value).expect("serialize temporary corpus");
        file.flush().expect("flush temporary corpus");
        Self { path }
    }
}

impl Drop for TempCorpus {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn catalog_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../catalog")
}

fn corpus_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../faults/corpus.json")
}

fn entry_mut<'a>(value: &'a mut Value, id: &str) -> &'a mut Value {
    value["entries"]
        .as_array_mut()
        .expect("entries array")
        .iter_mut()
        .find(|entry| entry["id"] == json!(id))
        .expect("test entry exists")
}

fn invoke(corpus: &Path, json_output: bool) -> (i32, Vec<u8>, Vec<u8>) {
    let mut args = vec![
        OsString::from("--catalog"),
        catalog_path().into_os_string(),
        OsString::from("--corpus"),
        corpus.as_os_str().to_owned(),
    ];
    if json_output {
        args.push(OsString::from("--json"));
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = smash_capstone::selfcheck::run(args, &mut stdout, &mut stderr);
    (exit, stdout, stderr)
}

#[test]
fn committed_corpus_matches_summary_and_digest() {
    let (exit, stdout, stderr) = invoke(&corpus_path(), true);
    assert_eq!(exit, 2, "{}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    let report: Value = serde_json::from_slice(&stdout).expect("JSON self-check report");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["corpus_version"], "0.1.0");
    assert_eq!(report["corpus_digest"], CORPUS_DIGEST);
    assert_eq!(report["summary"]["detected"], "3/3");
    assert_eq!(report["summary"]["clean"], "3/3");
    assert_eq!(report["summary"]["infrastructure"], "10/10");
    assert_eq!(report["summary"]["not_run"], json!(["SEQ-101", "SESS-101"]));
    assert_eq!(report["summary"]["misses"], json!([]));
    assert_eq!(report["entries"].as_array().expect("entries").len(), 15);
}

#[test]
fn json_output_is_byte_identical_across_runs() {
    let (first_exit, first_stdout, first_stderr) = invoke(&corpus_path(), true);
    let (second_exit, second_stdout, second_stderr) = invoke(&corpus_path(), true);
    assert_eq!(first_exit, 2, "{}", String::from_utf8_lossy(&first_stderr));
    assert_eq!(
        second_exit,
        2,
        "{}",
        String::from_utf8_lossy(&second_stderr)
    );
    assert_eq!(first_stdout, second_stdout);
    assert_eq!(first_stderr, second_stderr);
}

#[test]
fn changed_taint_counts_reports_fault_miss() {
    let corpus = TempCorpus::mutated(|value| {
        let fault = &mut entry_mut(value, "TAINT-101")["expected"]["fault"];
        fault["fail"] = json!(1);
        fault["pass"] = json!(2);
    });
    let (exit, stdout, stderr) = invoke(&corpus.path, false);
    assert_eq!(exit, 1, "{}", String::from_utf8_lossy(&stderr));
    let stdout = String::from_utf8(stdout).expect("text report is UTF-8");
    assert!(stdout.contains("MISS: TAINT-101 fault:"), "{stdout}");
}

#[test]
fn clean_infrastructure_expectation_is_rejected_without_running() {
    let corpus = TempCorpus::mutated(|value| {
        let run = &mut entry_mut(value, "INFRA-DIFF-202")["expected"]["run"];
        run["self_test"] = json!("trusted");
        run["bundle_verify"] = json!("verified");
    });
    let (exit, stdout, stderr) = invoke(&corpus.path, true);
    assert_eq!(exit, 2);
    assert!(
        stdout.is_empty(),
        "nothing runs: {}",
        String::from_utf8_lossy(&stdout)
    );
    let stderr = String::from_utf8(stderr).expect("validation error is UTF-8");
    assert!(stderr.contains("INFRA-DIFF-202 C10"), "{stderr}");
}

#[test]
fn removing_pending_entries_violates_catalog_cross_check() {
    let corpus = TempCorpus::mutated(|value| {
        value["entries"]
            .as_array_mut()
            .expect("entries array")
            .retain(|entry| !matches!(entry["id"].as_str(), Some("SESS-101" | "SEQ-101")));
    });
    let (exit, stdout, stderr) = invoke(&corpus.path, true);
    assert_eq!(exit, 2);
    assert!(
        stdout.is_empty(),
        "nothing runs: {}",
        String::from_utf8_lossy(&stdout)
    );
    let stderr = String::from_utf8(stderr).expect("validation error is UTF-8");
    assert!(stderr.contains("C11"), "{stderr}");
}
