//! End-to-end provenance, drift detection, and atomic generation for the catalog CLI.

use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const CATALOG_DIGEST: &str = "9c644b59e38d97798e79600d77aa90314a82d461a325f48f388c35c7b7326079";

struct CliOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn cli(arguments: Vec<OsString>) -> CliOutput {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = smash_cli::run(arguments.into_iter(), &mut stdout, &mut stderr);
    CliOutput {
        code,
        stdout: String::from_utf8(stdout).expect("catalog CLI stdout must be UTF-8"),
        stderr: String::from_utf8(stderr).expect("catalog CLI stderr must be UTF-8"),
    }
}

fn catalog_command(directory: &Path, verb: &str, json: bool) -> CliOutput {
    let mut arguments = vec![
        OsString::from(verb),
        OsString::from("--catalog"),
        directory.as_os_str().to_owned(),
    ];
    if json {
        arguments.push(OsString::from("--json"));
    }
    cli(arguments)
}

fn committed_catalog() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../catalog"))
}

struct TempDirectory {
    root: PathBuf,
}

impl TempDirectory {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "smash-catalog-capstone-{}-{stamp}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("create temporary catalog directory");
        Self { root }
    }

    fn copy_committed() -> Self {
        let temporary = Self::new();
        let source = committed_catalog();
        fs::create_dir(temporary.root.join("invariants")).expect("create copied invariants");
        for item in fs::read_dir(source.join("invariants")).expect("read committed invariants") {
            let item = item.expect("read committed invariant directory entry");
            fs::copy(
                item.path(),
                temporary.root.join("invariants").join(item.file_name()),
            )
            .expect("copy committed invariant");
        }
        fs::copy(
            source.join("catalog.json"),
            temporary.root.join("catalog.json"),
        )
        .expect("copy committed catalog index");
        temporary
    }

    fn entry(&self, id: &str) -> PathBuf {
        self.root.join("invariants").join(format!("{id}.json"))
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn read_entry(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("read catalog entry"))
        .expect("parse catalog entry")
}

fn write_entry(path: &Path, value: &Value) {
    let mut contents = serde_json::to_vec_pretty(value).expect("serialize catalog entry");
    contents.push(b'\n');
    fs::write(path, contents).expect("write catalog entry");
}

fn assert_no_temporary_index_files(directory: &Path) {
    let leftovers: Vec<_> = fs::read_dir(directory)
        .expect("read catalog directory")
        .map(|item| item.expect("read catalog directory entry").file_name())
        .filter(|name| name.to_string_lossy().starts_with(".catalog.json."))
        .collect();
    assert!(leftovers.is_empty(), "temporary index files: {leftovers:?}");
}

#[test]
fn committed_catalog_provenance_and_index_are_current() {
    let output = catalog_command(&committed_catalog(), "catalog-check", false);
    assert_eq!(
        output.code, 0,
        "stdout: {}\nstderr: {}",
        output.stdout, output.stderr
    );
    assert!(output
        .stdout
        .contains(&format!("catalog_digest: {CATALOG_DIGEST}\n")));
    assert!(output.stdout.contains("index_current: true\nvalid: true\n"));
    assert!(output
        .stdout
        .contains("counts: total=7 specified=2 implemented=5 verified=0\n"));
    for (id, maturity) in [
        ("SSM-AUTH-001", "specified"),
        ("SSM-IDEM-001", "implemented"),
        ("SSM-META-001", "specified"),
        ("SSM-SEQ-001", "implemented"),
        ("SSM-SESS-001", "implemented"),
        ("SSM-TAINT-001", "implemented"),
        ("SSM-TAINT-002", "implemented"),
    ] {
        assert!(output
            .stdout
            .contains(&format!("ok: {id} 0.1.0 {maturity}\n")));
    }
}

#[test]
fn catalog_check_json_reports_valid_current_index() {
    let output = catalog_command(&committed_catalog(), "catalog-check", true);
    assert_eq!(
        output.code, 0,
        "stdout: {}\nstderr: {}",
        output.stdout, output.stderr
    );
    let report: Value = serde_json::from_str(&output.stdout).expect("parse catalog-check JSON");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["valid"], true);
    assert_eq!(report["index_current"], true);
    assert_eq!(report["catalog_digest"], CATALOG_DIGEST);
    assert_eq!(report["counts"]["total"], 7);
    assert_eq!(report["counts"]["specified"], 2);
    assert_eq!(report["counts"]["implemented"], 5);
    assert_eq!(report["counts"]["verified"], 0);
    assert_eq!(
        report["entries"].as_array().expect("entries array").len(),
        7
    );
    assert!(report["failures"]
        .as_array()
        .expect("failures array")
        .is_empty());
}

#[test]
fn reformatting_an_entry_does_not_make_the_index_stale() {
    let temporary = TempDirectory::copy_committed();
    let path = temporary.entry("SSM-TAINT-001");
    let original = fs::read(&path).expect("read original entry");
    let value = read_entry(&path);
    let compact = serde_json::to_vec(&value).expect("compact catalog entry");
    assert_ne!(compact, original);
    fs::write(&path, compact).expect("reformat catalog entry");
    let index_before = fs::read(temporary.root.join("catalog.json")).expect("read catalog index");

    let output = catalog_command(&temporary.root, "catalog-check", false);
    assert_eq!(
        output.code, 0,
        "stdout: {}\nstderr: {}",
        output.stdout, output.stderr
    );
    assert!(output.stdout.contains("index_current: true\nvalid: true\n"));
    assert!(output
        .stdout
        .contains(&format!("catalog_digest: {CATALOG_DIGEST}\n")));
    assert_eq!(
        fs::read(temporary.root.join("catalog.json")).expect("read unchanged catalog index"),
        index_before
    );
}

#[test]
fn semantic_drift_is_stale_until_catalog_build_atomically_replaces_the_index() {
    let temporary = TempDirectory::copy_committed();
    let path = temporary.entry("SSM-TAINT-001");
    let mut value = read_entry(&path);
    value["statement"] = Value::String(format!(
        "{} Capstone provenance drift.",
        value["statement"].as_str().expect("statement string")
    ));
    write_entry(&path, &value);
    let index_before = fs::read(temporary.root.join("catalog.json")).expect("read catalog index");

    let stale = catalog_command(&temporary.root, "catalog-check", true);
    assert_eq!(stale.code, 2, "stale stdout: {}", stale.stdout);
    let report: Value = serde_json::from_str(&stale.stdout).expect("parse stale JSON report");
    assert_eq!(report["valid"], true);
    assert_eq!(report["index_current"], false);
    assert_ne!(report["catalog_digest"], CATALOG_DIGEST);

    let build = catalog_command(&temporary.root, "catalog-build", false);
    assert_eq!(
        build.code, 0,
        "stdout: {}\nstderr: {}",
        build.stdout, build.stderr
    );
    assert!(build.stdout.contains("catalog_digest: "));
    assert!(!build.stdout.contains(CATALOG_DIGEST));
    assert_no_temporary_index_files(&temporary.root);
    assert_ne!(
        fs::read(temporary.root.join("catalog.json")).expect("read rebuilt catalog index"),
        index_before
    );

    let checked = catalog_command(&temporary.root, "catalog-check", false);
    assert_eq!(
        checked.code, 0,
        "stdout: {}\nstderr: {}",
        checked.stdout, checked.stderr
    );
    assert!(checked
        .stdout
        .contains("index_current: true\nvalid: true\n"));
}

#[test]
fn invalid_catalog_build_leaves_the_existing_index_byte_identical() {
    let temporary = TempDirectory::copy_committed();
    let path = temporary.entry("SSM-AUTH-001");
    let mut value = read_entry(&path);
    value["schema_version"] = Value::from(2);
    write_entry(&path, &value);
    let index_path = temporary.root.join("catalog.json");
    let index_before = fs::read(&index_path).expect("read original catalog index");

    let output = catalog_command(&temporary.root, "catalog-build", false);
    assert_eq!(output.code, 2, "build stdout: {}", output.stdout);
    assert!(output.stdout.contains("FAIL: SSM-AUTH-001.json: V5:"));
    assert_eq!(
        fs::read(index_path).expect("read preserved catalog index"),
        index_before
    );
    assert_no_temporary_index_files(&temporary.root);
}

#[test]
fn missing_directory_and_catalog_option_on_another_verb_exit_two() {
    let temporary = TempDirectory::new();
    let missing = temporary.root.join("missing");
    let output = catalog_command(&missing, "catalog-check", false);
    assert_eq!(output.code, 2);
    assert!(output.stdout.contains("FAIL: invariants: V1:"));
    assert!(output
        .stdout
        .contains("index_current: false\nvalid: false\n"));

    let output = cli(vec![
        OsString::from("verify"),
        OsString::from("--catalog"),
        committed_catalog().into_os_string(),
    ]);
    assert_eq!(output.code, 2);
    assert!(output.stderr.contains("--catalog is exclusive"));
}
