//! Strict, deterministic loading and indexing of the security-invariant catalog.

use crate::canonical::{canonical_json, parse_no_duplicates};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

const MAX_ENTRY_BYTES: u64 = 65_536;
const MAX_ENTRIES: usize = 256;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Return the oracle identifiers backed by production oracle constants.
pub fn known_oracles() -> Vec<String> {
    vec![
        format!("differential-judge-v{}", crate::matchlog::ORACLE_VERSION),
        crate::repro::oracle::AUTHENTICATED_RETRY_ORACLE_VERSION.to_owned(),
        crate::http::campaign::HTTP_ORACLE_VERSION.to_owned(),
        crate::workflow::REVOKED_INVITE_ORACLE.to_owned(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantClass {
    Metamorphic,
    Differential,
    Sequence,
    AuthorityClamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredAuthority {
    ReadOnly,
    Mutating,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMode {
    DecisionOnly,
    Effect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultCeiling {
    Pass,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRequirement {
    None,
    LinuxLandlockSeccomp,
    Undetermined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Maturity {
    Specified,
    Implemented,
    Verified,
}

impl Maturity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Specified => "specified",
            Self::Implemented => "implemented",
            Self::Verified => "verified",
        }
    }
}

impl fmt::Display for Maturity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlRole {
    BlindnessCheck,
    CaseValidity,
    DetectionControl,
    CleanControl,
    FunctionalControl,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Technique {
    pub fighter: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub id: String,
    pub role: ControlRole,
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// The schema-version-1 typed entry. Nullable fields are nevertheless required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry {
    pub schema_version: u64,
    pub id: String,
    pub version: String,
    pub title: String,
    pub class: InvariantClass,
    pub statement: String,
    pub required_authority: RequiredAuthority,
    pub evidence_mode: EvidenceMode,
    pub result_ceiling: ResultCeiling,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub oracle: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub probe_set: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub technique: Option<Technique>,
    pub controls: Vec<Control>,
    pub seeded_faults: Vec<String>,
    pub clean_twins: Vec<String>,
    pub host_requirement: HostRequirement,
    pub maturity: Maturity,
    pub anchors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum CatalogRule {
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
}

impl CatalogRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "V1",
            Self::V2 => "V2",
            Self::V3 => "V3",
            Self::V4 => "V4",
            Self::V5 => "V5",
            Self::V6 => "V6",
            Self::V7 => "V7",
            Self::V8 => "V8",
            Self::V9 => "V9",
            Self::V10 => "V10",
            Self::V11 => "V11",
            Self::V12 => "V12",
            Self::V13 => "V13",
            Self::V14 => "V14",
            Self::V15 => "V15",
            Self::V16 => "V16",
        }
    }
}

impl fmt::Display for CatalogRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogFailure {
    pub file: String,
    pub rule: CatalogRule,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub total: usize,
    pub specified: usize,
    pub implemented: usize,
    pub verified: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryIndex {
    pub id: String,
    pub version: String,
    pub maturity: Maturity,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogIndex {
    pub schema_version: u64,
    pub catalog_digest: String,
    pub counts: Counts,
    pub entries: Vec<EntryIndex>,
}

#[derive(Debug, Clone)]
pub struct Catalog {
    index: CatalogIndex,
    entries: Vec<CatalogEntry>,
}

impl Catalog {
    pub fn index(&self) -> CatalogIndex {
        self.index.clone()
    }

    /// Return the validated entries in ascending ID order.
    pub fn entries(&self) -> &[CatalogEntry] {
        &self.entries
    }
}

#[derive(Debug)]
struct ParsedEntry {
    file: String,
    entry: CatalogEntry,
    value: Value,
}

/// Render the generated index byte-for-byte, including its final newline.
pub fn render_index(index: &CatalogIndex) -> String {
    let mut output = serde_json::to_string_pretty(index)
        .expect("serializing strings and integers to JSON cannot fail");
    output.push('\n');
    output
}

fn failure(file: &str, rule: CatalogRule, message: impl Into<String>) -> CatalogFailure {
    CatalogFailure {
        file: file.to_owned(),
        rule,
        message: message.into(),
    }
}

fn sha256_hex(input: &str) -> String {
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_kebab(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn area_is_valid(area: &str) -> bool {
    (2..=8).contains(&area.len()) && area.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn number_is_valid(number: &str) -> bool {
    number.len() == 3 && number.bytes().all(|byte| byte.is_ascii_digit())
}

fn entry_id_parts(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix("SSM-")?;
    let (area, number) = rest.rsplit_once('-')?;
    (area_is_valid(area) && number_is_valid(number)).then_some((area, number))
}

fn fixture_id_parts<'a>(id: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let rest = id.strip_prefix(prefix)?.strip_prefix('-')?;
    let (area, number) = rest.rsplit_once('-')?;
    (area_is_valid(area) && number_is_valid(number)).then_some((area, number))
}

fn version_is_valid(version: &str) -> bool {
    let mut parts = version.split('.');
    let valid = (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'))
        })
    });
    valid && parts.next().is_none()
}

fn probe_set_is_valid(probe_set: &str) -> bool {
    let Some((name, number)) = probe_set.rsplit_once('@') else {
        return false;
    };
    is_kebab(name)
        && !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && number.bytes().any(|byte| byte != b'0')
}

fn profile_error(value: &Value) -> Option<&'static str> {
    match value {
        Value::Object(object) => {
            if object.keys().any(|key| !key.is_ascii()) {
                return Some("object member names must be ASCII");
            }
            object.values().find_map(profile_error)
        }
        Value::Array(array) => array.iter().find_map(profile_error),
        Value::Number(number) => {
            let raw = number.to_string();
            if raw.bytes().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
                return Some("float-shaped numbers are not allowed");
            }
            let in_range = number.as_i64().map_or_else(
                || {
                    number
                        .as_u64()
                        .is_some_and(|value| value <= MAX_SAFE_INTEGER)
                },
                |value| value.unsigned_abs() <= MAX_SAFE_INTEGER,
            );
            (!in_range).then_some("integers must be within the safe JSON integer range")
        }
        _ => None,
    }
}

fn validate_entry(entry: &CatalogEntry, file: &str, failures: &mut Vec<CatalogFailure>) {
    if entry.schema_version != 1 {
        failures.push(failure(file, CatalogRule::V5, "schema_version must be 1"));
    }

    let id_parts = entry_id_parts(&entry.id);
    let file_matches = file
        .strip_suffix(".json")
        .is_some_and(|stem| stem == entry.id);
    if id_parts.is_none() {
        failures.push(failure(
            file,
            CatalogRule::V6,
            "id does not match SSM-<AREA>-<NNN>",
        ));
    } else if !file_matches {
        failures.push(failure(
            file,
            CatalogRule::V6,
            "id must equal the file stem",
        ));
    }

    if !version_is_valid(&entry.version) {
        failures.push(failure(
            file,
            CatalogRule::V7,
            "version is not MAJOR.MINOR.PATCH",
        ));
    }

    let title_length = entry.title.chars().count();
    let statement_length = entry.statement.chars().count();
    if !(1..=200).contains(&title_length)
        || entry.title.chars().any(char::is_control)
        || !(1..=1000).contains(&statement_length)
        || entry.statement.chars().any(char::is_control)
    {
        failures.push(failure(
            file,
            CatalogRule::V8,
            "title or statement violates its length or character limit",
        ));
    }

    let control_ids: BTreeSet<&str> = entry
        .controls
        .iter()
        .map(|control| control.id.as_str())
        .collect();
    if control_ids.len() != entry.controls.len()
        || entry.controls.iter().any(|control| !is_kebab(&control.id))
    {
        failures.push(failure(
            file,
            CatalogRule::V9,
            "control ids must be kebab-case and unique",
        ));
    }

    let bad_technique = entry
        .technique
        .as_ref()
        .is_some_and(|technique| !is_kebab(&technique.fighter) || !is_kebab(&technique.name));
    let bad_probe_set = entry
        .probe_set
        .as_ref()
        .is_some_and(|probe_set| !probe_set_is_valid(probe_set));
    if bad_technique || bad_probe_set {
        failures.push(failure(
            file,
            CatalogRule::V10,
            "technique fields or probe_set have an invalid shape",
        ));
    }

    if entry
        .oracle
        .as_ref()
        .is_some_and(|oracle| !known_oracles().iter().any(|known| known == oracle))
    {
        failures.push(failure(
            file,
            CatalogRule::V11,
            "oracle is not a known oracle",
        ));
    }

    let entry_area = id_parts.map(|parts| parts.0);
    let mut fixture_error = false;
    let mut fault_numbers = BTreeSet::new();
    let mut clean_numbers = BTreeSet::new();
    for (ids, prefix, numbers) in [
        (&entry.seeded_faults, "FAULT", &mut fault_numbers),
        (&entry.clean_twins, "CLEAN", &mut clean_numbers),
    ] {
        let unique: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        fixture_error |= unique.len() != ids.len();
        for id in ids {
            match fixture_id_parts(id, prefix) {
                Some((area, number)) => {
                    fixture_error |= entry_area.is_some_and(|entry_area| area != entry_area);
                    numbers.insert(number);
                }
                None => fixture_error = true,
            }
        }
    }
    fixture_error |= fault_numbers != clean_numbers;
    if fixture_error {
        failures.push(failure(
            file,
            CatalogRule::V12,
            "fault and clean-twin ids must be unique, area-matched, and paired by number",
        ));
    }

    match entry.maturity {
        Maturity::Specified => {
            if entry.oracle.is_some()
                || entry.probe_set.is_some()
                || !entry.seeded_faults.is_empty()
                || !entry.clean_twins.is_empty()
            {
                failures.push(failure(
                    file,
                    CatalogRule::V13,
                    "specified entries cannot declare an oracle, probe set, or fixtures",
                ));
            }
        }
        Maturity::Implemented => {
            if entry.oracle.is_none()
                || entry.probe_set.is_none()
                || entry.seeded_faults.is_empty()
                || entry.clean_twins.is_empty()
                || entry.controls.is_empty()
                || entry.host_requirement == HostRequirement::Undetermined
            {
                failures.push(failure(
                    file,
                    CatalogRule::V14,
                    "implemented entries require an oracle, probe set, fixtures, controls, and host requirement",
                ));
            }
        }
        Maturity::Verified => failures.push(failure(
            file,
            CatalogRule::V15,
            "schema version 1 does not support maturity: verified",
        )),
    }

    if entry.anchors.is_empty() || entry.anchors.iter().any(String::is_empty) {
        failures.push(failure(
            file,
            CatalogRule::V16,
            "anchors must contain at least one non-empty string",
        ));
    }
}

/// Load `dir/invariants`, collecting every validation failure in stable order.
pub fn load(dir: &Path) -> Result<Catalog, Vec<CatalogFailure>> {
    let invariants = dir.join("invariants");
    let mut failures = Vec::new();
    let directory = match fs::read_dir(&invariants) {
        Ok(directory) => directory,
        Err(error) => {
            return Err(vec![failure(
                "invariants",
                CatalogRule::V1,
                format!("cannot read invariants directory: {error}"),
            )]);
        }
    };

    let mut directory_entries = Vec::new();
    for item in directory {
        match item {
            Ok(item) => directory_entries.push(item),
            Err(error) => failures.push(failure(
                "invariants",
                CatalogRule::V1,
                format!("cannot read directory entry: {error}"),
            )),
        }
    }
    directory_entries.sort_by_key(|item| item.file_name());

    if directory_entries.is_empty() {
        failures.push(failure(
            "invariants",
            CatalogRule::V1,
            "catalog must contain at least one entry",
        ));
    } else if directory_entries.len() > MAX_ENTRIES {
        failures.push(failure(
            "invariants",
            CatalogRule::V1,
            format!("catalog contains more than {MAX_ENTRIES} entries"),
        ));
    }

    let mut parsed_entries = Vec::new();
    for item in directory_entries {
        let path = item.path();
        let file = item.file_name().to_string_lossy().into_owned();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                failures.push(failure(
                    &file,
                    CatalogRule::V1,
                    format!("cannot inspect entry: {error}"),
                ));
                continue;
            }
        };
        let valid_name = file
            .strip_suffix(".json")
            .is_some_and(|id| entry_id_parts(id).is_some());
        if !metadata.file_type().is_file() || !valid_name || metadata.len() > MAX_ENTRY_BYTES {
            failures.push(failure(
                &file,
                CatalogRule::V1,
                "entry must be a regular, correctly named JSON file of at most 65536 bytes",
            ));
            continue;
        }

        let bytes = match fs::read(&path) {
            Ok(bytes) if bytes.len() as u64 <= MAX_ENTRY_BYTES => bytes,
            Ok(_) => {
                failures.push(failure(&file, CatalogRule::V1, "entry exceeds 65536 bytes"));
                continue;
            }
            Err(error) => {
                failures.push(failure(
                    &file,
                    CatalogRule::V1,
                    format!("cannot read entry: {error}"),
                ));
                continue;
            }
        };

        let value = match parse_no_duplicates(&bytes) {
            Ok(value @ Value::Object(_)) => value,
            Ok(_) => {
                failures.push(failure(
                    &file,
                    CatalogRule::V2,
                    "top level must be an object",
                ));
                continue;
            }
            Err(error) => {
                failures.push(failure(&file, CatalogRule::V2, error.to_string()));
                continue;
            }
        };
        if let Some(message) = profile_error(&value) {
            failures.push(failure(&file, CatalogRule::V3, message));
            continue;
        }
        let entry = match serde_json::from_value::<CatalogEntry>(value.clone()) {
            Ok(entry) => entry,
            Err(error) => {
                failures.push(failure(&file, CatalogRule::V4, error.to_string()));
                continue;
            }
        };
        validate_entry(&entry, &file, &mut failures);
        parsed_entries.push(ParsedEntry { file, entry, value });
    }

    let mut first_file_by_id = BTreeMap::new();
    for parsed in &parsed_entries {
        if entry_id_parts(&parsed.entry.id).is_none() {
            continue;
        }
        if let Some(first_file) = first_file_by_id.insert(&parsed.entry.id, &parsed.file) {
            failures.push(failure(
                &parsed.file,
                CatalogRule::V6,
                format!("id duplicates the id in {first_file}"),
            ));
        }
    }

    if !failures.is_empty() {
        failures.sort_by(|left, right| (&left.file, left.rule).cmp(&(&right.file, right.rule)));
        return Err(failures);
    }

    parsed_entries.sort_by(|left, right| left.entry.id.cmp(&right.entry.id));
    let values: Vec<Value> = parsed_entries
        .iter()
        .map(|parsed| parsed.value.clone())
        .collect();
    let digest = sha256_hex(&canonical_json(&Value::Array(values)));
    let mut counts = Counts {
        total: 0,
        specified: 0,
        implemented: 0,
        verified: 0,
    };
    let entries = parsed_entries
        .iter()
        .map(|parsed| {
            counts.total += 1;
            match parsed.entry.maturity {
                Maturity::Specified => counts.specified += 1,
                Maturity::Implemented => counts.implemented += 1,
                Maturity::Verified => counts.verified += 1,
            }
            EntryIndex {
                id: parsed.entry.id.clone(),
                version: parsed.entry.version.clone(),
                maturity: parsed.entry.maturity,
                digest: sha256_hex(&canonical_json(&parsed.value)),
            }
        })
        .collect();

    Ok(Catalog {
        index: CatalogIndex {
            schema_version: 1,
            catalog_digest: digest,
            counts,
            entries,
        },
        entries: parsed_entries
            .into_iter()
            .map(|parsed| parsed.entry)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempCatalog {
        root: PathBuf,
    }

    impl TempCatalog {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos();
            let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "smash-catalog-test-{}-{stamp}-{sequence}",
                std::process::id()
            ));
            fs::create_dir_all(root.join("invariants")).expect("create temporary catalog");
            Self { root }
        }

        fn put_raw(&self, name: &str, contents: impl AsRef<[u8]>) {
            fs::write(self.root.join("invariants").join(name), contents)
                .expect("write temporary catalog entry");
        }

        fn put(&self, name: &str, value: &Value) {
            self.put_raw(
                name,
                serde_json::to_vec_pretty(value).expect("serialize test entry"),
            );
        }

        fn load(&self) -> Result<Catalog, Vec<CatalogFailure>> {
            load(&self.root)
        }
    }

    impl Drop for TempCatalog {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn valid_entry() -> Value {
        json!({
            "schema_version": 1,
            "id": "SSM-TEST-001",
            "version": "0.1.0",
            "title": "A valid test invariant",
            "class": "metamorphic",
            "statement": "Equivalent inputs must produce the same decision.",
            "required_authority": "read_only",
            "evidence_mode": "decision_only",
            "result_ceiling": "inconclusive",
            "oracle": null,
            "probe_set": null,
            "technique": null,
            "controls": [],
            "seeded_faults": [],
            "clean_twins": [],
            "host_requirement": "undetermined",
            "maturity": "specified",
            "anchors": ["test-anchor"]
        })
    }

    fn make_implemented(value: &mut Value) {
        value["maturity"] = json!("implemented");
        value["oracle"] = json!("differential-judge-v1");
        value["probe_set"] = json!("test-probes@1");
        value["controls"] = json!([{"id": "control", "role": "case_validity"}]);
        value["seeded_faults"] = json!(["FAULT-TEST-101"]);
        value["clean_twins"] = json!(["CLEAN-TEST-101"]);
        value["host_requirement"] = json!("none");
    }

    fn assert_only_rules(result: Result<Catalog, Vec<CatalogFailure>>, expected: &[CatalogRule]) {
        let failures = result.expect_err("invalid test catalog must fail");
        let actual: Vec<CatalogRule> = failures.iter().map(|failure| failure.rule).collect();
        assert_eq!(actual, expected, "failures: {failures:#?}");
    }

    fn assert_value_has_only_rule(value: Value, rule: CatalogRule) {
        let temp = TempCatalog::new();
        temp.put("SSM-TEST-001.json", &value);
        assert_only_rules(temp.load(), &[rule]);
    }

    #[test]
    fn canonical_test_vector_and_digest() {
        let input = r#"{
  "schema_version": 1,
  "title": "Tab\there, quote \" and backslash \\",
  "id": "SSM-TEST-000",
  "anchors": ["b", "a"],
  "nested": {"z": null, "a": true, "M": false},
  "note": "ääkköset säilyvät — ja \u0001 ohjausmerkki"
}"#;
        let expected = r#"{"anchors":["b","a"],"id":"SSM-TEST-000","nested":{"M":false,"a":true,"z":null},"note":"ääkköset säilyvät — ja \u0001 ohjausmerkki","schema_version":1,"title":"Tab\there, quote \" and backslash \\"}"#;
        let parsed = parse_no_duplicates(input.as_bytes()).expect("vector parses");
        let canonical = canonical_json(&parsed);
        assert_eq!(canonical, expected);
        assert_eq!(
            sha256_hex(&canonical),
            "93a8c8563275711bfea1c23065ed3255c88883cdf3b4e2cc4fc30cd5c78d30e8"
        );
    }

    #[test]
    fn committed_catalog_matches_digests_and_counts() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../catalog"));
        let catalog = load(root).expect("committed catalog must be valid");
        let index = catalog.index();
        let expected = [
            (
                "SSM-AUTH-001",
                "0e27e59e40b5422369fc972ca421dfada9dbc4940bae12cd45ca94c98ffed0d8",
            ),
            (
                "SSM-IDEM-001",
                "dd50c2ba3056050ea8c583ed18871d2b70c8af3b4565cbad65ff3a1fa1f0b56c",
            ),
            (
                "SSM-META-001",
                "aaefc1ecf9ece7901908e8500ac2a19c34042fb110550380a4a890b2900c6187",
            ),
            (
                "SSM-SEQ-001",
                "1995d2291dac23c6ec86d00837331d00356bea7f5b076039c0ec948aa827035a",
            ),
            (
                "SSM-SESS-001",
                "91e32b81178804550414848284c5091ec9cf7633cf2acfa927ece44852c73a9b",
            ),
            (
                "SSM-TAINT-001",
                "3834ebf05e67a51b49e38c918ad3a3f9b9a9acc1a139abb4a7c1e7b2be035c0e",
            ),
            (
                "SSM-TAINT-002",
                "f3e0df56c6c6ed9307a7622c8582e49387ba48855b40ac4b15c4299c5065c2c1",
            ),
        ];
        assert_eq!(index.schema_version, 1);
        assert_eq!(index.entries.len(), expected.len());
        for (entry, (id, digest)) in index.entries.iter().zip(expected) {
            assert_eq!(entry.id, id);
            assert_eq!(entry.version, "0.1.0");
            assert_eq!(entry.digest, digest);
        }
        assert_eq!(index.counts.total, 7);
        assert_eq!(index.counts.specified, 2);
        assert_eq!(index.counts.implemented, 5);
        assert_eq!(index.counts.verified, 0);
        assert_eq!(
            index.catalog_digest,
            "9c644b59e38d97798e79600d77aa90314a82d461a325f48f388c35c7b7326079"
        );
    }

    #[test]
    fn committed_catalog_exposes_validated_entries_in_id_order() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../catalog"));
        let catalog = load(root).expect("committed catalog must be valid");
        let entries = catalog.entries();
        let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "SSM-AUTH-001",
                "SSM-IDEM-001",
                "SSM-META-001",
                "SSM-SEQ-001",
                "SSM-SESS-001",
                "SSM-TAINT-001",
                "SSM-TAINT-002",
            ]
        );
        let taint = entries
            .iter()
            .find(|entry| entry.id == "SSM-TAINT-001")
            .expect("taint invariant");
        assert_eq!(taint.oracle.as_deref(), Some("differential-judge-v1"));
        assert_eq!(taint.seeded_faults, vec!["FAULT-TAINT-101"]);
        assert_eq!(taint.clean_twins, vec!["CLEAN-TAINT-101"]);
    }

    #[test]
    fn oracle_names_are_built_from_the_expected_constants() {
        assert_eq!(
            known_oracles(),
            vec![
                "differential-judge-v1",
                "authenticated-retry-v1",
                "http-scalar-differential-v1",
                "revoked-invite-differential-v1",
            ]
        );
    }

    #[test]
    fn v1_rejects_bad_directory_members_and_size_and_count() {
        let temp = TempCatalog::new();
        temp.put("SSM-TEST-001.json", &valid_entry());
        temp.put_raw("README.txt", "not an entry");
        fs::create_dir(temp.root.join("invariants/SSM-DIR-002.json"))
            .expect("create invalid subdirectory member");
        temp.put_raw("SSM-HUGE-003.json", vec![b' '; 65_537]);
        let failures = temp.load().expect_err("bad directory members must fail");
        assert!(failures
            .iter()
            .all(|failure| failure.rule == CatalogRule::V1));
        assert_eq!(failures.len(), 3);

        let empty = TempCatalog::new();
        assert_only_rules(empty.load(), &[CatalogRule::V1]);
    }

    #[test]
    fn v2_rejects_duplicate_keys_and_non_objects() {
        let temp = TempCatalog::new();
        let mut raw = serde_json::to_string_pretty(&valid_entry()).expect("serialize entry");
        raw = raw.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"schema_version\": 1,",
            1,
        );
        temp.put_raw("SSM-TEST-001.json", raw);
        assert_only_rules(temp.load(), &[CatalogRule::V2]);

        assert_value_has_only_rule(json!([]), CatalogRule::V2);
    }

    #[test]
    fn v3_rejects_floats_non_ascii_keys_and_unsafe_integers() {
        for bad in [
            json!({"nested": 1.5}),
            json!({"nö": true}),
            json!({"nested": 9_007_199_254_740_992u64}),
            json!({"nested": -9_007_199_254_740_992i64}),
        ] {
            let mut value = valid_entry();
            value["bad"] = bad;
            assert_value_has_only_rule(value, CatalogRule::V3);
        }
    }

    #[test]
    fn v4_rejects_unknown_and_missing_fields() {
        let mut unknown = valid_entry();
        unknown["unknown"] = json!(true);
        assert_value_has_only_rule(unknown, CatalogRule::V4);

        let mut missing = valid_entry();
        missing.as_object_mut().expect("object").remove("title");
        assert_value_has_only_rule(missing, CatalogRule::V4);

        let mut missing_nullable = valid_entry();
        missing_nullable
            .as_object_mut()
            .expect("object")
            .remove("oracle");
        assert_value_has_only_rule(missing_nullable, CatalogRule::V4);
    }

    #[test]
    fn v5_rejects_other_schema_versions() {
        let mut value = valid_entry();
        value["schema_version"] = json!(2);
        assert_value_has_only_rule(value, CatalogRule::V5);
    }

    #[test]
    fn v6_rejects_file_stem_mismatch_and_duplicate_ids() {
        let temp = TempCatalog::new();
        temp.put("SSM-TEST-002.json", &valid_entry());
        assert_only_rules(temp.load(), &[CatalogRule::V6]);

        let duplicates = TempCatalog::new();
        duplicates.put("SSM-TEST-001.json", &valid_entry());
        let mut second = valid_entry();
        second["id"] = json!("SSM-TEST-001");
        duplicates.put("SSM-TEST-002.json", &second);
        let failures = duplicates.load().expect_err("duplicate id must fail");
        assert!(failures
            .iter()
            .all(|failure| failure.rule == CatalogRule::V6));
        assert!(failures
            .iter()
            .any(|failure| failure.message.contains("duplicates")));
    }

    #[test]
    fn v7_rejects_invalid_versions() {
        for version in ["0.01.0", "1.0", "1.0.0.0", "v1.0.0"] {
            let mut value = valid_entry();
            value["version"] = json!(version);
            assert_value_has_only_rule(value, CatalogRule::V7);
        }
    }

    #[test]
    fn v8_rejects_bad_titles_and_statements() {
        for (field, bad) in [
            ("title", json!("")),
            ("title", json!("a".repeat(201))),
            ("title", json!("bad\ntitle")),
            ("statement", json!("")),
            ("statement", json!("bad\u{1}statement")),
        ] {
            let mut value = valid_entry();
            value[field] = bad;
            assert_value_has_only_rule(value, CatalogRule::V8);
        }
    }

    #[test]
    fn v9_rejects_bad_and_duplicate_control_ids() {
        let mut bad = valid_entry();
        bad["controls"] = json!([{"id": "Not_Kebab", "role": "case_validity"}]);
        assert_value_has_only_rule(bad, CatalogRule::V9);

        let mut duplicate = valid_entry();
        duplicate["controls"] = json!([
            {"id": "same", "role": "case_validity"},
            {"id": "same", "role": "clean_control"}
        ]);
        assert_value_has_only_rule(duplicate, CatalogRule::V9);
    }

    #[test]
    fn v10_rejects_bad_technique_and_probe_set_shapes() {
        let mut technique = valid_entry();
        technique["technique"] = json!({"fighter": "Bad", "name": "okay"});
        assert_value_has_only_rule(technique, CatalogRule::V10);

        for probe in ["probe@0", "Probe@1", "probe", "probe@"] {
            let mut value = valid_entry();
            value["probe_set"] = json!(probe);
            // Keep V13 from masking the shape rule in this focused fixture.
            value["maturity"] = json!("implemented");
            value["oracle"] = json!("differential-judge-v1");
            value["controls"] = json!([{"id": "control", "role": "case_validity"}]);
            value["seeded_faults"] = json!(["FAULT-TEST-101"]);
            value["clean_twins"] = json!(["CLEAN-TEST-101"]);
            value["host_requirement"] = json!("none");
            assert_value_has_only_rule(value, CatalogRule::V10);
        }
    }

    #[test]
    fn v11_rejects_unknown_oracles() {
        let mut value = valid_entry();
        make_implemented(&mut value);
        value["oracle"] = json!("not-a-real-oracle-v1");
        assert_value_has_only_rule(value, CatalogRule::V11);
    }

    #[test]
    fn v12_rejects_fault_without_clean_twin_and_area_mismatch() {
        let mut missing_twin = valid_entry();
        make_implemented(&mut missing_twin);
        missing_twin["clean_twins"] = json!(["CLEAN-TEST-102"]);
        assert_value_has_only_rule(missing_twin, CatalogRule::V12);

        let mut wrong_area = valid_entry();
        make_implemented(&mut wrong_area);
        wrong_area["clean_twins"] = json!(["CLEAN-OTHER-101"]);
        assert_value_has_only_rule(wrong_area, CatalogRule::V12);

        let mut duplicate = valid_entry();
        make_implemented(&mut duplicate);
        duplicate["seeded_faults"] = json!(["FAULT-TEST-101", "FAULT-TEST-101"]);
        duplicate["clean_twins"] = json!(["CLEAN-TEST-101", "CLEAN-TEST-101"]);
        assert_value_has_only_rule(duplicate, CatalogRule::V12);
    }

    #[test]
    fn v13_rejects_specified_entry_with_oracle() {
        let mut value = valid_entry();
        value["oracle"] = json!("differential-judge-v1");
        assert_value_has_only_rule(value, CatalogRule::V13);
    }

    #[test]
    fn v14_rejects_implemented_entry_without_oracle() {
        let mut value = valid_entry();
        make_implemented(&mut value);
        value["oracle"] = Value::Null;
        assert_value_has_only_rule(value, CatalogRule::V14);
    }

    #[test]
    fn v15_rejects_verified_with_schema_message() {
        let temp = TempCatalog::new();
        let mut value = valid_entry();
        value["maturity"] = json!("verified");
        temp.put("SSM-TEST-001.json", &value);
        let failures = temp.load().expect_err("verified must fail");
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].rule, CatalogRule::V15);
        assert!(failures[0]
            .message
            .contains("schema version 1 does not support"));
    }

    #[test]
    fn v16_rejects_missing_or_empty_anchors() {
        for anchors in [json!([]), json!([""])] {
            let mut value = valid_entry();
            value["anchors"] = anchors;
            assert_value_has_only_rule(value, CatalogRule::V16);
        }
    }

    #[test]
    fn digest_is_stable_under_formatting_but_tracks_statement_changes() {
        let temp = TempCatalog::new();
        let value = valid_entry();
        temp.put("SSM-TEST-001.json", &value);
        let original = temp.load().expect("valid catalog").index();

        let mut fields: Vec<String> = value
            .as_object()
            .expect("object")
            .iter()
            .map(|(key, value)| {
                format!(
                    "{}: {}",
                    serde_json::to_string(key).expect("key string"),
                    serde_json::to_string(value).expect("field value")
                )
            })
            .collect();
        fields.reverse();
        temp.put_raw(
            "SSM-TEST-001.json",
            format!("{{\n  {}\n}}\n", fields.join(",\n  ")),
        );
        let reformatted = temp.load().expect("reformatted valid catalog").index();
        assert_eq!(reformatted.entries[0].digest, original.entries[0].digest);
        assert_eq!(reformatted.catalog_digest, original.catalog_digest);

        let mut changed = value;
        changed["statement"] = json!("Equivalent inputs must produce the same decision!");
        temp.put("SSM-TEST-001.json", &changed);
        let changed = temp.load().expect("changed valid catalog").index();
        assert_ne!(changed.entries[0].digest, original.entries[0].digest);
        assert_ne!(changed.catalog_digest, original.catalog_digest);
    }

    #[test]
    fn all_failures_are_reported_in_file_then_rule_order() {
        let temp = TempCatalog::new();
        let mut first = valid_entry();
        first["id"] = json!("SSM-AAA-001");
        first["schema_version"] = json!(2);
        first["title"] = json!("");
        temp.put("SSM-AAA-001.json", &first);

        let mut second = valid_entry();
        second["id"] = json!("SSM-ZZZ-001");
        second["version"] = json!("01.0.0");
        second["anchors"] = json!([]);
        temp.put("SSM-ZZZ-001.json", &second);

        let failures = temp.load().expect_err("two files must both fail");
        let actual: Vec<(String, CatalogRule)> = failures
            .iter()
            .map(|failure| (failure.file.clone(), failure.rule))
            .collect();
        assert_eq!(
            actual,
            vec![
                ("SSM-AAA-001.json".to_owned(), CatalogRule::V5),
                ("SSM-AAA-001.json".to_owned(), CatalogRule::V8),
                ("SSM-ZZZ-001.json".to_owned(), CatalogRule::V7),
                ("SSM-ZZZ-001.json".to_owned(), CatalogRule::V16),
            ]
        );
    }

    #[test]
    fn render_index_uses_exact_field_order_and_final_newline() {
        let index = CatalogIndex {
            schema_version: 1,
            catalog_digest: "abc".to_owned(),
            counts: Counts {
                total: 1,
                specified: 1,
                implemented: 0,
                verified: 0,
            },
            entries: vec![EntryIndex {
                id: "SSM-TEST-001".to_owned(),
                version: "0.1.0".to_owned(),
                maturity: Maturity::Specified,
                digest: "def".to_owned(),
            }],
        };
        assert_eq!(
            render_index(&index),
            concat!(
                "{\n",
                "  \"schema_version\": 1,\n",
                "  \"catalog_digest\": \"abc\",\n",
                "  \"counts\": {\n",
                "    \"total\": 1,\n",
                "    \"specified\": 1,\n",
                "    \"implemented\": 0,\n",
                "    \"verified\": 0\n",
                "  },\n",
                "  \"entries\": [\n",
                "    {\n",
                "      \"id\": \"SSM-TEST-001\",\n",
                "      \"version\": \"0.1.0\",\n",
                "      \"maturity\": \"specified\",\n",
                "      \"digest\": \"def\"\n",
                "    }\n",
                "  ]\n",
                "}\n"
            )
        );
    }
}
