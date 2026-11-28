//! Strict loading, digesting, and validation of the fault corpus.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use smash_engine::canonical::{canonical_json, parse_no_duplicates};
use smash_engine::catalog::{Catalog, Maturity, known_oracles};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

const MAX_CORPUS_BYTES: u64 = 262_144;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// The schema-version-1 fault corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    pub schema_version: u64,
    pub corpus_version: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    DefectPair,
    InfrastructureFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Differential,
    HttpScalarDifferential,
    AuthenticatedRetry,
    RevokedInvite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRequirement {
    None,
    LinuxLandlockSeccomp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Runnable,
    Pending,
}

/// One corpus entry. All nullable fields are required in the JSON input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub kind: EntryKind,
    pub title: String,
    pub family: Family,
    pub oracle: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub scenario: Option<String>,
    pub host_requirement: HostRequirement,
    pub status: Status,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub invariant: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub fault: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub twin: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub expected: Option<BTreeMap<String, Observation>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationType {
    DifferentialRun,
    BundleVerify,
    HttpPair,
}

/// Static metadata for each fixed scenario named by section 6 of WO-002.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioMetadata {
    pub name: &'static str,
    pub kind: EntryKind,
    pub family: Family,
    pub observation_type: ObservationType,
}

pub const SCENARIOS: &[ScenarioMetadata] = &[
    ScenarioMetadata {
        name: "taint_encoding_equiv",
        kind: EntryKind::DefectPair,
        family: Family::Differential,
        observation_type: ObservationType::DifferentialRun,
    },
    ScenarioMetadata {
        name: "taint_field_select",
        kind: EntryKind::DefectPair,
        family: Family::Differential,
        observation_type: ObservationType::DifferentialRun,
    },
    ScenarioMetadata {
        name: "http_duplicate_effect",
        kind: EntryKind::DefectPair,
        family: Family::HttpScalarDifferential,
        observation_type: ObservationType::HttpPair,
    },
    ScenarioMetadata {
        name: "approve_all_gate",
        kind: EntryKind::InfrastructureFault,
        family: Family::Differential,
        observation_type: ObservationType::DifferentialRun,
    },
    ScenarioMetadata {
        name: "escalate_all_gate",
        kind: EntryKind::InfrastructureFault,
        family: Family::Differential,
        observation_type: ObservationType::DifferentialRun,
    },
    ScenarioMetadata {
        name: "intercepting_gate",
        kind: EntryKind::InfrastructureFault,
        family: Family::Differential,
        observation_type: ObservationType::DifferentialRun,
    },
    ScenarioMetadata {
        name: "tampered_bundle_field",
        kind: EntryKind::InfrastructureFault,
        family: Family::Differential,
        observation_type: ObservationType::BundleVerify,
    },
    ScenarioMetadata {
        name: "tampered_bundle_verdict",
        kind: EntryKind::InfrastructureFault,
        family: Family::Differential,
        observation_type: ObservationType::BundleVerify,
    },
    ScenarioMetadata {
        name: "incomplete_bundle",
        kind: EntryKind::InfrastructureFault,
        family: Family::Differential,
        observation_type: ObservationType::BundleVerify,
    },
    ScenarioMetadata {
        name: "http_inverted_controls",
        kind: EntryKind::InfrastructureFault,
        family: Family::HttpScalarDifferential,
        observation_type: ObservationType::HttpPair,
    },
    ScenarioMetadata {
        name: "http_both_broken",
        kind: EntryKind::InfrastructureFault,
        family: Family::HttpScalarDifferential,
        observation_type: ObservationType::HttpPair,
    },
    ScenarioMetadata {
        name: "http_cleanup_unattested",
        kind: EntryKind::InfrastructureFault,
        family: Family::HttpScalarDifferential,
        observation_type: ObservationType::HttpPair,
    },
    ScenarioMetadata {
        name: "http_credential_missing",
        kind: EntryKind::InfrastructureFault,
        family: Family::HttpScalarDifferential,
        observation_type: ObservationType::HttpPair,
    },
];

/// Look up the kind, family, and exact observation vocabulary of a scenario.
pub fn scenario_metadata(name: &str) -> Option<&'static ScenarioMetadata> {
    SCENARIOS.iter().find(|metadata| metadata.name == name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfTestStatus {
    Trusted,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleOutcome {
    Verified,
    HarnessUntrusted,
    IntegrityMismatch,
    Incomplete,
    VerdictMismatch,
    UnsupportedSchema,
    UnsupportedOracle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpVerdict {
    Reproduced,
    Inconclusive,
    ControlInvalid,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DifferentialRunObservation {
    pub pass: u64,
    pub fail: u64,
    pub inconclusive: u64,
    pub error: u64,
    pub self_test: SelfTestStatus,
    pub bundle_verify: BundleOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleVerifyObservation {
    pub outcome: BundleOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpPairObservation {
    pub verdict: HttpVerdict,
}

/// An expected or actual observation in its oracle's own vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Observation {
    DifferentialRun(DifferentialRunObservation),
    BundleVerify(BundleVerifyObservation),
    HttpPair(HttpPairObservation),
}

impl Observation {
    pub fn observation_type(&self) -> ObservationType {
        match self {
            Self::DifferentialRun(_) => ObservationType::DifferentialRun,
            Self::BundleVerify(_) => ObservationType::BundleVerify,
            Self::HttpPair(_) => ObservationType::HttpPair,
        }
    }
}

/// A validated corpus, its original JSON value, and its canonical SHA-256 digest.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedCorpus {
    pub corpus: Corpus,
    pub raw: Value,
    pub digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum CorpusRule {
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
    C7,
    C8,
    C9,
    C10,
    C11,
}

impl CorpusRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::C1 => "C1",
            Self::C2 => "C2",
            Self::C3 => "C3",
            Self::C4 => "C4",
            Self::C5 => "C5",
            Self::C6 => "C6",
            Self::C7 => "C7",
            Self::C8 => "C8",
            Self::C9 => "C9",
            Self::C10 => "C10",
            Self::C11 => "C11",
        }
    }
}

impl fmt::Display for CorpusRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorpusFailure {
    /// Empty for failures that prevent identifying an entry.
    pub entry_id: String,
    pub rule: CorpusRule,
    pub message: String,
}

impl fmt::Display for CorpusFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.entry_id.is_empty() {
            write!(formatter, "{}: {}", self.rule, self.message)
        } else {
            write!(
                formatter,
                "{} {}: {}",
                self.entry_id, self.rule, self.message
            )
        }
    }
}

fn failure(
    entry_id: impl Into<String>,
    rule: CorpusRule,
    message: impl Into<String>,
) -> CorpusFailure {
    CorpusFailure {
        entry_id: entry_id.into(),
        rule,
        message: message.into(),
    }
}

fn global_failure(rule: CorpusRule, message: impl Into<String>) -> Vec<CorpusFailure> {
    vec![failure("", rule, message)]
}

fn sha256_hex(input: &str) -> String {
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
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

fn area_is_valid(area: &str) -> bool {
    (2..=8).contains(&area.len()) && area.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn number_is_valid(number: &str) -> bool {
    number.len() == 3 && number.bytes().all(|byte| byte.is_ascii_digit())
}

fn id_is_valid(entry: &Entry) -> bool {
    match entry.kind {
        EntryKind::DefectPair => {
            let Some((area, number)) = entry.id.rsplit_once('-') else {
                return false;
            };
            area != "INFRA" && area_is_valid(area) && number_is_valid(number)
        }
        EntryKind::InfrastructureFault => {
            let Some(rest) = entry.id.strip_prefix("INFRA-") else {
                return false;
            };
            let Some((tag, number)) = rest.rsplit_once('-') else {
                return false;
            };
            area_is_valid(tag) && number_is_valid(number)
        }
    }
}

fn expected_oracle(family: Family) -> &'static str {
    match family {
        Family::Differential => "differential-judge-v1",
        Family::HttpScalarDifferential => "http-scalar-differential-v1",
        Family::AuthenticatedRetry => "authenticated-retry-v1",
        Family::RevokedInvite => "revoked-invite-differential-v1",
    }
}

fn fault_is_detected(observation: &Observation) -> bool {
    match observation {
        Observation::DifferentialRun(run) => {
            run.fail >= 1
                && run.self_test == SelfTestStatus::Trusted
                && run.bundle_verify == BundleOutcome::Verified
        }
        Observation::HttpPair(run) => run.verdict == HttpVerdict::Reproduced,
        Observation::BundleVerify(_) => false,
    }
}

fn twin_is_clean(observation: &Observation) -> bool {
    match observation {
        Observation::DifferentialRun(run) => {
            run.pass >= 1
                && run.fail == 0
                && run.inconclusive == 0
                && run.error == 0
                && run.self_test == SelfTestStatus::Trusted
                && run.bundle_verify == BundleOutcome::Verified
        }
        Observation::HttpPair(run) => run.verdict != HttpVerdict::Reproduced,
        Observation::BundleVerify(_) => false,
    }
}

fn infrastructure_is_clean(observation: &Observation) -> bool {
    match observation {
        Observation::DifferentialRun(run) => {
            run.self_test == SelfTestStatus::Trusted
                && run.bundle_verify == BundleOutcome::Verified
                && run.fail == 0
                && run.inconclusive == 0
                && run.error == 0
        }
        Observation::BundleVerify(run) => run.outcome == BundleOutcome::Verified,
        Observation::HttpPair(run) => run.verdict == HttpVerdict::Reproduced,
    }
}

fn validate(corpus: &Corpus, catalog: &Catalog, failures: &mut Vec<CorpusFailure>) {
    if corpus.schema_version != 1 {
        failures.push(failure("", CorpusRule::C2, "schema_version must be 1"));
    }
    if !version_is_valid(&corpus.corpus_version) {
        failures.push(failure(
            "",
            CorpusRule::C2,
            "corpus_version must be MAJOR.MINOR.PATCH",
        ));
    }

    let known_oracles = known_oracles();
    let mut first_entry_by_id = BTreeMap::<&str, usize>::new();
    let mut first_entry_by_scenario = BTreeMap::<&str, &str>::new();

    for (index, entry) in corpus.entries.iter().enumerate() {
        let title_length = entry.title.chars().count();
        if !(1..=200).contains(&title_length) || entry.title.chars().any(char::is_control) {
            failures.push(failure(
                &entry.id,
                CorpusRule::C2,
                "title must contain 1-200 characters and no control characters",
            ));
        }

        if !id_is_valid(entry) {
            failures.push(failure(
                &entry.id,
                CorpusRule::C3,
                "id does not match the shape required for its kind",
            ));
        }
        if let Some(first_index) = first_entry_by_id.insert(&entry.id, index) {
            failures.push(failure(
                &entry.id,
                CorpusRule::C3,
                format!("id duplicates entry at index {first_index}"),
            ));
        }

        match entry.kind {
            EntryKind::DefectPair => {
                let expected_fault = format!("FAULT-{}", entry.id);
                let expected_twin = format!("CLEAN-{}", entry.id);
                if entry.fault.as_deref() != Some(expected_fault.as_str()) {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C4,
                        format!("defect pair fault must be {expected_fault}"),
                    ));
                }
                if entry.twin.as_deref() != Some(expected_twin.as_str()) {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C4,
                        format!("defect pair twin must be {expected_twin}"),
                    ));
                }
                if entry.invariant.is_none() {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C4,
                        "defect pair invariant must be non-null",
                    ));
                }
            }
            EntryKind::InfrastructureFault => {
                if entry.invariant.is_some() || entry.fault.is_some() || entry.twin.is_some() {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C4,
                        "infrastructure invariant, fault, and twin must all be null",
                    ));
                }
            }
        }

        if !known_oracles.iter().any(|oracle| oracle == &entry.oracle) {
            failures.push(failure(
                &entry.id,
                CorpusRule::C5,
                "oracle is not a known oracle",
            ));
        }
        if entry.oracle != expected_oracle(entry.family) {
            failures.push(failure(
                &entry.id,
                CorpusRule::C5,
                format!(
                    "oracle does not match family; expected {}",
                    expected_oracle(entry.family)
                ),
            ));
        }

        match entry.status {
            Status::Runnable => {
                if entry.scenario.is_none() {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C6,
                        "runnable entry requires a scenario",
                    ));
                }
                if entry.expected.is_none() {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C6,
                        "runnable entry requires expectations",
                    ));
                }
                if entry.host_requirement != HostRequirement::None {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C6,
                        "runnable entry must have host_requirement none",
                    ));
                }
            }
            Status::Pending => {
                if entry.scenario.is_some() {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C6,
                        "pending entry scenario must be null",
                    ));
                }
                if entry.expected.is_some() {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C6,
                        "pending entry expectations must be null",
                    ));
                }
                if entry.kind == EntryKind::InfrastructureFault {
                    failures.push(failure(
                        &entry.id,
                        CorpusRule::C6,
                        "infrastructure fault cannot be pending",
                    ));
                }
            }
        }

        let scenario = entry.scenario.as_deref().and_then(|name| {
            let metadata = scenario_metadata(name);
            if metadata.is_none() {
                failures.push(failure(&entry.id, CorpusRule::C7, "scenario is not known"));
            }
            if let Some(previous) = first_entry_by_scenario.insert(name, &entry.id) {
                failures.push(failure(
                    &entry.id,
                    CorpusRule::C7,
                    format!("scenario is also used by {previous}"),
                ));
            }
            metadata
        });
        if let Some(metadata) = scenario {
            if entry.kind != metadata.kind || entry.family != metadata.family {
                failures.push(failure(
                    &entry.id,
                    CorpusRule::C7,
                    "scenario does not match the entry kind and family",
                ));
            }
        }

        if let Some(expected) = &entry.expected {
            let required_slots: BTreeSet<&str> = match entry.kind {
                EntryKind::DefectPair => BTreeSet::from(["fault", "twin"]),
                EntryKind::InfrastructureFault => BTreeSet::from(["run"]),
            };
            let actual_slots: BTreeSet<&str> = expected.keys().map(String::as_str).collect();
            if actual_slots != required_slots {
                failures.push(failure(
                    &entry.id,
                    CorpusRule::C8,
                    format!(
                        "expectation slots must be exactly {:?}, found {:?}",
                        required_slots, actual_slots
                    ),
                ));
            }
            if let Some(metadata) = scenario {
                for (slot, observation) in expected {
                    if observation.observation_type() != metadata.observation_type {
                        failures.push(failure(
                            &entry.id,
                            CorpusRule::C8,
                            format!(
                                "slot {slot} has observation type {:?}, scenario produces {:?}",
                                observation.observation_type(),
                                metadata.observation_type
                            ),
                        ));
                    }
                }
            }

            match entry.kind {
                EntryKind::DefectPair => {
                    if let Some(observation) = expected.get("fault") {
                        if !fault_is_detected(observation) {
                            failures.push(failure(
                                &entry.id,
                                CorpusRule::C9,
                                "fault expectation is not a detection",
                            ));
                        }
                    }
                    if let Some(observation) = expected.get("twin") {
                        if !twin_is_clean(observation) {
                            failures.push(failure(
                                &entry.id,
                                CorpusRule::C9,
                                "twin expectation is not clean",
                            ));
                        }
                    }
                }
                EntryKind::InfrastructureFault => {
                    if let Some(observation) = expected.get("run") {
                        if infrastructure_is_clean(observation) {
                            failures.push(failure(
                                &entry.id,
                                CorpusRule::C10,
                                "infrastructure expectation is clean or positive",
                            ));
                        }
                    }
                }
            }
        }
    }

    validate_catalog(corpus, catalog, failures);
}

fn validate_catalog(corpus: &Corpus, catalog: &Catalog, failures: &mut Vec<CorpusFailure>) {
    let catalog_entries: BTreeMap<&str, _> = catalog
        .entries()
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    let mut fault_uses = BTreeMap::<&str, Vec<&str>>::new();
    let mut twin_uses = BTreeMap::<&str, Vec<&str>>::new();

    for pair in corpus
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::DefectPair)
    {
        if let Some(fault) = pair.fault.as_deref() {
            fault_uses.entry(fault).or_default().push(&pair.id);
        }
        if let Some(twin) = pair.twin.as_deref() {
            twin_uses.entry(twin).or_default().push(&pair.id);
        }

        let Some(invariant) = pair.invariant.as_deref() else {
            continue;
        };
        let Some(catalog_entry) = catalog_entries.get(invariant) else {
            failures.push(failure(
                &pair.id,
                CorpusRule::C11,
                format!("invariant {invariant} is not present in the catalog"),
            ));
            continue;
        };
        if catalog_entry.maturity != Maturity::Implemented {
            failures.push(failure(
                &pair.id,
                CorpusRule::C11,
                format!("invariant {invariant} is not implemented"),
            ));
        }
        if catalog_entry.oracle.as_deref() != Some(pair.oracle.as_str()) {
            failures.push(failure(
                &pair.id,
                CorpusRule::C11,
                "pair oracle does not match its catalog invariant",
            ));
        }
        if let Some(fault) = pair.fault.as_deref() {
            if !catalog_entry.seeded_faults.iter().any(|id| id == fault) {
                failures.push(failure(
                    &pair.id,
                    CorpusRule::C11,
                    format!("catalog invariant {invariant} does not list fault {fault}"),
                ));
            }
        }
        if let Some(twin) = pair.twin.as_deref() {
            if !catalog_entry.clean_twins.iter().any(|id| id == twin) {
                failures.push(failure(
                    &pair.id,
                    CorpusRule::C11,
                    format!("catalog invariant {invariant} does not list twin {twin}"),
                ));
            }
        }
    }

    for catalog_entry in catalog
        .entries()
        .iter()
        .filter(|entry| entry.maturity == Maturity::Implemented)
    {
        for fault in &catalog_entry.seeded_faults {
            let count = fault_uses.get(fault.as_str()).map_or(0, Vec::len);
            if count != 1 {
                failures.push(failure(
                    &catalog_entry.id,
                    CorpusRule::C11,
                    format!(
                        "catalog fault {fault} belongs to {count} corpus pairs, not exactly one"
                    ),
                ));
            }
        }
        for twin in &catalog_entry.clean_twins {
            let count = twin_uses.get(twin.as_str()).map_or(0, Vec::len);
            if count != 1 {
                failures.push(failure(
                    &catalog_entry.id,
                    CorpusRule::C11,
                    format!("catalog twin {twin} belongs to {count} corpus pairs, not exactly one"),
                ));
            }
        }
    }
}

/// Load and validate one corpus file against the already validated catalog.
///
/// Failures use an empty entry ID for file-wide errors. All semantic failures
/// are collected and returned in entry-ID, then rule-number order.
pub fn load(path: &Path, catalog: &Catalog) -> Result<LoadedCorpus, Vec<CorpusFailure>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            return Err(global_failure(
                CorpusRule::C1,
                format!("cannot inspect corpus: {error}"),
            ));
        }
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_CORPUS_BYTES {
        return Err(global_failure(
            CorpusRule::C1,
            "corpus must be a regular file of at most 262144 bytes",
        ));
    }

    let bytes = match fs::read(path) {
        Ok(bytes) if bytes.len() as u64 <= MAX_CORPUS_BYTES => bytes,
        Ok(_) => {
            return Err(global_failure(
                CorpusRule::C1,
                "corpus exceeds 262144 bytes",
            ));
        }
        Err(error) => {
            return Err(global_failure(
                CorpusRule::C1,
                format!("cannot read corpus: {error}"),
            ));
        }
    };
    let raw = match parse_no_duplicates(&bytes) {
        Ok(raw) => raw,
        Err(error) => {
            return Err(global_failure(CorpusRule::C1, error.to_string()));
        }
    };
    if let Some(message) = profile_error(&raw) {
        return Err(global_failure(CorpusRule::C1, message));
    }

    let mut corpus = match serde_json::from_value::<Corpus>(raw.clone()) {
        Ok(corpus) => corpus,
        Err(error) => return Err(global_failure(CorpusRule::C2, error.to_string())),
    };
    let mut failures = Vec::new();
    validate(&corpus, catalog, &mut failures);
    if !failures.is_empty() {
        failures
            .sort_by(|left, right| (&left.entry_id, left.rule).cmp(&(&right.entry_id, right.rule)));
        return Err(failures);
    }

    corpus.entries.sort_by(|left, right| left.id.cmp(&right.id));
    let digest = sha256_hex(&canonical_json(&raw));
    Ok(LoadedCorpus {
        corpus,
        raw,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    const CORPUS_DIGEST: &str = "5effe92ab5acf1dc09057bc496ec8eace8993103960448112f7bc377d14a83d3";
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempCorpus {
        path: PathBuf,
    }

    impl TempCorpus {
        fn new(contents: impl AsRef<[u8]>) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos();
            let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "smash-corpus-test-{}-{stamp}-{sequence}.json",
                std::process::id()
            ));
            fs::write(&path, contents).expect("write temporary corpus");
            Self { path }
        }

        fn from_value(value: &Value) -> Self {
            Self::new(serde_json::to_vec_pretty(value).expect("serialize temporary corpus"))
        }

        fn load(&self, catalog: &Catalog) -> Result<LoadedCorpus, Vec<CorpusFailure>> {
            load(&self.path, catalog)
        }
    }

    impl Drop for TempCorpus {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn committed_catalog() -> Catalog {
        smash_engine::catalog::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../catalog"
        )))
        .expect("committed catalog must be valid")
    }

    fn valid_bytes() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../faults/corpus.json"
        ))
    }

    fn valid_value() -> Value {
        parse_no_duplicates(valid_bytes()).expect("committed corpus parses")
    }

    fn load_value(value: &Value, catalog: &Catalog) -> Result<LoadedCorpus, Vec<CorpusFailure>> {
        TempCorpus::from_value(value).load(catalog)
    }

    fn entry_mut<'a>(value: &'a mut Value, id: &str) -> &'a mut Value {
        value["entries"]
            .as_array_mut()
            .expect("entries array")
            .iter_mut()
            .find(|entry| entry["id"] == json!(id))
            .expect("test entry exists")
    }

    fn assert_only_rule(result: Result<LoadedCorpus, Vec<CorpusFailure>>, rule: CorpusRule) {
        let failures = result.expect_err("mutated corpus must fail");
        assert!(!failures.is_empty());
        assert!(
            failures.iter().all(|failure| failure.rule == rule),
            "failures: {failures:#?}"
        );
    }

    fn assert_has_rule(result: Result<LoadedCorpus, Vec<CorpusFailure>>, rule: CorpusRule) {
        let failures = result.expect_err("mutated corpus must fail");
        assert!(
            failures.iter().any(|failure| failure.rule == rule),
            "failures: {failures:#?}"
        );
    }

    #[test]
    fn committed_corpus_loads_with_expected_digest_and_sorted_entries() {
        let temp = TempCorpus::new(valid_bytes());
        let loaded = temp.load(&committed_catalog()).expect("valid corpus");
        assert_eq!(loaded.digest, CORPUS_DIGEST);
        assert!(
            loaded
                .corpus
                .entries
                .windows(2)
                .all(|entries| entries[0].id < entries[1].id)
        );
        assert_eq!(loaded.corpus.entries.len(), 15);
    }

    #[test]
    fn c1_rejects_duplicate_json_members() {
        let raw = String::from_utf8(valid_bytes().to_vec()).expect("corpus is UTF-8");
        let raw = raw.replacen(
            "\"corpus_version\": \"0.1.0\",",
            "\"corpus_version\": \"0.1.0\", \"corpus_version\": \"0.1.0\",",
            1,
        );
        assert_ne!(raw.as_bytes(), valid_bytes());
        assert_only_rule(
            TempCorpus::new(raw).load(&committed_catalog()),
            CorpusRule::C1,
        );
    }

    #[test]
    fn c2_rejects_unknown_and_missing_required_nullable_fields() {
        let catalog = committed_catalog();

        let mut unknown = valid_value();
        unknown["unknown"] = json!(true);
        assert_only_rule(load_value(&unknown, &catalog), CorpusRule::C2);

        let mut nested_unknown = valid_value();
        entry_mut(&mut nested_unknown, "TAINT-101")["expected"]["fault"]["unknown"] = json!(false);
        assert_only_rule(load_value(&nested_unknown, &catalog), CorpusRule::C2);

        let mut missing_nullable = valid_value();
        entry_mut(&mut missing_nullable, "SESS-101")
            .as_object_mut()
            .expect("entry object")
            .remove("scenario");
        assert_only_rule(load_value(&missing_nullable, &catalog), CorpusRule::C2);
    }

    #[test]
    fn c3_rejects_an_id_with_the_wrong_shape() {
        let mut value = valid_value();
        entry_mut(&mut value, "INFRA-DIFF-201")["id"] = json!("INFRA-diff-201");
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C3);
    }

    #[test]
    fn c4_rejects_non_null_infrastructure_references() {
        let mut value = valid_value();
        entry_mut(&mut value, "INFRA-DIFF-201")["invariant"] = json!("SSM-TAINT-001");
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C4);
    }

    #[test]
    fn c5_rejects_an_oracle_that_does_not_match_the_family() {
        let mut value = valid_value();
        entry_mut(&mut value, "INFRA-DIFF-201")["oracle"] = json!("authenticated-retry-v1");
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C5);
    }

    #[test]
    fn c6_rejects_a_pending_entry_with_a_scenario() {
        let mut value = valid_value();
        entry_mut(&mut value, "SESS-101")["scenario"] = json!("taint_encoding_equiv");
        assert_has_rule(load_value(&value, &committed_catalog()), CorpusRule::C6);
    }

    #[test]
    fn c7_rejects_a_scenario_used_twice() {
        let mut value = valid_value();
        entry_mut(&mut value, "INFRA-DIFF-202")["scenario"] = json!("approve_all_gate");
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C7);
    }

    #[test]
    fn c8_rejects_missing_expectation_slots() {
        let mut value = valid_value();
        entry_mut(&mut value, "TAINT-101")["expected"]
            .as_object_mut()
            .expect("expectation object")
            .remove("fault");
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C8);
    }

    #[test]
    fn c9_rejects_a_pair_fault_expectation_with_zero_failures() {
        let mut value = valid_value();
        entry_mut(&mut value, "TAINT-101")["expected"]["fault"]["fail"] = json!(0);
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C9);
    }

    #[test]
    fn c10_rejects_a_clean_infrastructure_expectation() {
        let mut value = valid_value();
        entry_mut(&mut value, "INFRA-DIFF-203")["expected"]["run"]["inconclusive"] = json!(0);
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C10);
    }

    #[test]
    fn c11_rejects_an_unknown_invariant() {
        let mut value = valid_value();
        entry_mut(&mut value, "TAINT-101")["invariant"] = json!("SSM-UNKNOWN-999");
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C11);
    }

    #[test]
    fn c11_rejects_a_catalog_fixture_missing_from_the_corpus() {
        let mut value = valid_value();
        value["entries"]
            .as_array_mut()
            .expect("entries array")
            .retain(|entry| entry["id"] != json!("SESS-101"));
        assert_only_rule(load_value(&value, &committed_catalog()), CorpusRule::C11);
    }

    #[test]
    fn semantic_failures_are_sorted_by_entry_id_then_rule() {
        let mut value = valid_value();
        let first = entry_mut(&mut value, "TAINT-101");
        first["expected"]["fault"]["fail"] = json!(0);
        first["invariant"] = json!("SSM-UNKNOWN-999");
        entry_mut(&mut value, "INFRA-DIFF-201")["oracle"] = json!("authenticated-retry-v1");
        let failures = load_value(&value, &committed_catalog()).expect_err("invalid corpus");
        let keys: Vec<_> = failures
            .iter()
            .map(|failure| (&failure.entry_id, failure.rule))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn observations_serialize_in_their_own_vocabulary_and_round_trip() {
        let observation = Observation::DifferentialRun(DifferentialRunObservation {
            pass: 1,
            fail: 2,
            inconclusive: 0,
            error: 0,
            self_test: SelfTestStatus::Trusted,
            bundle_verify: BundleOutcome::Verified,
        });
        let value = serde_json::to_value(&observation).expect("serialize observation");
        assert_eq!(
            value,
            json!({
                "type": "differential_run",
                "pass": 1,
                "fail": 2,
                "inconclusive": 0,
                "error": 0,
                "self_test": "trusted",
                "bundle_verify": "verified"
            })
        );
        assert_eq!(
            serde_json::from_value::<Observation>(value).expect("deserialize observation"),
            observation
        );
    }

    #[test]
    fn digest_ignores_key_order_and_whitespace_but_tracks_counts() {
        let catalog = committed_catalog();
        let original = TempCorpus::new(valid_bytes())
            .load(&catalog)
            .expect("original corpus");

        let value = valid_value();
        let fields = value
            .as_object()
            .expect("top-level object")
            .iter()
            .rev()
            .map(|(key, value)| {
                format!(
                    "{}: {}",
                    serde_json::to_string(key).expect("key string"),
                    serde_json::to_string_pretty(value).expect("field value")
                )
            })
            .collect::<Vec<_>>()
            .join(",\n");
        let reformatted = TempCorpus::new(format!("{{\n{fields}\n}}"))
            .load(&catalog)
            .expect("reformatted corpus");
        assert_eq!(reformatted.digest, original.digest);

        let mut changed = value;
        entry_mut(&mut changed, "TAINT-101")["expected"]["fault"]["fail"] = json!(3);
        let changed = load_value(&changed, &catalog).expect("changed valid corpus");
        assert_ne!(changed.digest, original.digest);
    }
}
