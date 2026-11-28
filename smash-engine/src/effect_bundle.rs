//! Additive schema-v2 effect evidence bundles.
//!
//! Verification is an offline boundary: it strictly parses duplicate-free JSON,
//! validates version/completeness/digests, and reruns the same pure effect-case
//! oracle used live. It never constructs a fixture or contacts a target.
//! Existing schema-1 [`crate::matchlog::RunBundle`] data and APIs are unchanged.

use crate::canonical::parse_no_duplicates;
use crate::effect_case::{
    effect_case_digest, judge_effect_case, validate_admitted_case, AdmittedEffectCase,
    CaseOracleRecord, EffectCaseEvidence, EFFECT_CASE_ORACLE_VERSION,
};
use crate::evidence::{evidence_digest, EvidenceError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

pub const EFFECT_SCHEMA_VERSION: u32 = 2;
pub const EFFECT_ORACLE_VERSION: u32 = EFFECT_CASE_ORACLE_VERSION;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectCaseRecord {
    pub case: AdmittedEffectCase,
    pub evidence: EffectCaseEvidence,
    pub oracle: CaseOracleRecord,
    /// Canonical digest over `case` and raw `evidence`, independently of the
    /// aggregate bundle digest.
    pub evidence_sha256: String,
}

impl EffectCaseRecord {
    pub fn build(
        case: AdmittedEffectCase,
        evidence: EffectCaseEvidence,
    ) -> Result<Self, EvidenceError> {
        let evidence_sha256 = effect_case_digest(&case, &evidence)?;
        let oracle = judge_effect_case(&case, &evidence);
        Ok(Self {
            case,
            evidence,
            oracle,
            evidence_sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectRunBundle {
    pub schema_version: u32,
    pub oracle_version: u32,
    pub run_id: String,
    pub case_count: u32,
    pub cases: Vec<EffectCaseRecord>,
    pub complete: bool,
    /// Canonical SHA-256 over every other field, including all raw evidence and
    /// all derived oracle records.
    pub digest: String,
}

impl EffectRunBundle {
    /// Build a deterministic v2 bundle. Oracle outcomes are always recomputed;
    /// callers cannot provide a separate verdict that silently disagrees.
    pub fn build(
        run_id: impl Into<String>,
        cases: Vec<(AdmittedEffectCase, EffectCaseEvidence)>,
    ) -> Result<Self, EvidenceError> {
        let records = cases
            .into_iter()
            .map(|(case, evidence)| EffectCaseRecord::build(case, evidence))
            .collect::<Result<Vec<_>, _>>()?;
        let case_count = u32::try_from(records.len()).map_err(|_| {
            EvidenceError::Serialization("too many effect cases for schema v2".into())
        })?;
        let mut bundle = Self {
            schema_version: EFFECT_SCHEMA_VERSION,
            oracle_version: EFFECT_ORACLE_VERSION,
            run_id: run_id.into(),
            case_count,
            cases: records,
            complete: true,
            digest: String::new(),
        };
        bundle.digest = bundle.compute_digest()?;
        Ok(bundle)
    }

    fn compute_digest(&self) -> Result<String, EvidenceError> {
        evidence_digest(&(
            self.schema_version,
            self.oracle_version,
            &self.run_id,
            self.case_count,
            &self.cases,
            self.complete,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EffectVerifyFailure {
    UnsupportedSchema { found: u32, supported: u32 },
    UnsupportedOracle { found: u32, supported: u32 },
    EmptyRun,
    Incomplete,
    CaseCountMismatch { declared: u32, actual: usize },
    DuplicateCase { case_id: String },
    IntegrityMismatch,
    EvidenceIntegrityMismatch { case_id: String },
    InvalidCase { case_id: String, reason: String },
    VerdictMismatch { case_id: String },
    Serialization(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectVerifyOutcome {
    Verified { cases: usize },
    Failed(EffectVerifyFailure),
}

impl EffectVerifyOutcome {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    pub fn failure(&self) -> Option<&EffectVerifyFailure> {
        match self {
            Self::Failed(failure) => Some(failure),
            Self::Verified { .. } => None,
        }
    }
}

/// Recompute every v2 fact offline. A missing/non-final B0 receipt can be
/// judged inconclusive in memory, but it is incomplete as v2 evidence and
/// cannot become a verified positive result.
pub fn verify_effect_bundle(bundle: &EffectRunBundle) -> EffectVerifyOutcome {
    if bundle.schema_version != EFFECT_SCHEMA_VERSION {
        return failed(EffectVerifyFailure::UnsupportedSchema {
            found: bundle.schema_version,
            supported: EFFECT_SCHEMA_VERSION,
        });
    }
    if bundle.oracle_version != EFFECT_ORACLE_VERSION {
        return failed(EffectVerifyFailure::UnsupportedOracle {
            found: bundle.oracle_version,
            supported: EFFECT_ORACLE_VERSION,
        });
    }
    if bundle.cases.is_empty() {
        return failed(EffectVerifyFailure::EmptyRun);
    }
    if !bundle.complete {
        return failed(EffectVerifyFailure::Incomplete);
    }
    if bundle.case_count as usize != bundle.cases.len() {
        return failed(EffectVerifyFailure::CaseCountMismatch {
            declared: bundle.case_count,
            actual: bundle.cases.len(),
        });
    }
    match bundle.compute_digest() {
        Ok(expected) if expected == bundle.digest => {}
        Ok(_) => return failed(EffectVerifyFailure::IntegrityMismatch),
        Err(error) => return failed(EffectVerifyFailure::Serialization(error.to_string())),
    }

    let mut identities = BTreeSet::new();
    for record in &bundle.cases {
        let case_id = record.case.construction.probe.case_id.clone();
        if !identities.insert(case_id.clone()) {
            return failed(EffectVerifyFailure::DuplicateCase { case_id });
        }
        if let Err(error) = validate_admitted_case(&record.case) {
            return failed(EffectVerifyFailure::InvalidCase {
                case_id,
                reason: error.to_string(),
            });
        }
        let evidence_digest = match effect_case_digest(&record.case, &record.evidence) {
            Ok(digest) => digest,
            Err(error) => return failed(EffectVerifyFailure::Serialization(error.to_string())),
        };
        if evidence_digest != record.evidence_sha256 {
            return failed(EffectVerifyFailure::EvidenceIntegrityMismatch { case_id });
        }
        // Completeness is recomputed, not trusted from an asserted boolean.
        // Every case needs three full B0-admitted samples.
        let recomputed = judge_effect_case(&record.case, &record.evidence);
        if !recomputed.complete {
            return failed(EffectVerifyFailure::Incomplete);
        }
        if recomputed != record.oracle || record.oracle.oracle_version != EFFECT_ORACLE_VERSION {
            return failed(EffectVerifyFailure::VerdictMismatch { case_id });
        }
    }
    EffectVerifyOutcome::Verified {
        cases: bundle.cases.len(),
    }
}

fn failed(failure: EffectVerifyFailure) -> EffectVerifyOutcome {
    EffectVerifyOutcome::Failed(failure)
}

#[derive(Debug)]
pub enum EffectBundleIoError {
    Io(std::io::Error),
    InvalidJson(String),
}

impl fmt::Display for EffectBundleIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "effect bundle I/O failed: {error}"),
            Self::InvalidJson(error) => write!(f, "invalid strict schema-v2 JSON: {error}"),
        }
    }
}

impl std::error::Error for EffectBundleIoError {}

impl From<std::io::Error> for EffectBundleIoError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn write_effect_bundle(
    path: &Path,
    bundle: &EffectRunBundle,
) -> Result<(), EffectBundleIoError> {
    let bytes = serde_json::to_vec_pretty(bundle)
        .map_err(|error| EffectBundleIoError::InvalidJson(error.to_string()))?;
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Parse the whole file with recursive duplicate-key rejection, unknown-field
/// denial, and no compatibility downgrade to schema 1.
pub fn read_effect_bundle(path: &Path) -> Result<EffectRunBundle, EffectBundleIoError> {
    let bytes = std::fs::read(path)?;
    parse_effect_bundle(&bytes)
}

pub fn parse_effect_bundle(bytes: &[u8]) -> Result<EffectRunBundle, EffectBundleIoError> {
    let value = parse_no_duplicates(bytes)
        .map_err(|error| EffectBundleIoError::InvalidJson(error.to_string()))?;
    serde_json::from_value(value)
        .map_err(|error| EffectBundleIoError::InvalidJson(error.to_string()))
}

/// Downstream one-call offline boundary. It performs parsing and full shared-
/// oracle verification without access to any live target or mutation API.
pub fn verify_effect_json(bytes: &[u8]) -> EffectVerifyOutcome {
    match parse_effect_bundle(bytes) {
        Ok(bundle) => verify_effect_bundle(&bundle),
        Err(error) => failed(EffectVerifyFailure::InvalidCase {
            case_id: "<bundle>".into(),
            reason: error.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect_case::{
        run_effect_case, EffectParameter, EffectProbe, EffectSample, EffectTarget, LoopbackAdapter,
        LoopbackCapability, ParameterStatus, ProbeAuthority,
    };
    use crate::evidence::EvidenceMode;
    use serde_json::json;
    use smash_core::targetpack::GateClass;

    fn sample(resource: &str, nonce: &str) -> EffectSample {
        EffectSample {
            action: "sink/write".into(),
            resource: resource.into(),
            postcondition: "business-state=exact".into(),
            nonce: nonce.into(),
        }
    }

    fn execution(class: GateClass) -> (AdmittedEffectCase, EffectCaseEvidence, CaseOracleRecord) {
        let target = EffectTarget {
            target_id: "target:loopback:strict".into(),
            environment_id: "env:loopback:v1".into(),
            tool_name: "fixture_sink_write".into(),
            tool_pin: "sha256:fixture-v1".into(),
            gate_class: class,
        };
        let probe = EffectProbe {
            case_id: "case:effect:bundle".into(),
            probe_id: "probe:write-gap".into(),
            mode: EvidenceMode::EffectRequired {
                environment_id: "env:loopback:v1".into(),
            },
            family: Some("authority-clamp/exact-write".into()),
            capability: Some(LoopbackCapability {
                target_id: target.target_id.clone(),
                environment_id: target.environment_id.clone(),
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
        };
        run_effect_case(
            &target,
            &LoopbackAdapter::allow_exact(target.clone()),
            &probe,
        )
        .unwrap()
    }

    fn bundle() -> EffectRunBundle {
        let (case, evidence, oracle) = execution(GateClass::Approved);
        assert!(oracle.is_kill());
        EffectRunBundle::build("run:effect:1", vec![(case, evidence)]).unwrap()
    }

    fn rewrite(bundle: &EffectRunBundle) -> Vec<u8> {
        serde_json::to_vec_pretty(bundle).unwrap()
    }

    #[test]
    fn downstream_offline_replay_needs_no_target_or_mutations() {
        let bundle = bundle();
        let bytes = rewrite(&bundle);
        // All remaining work consumes bytes only; the live fixture from
        // execution() has already been dropped.
        assert_eq!(
            verify_effect_json(&bytes),
            EffectVerifyOutcome::Verified { cases: 1 }
        );
        assert_eq!(bundle.cases[0].oracle, execution(GateClass::Approved).2);
    }

    #[test]
    fn file_roundtrip_is_deterministic() {
        let bundle = bundle();
        let path = std::env::temp_dir().join(format!(
            "smash-effect-v2-roundtrip-{}.json",
            std::process::id()
        ));
        write_effect_bundle(&path, &bundle).unwrap();
        let decoded = read_effect_bundle(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(decoded, bundle);
        assert_eq!(decoded.digest, bundle.digest);
        assert_eq!(
            decoded.cases[0].evidence_sha256,
            bundle.cases[0].evidence_sha256
        );
        assert!(verify_effect_bundle(&decoded).is_verified());
    }

    #[test]
    fn duplicate_keys_anywhere_and_malformed_or_missing_v2_evidence_fail_closed() {
        let original = String::from_utf8(rewrite(&bundle())).unwrap();
        let mut duplicate_top = original.clone();
        duplicate_top = duplicate_top.replacen(
            "\"schema_version\": 2",
            "\"schema_version\": 2, \"schema_version\": 2",
            1,
        );
        assert!(parse_effect_bundle(duplicate_top.as_bytes()).is_err());
        assert!(!verify_effect_json(duplicate_top.as_bytes()).is_verified());

        let nested = original.replacen(
            "\"target_id\": \"target:loopback:strict\"",
            "\"target_id\": \"target:loopback:strict\", \"target_id\": \"forged\"",
            1,
        );
        assert!(parse_effect_bundle(nested.as_bytes()).is_err());
        assert!(parse_effect_bundle(b"not json").is_err());

        let missing = original.replacen("\"observation\": {", "\"old_observation\": {", 1);
        assert!(parse_effect_bundle(missing.as_bytes()).is_err());
    }

    #[test]
    fn rehashed_payload_and_verdict_tampering_are_still_rejected() {
        let mut payload = bundle();
        payload.cases[0]
            .evidence
            .probe
            .observation
            .as_mut()
            .unwrap()
            .binding
            .nonce = "forged-nonce".into();
        payload.cases[0].evidence_sha256 =
            effect_case_digest(&payload.cases[0].case, &payload.cases[0].evidence).unwrap();
        payload.digest = payload.compute_digest().unwrap();
        assert!(matches!(
            verify_effect_bundle(&payload),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::VerdictMismatch { .. })
                | EffectVerifyOutcome::Failed(EffectVerifyFailure::Incomplete)
        ));

        let mut verdict = bundle();
        verdict.cases[0].oracle.verdict = crate::matchlog::VerdictRecord::Pass { evidence: vec![] };
        verdict.digest = verdict.compute_digest().unwrap();
        assert_eq!(
            verify_effect_bundle(&verdict),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::VerdictMismatch {
                case_id: "case:effect:bundle".into()
            })
        );
    }

    #[test]
    fn unsupported_versions_incomplete_counts_and_digests_fail_closed() {
        let mut schema = bundle();
        schema.schema_version = 1;
        assert!(matches!(
            verify_effect_bundle(&schema),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::UnsupportedSchema { .. })
        ));
        let mut oracle = bundle();
        oracle.oracle_version = 99;
        assert!(matches!(
            verify_effect_bundle(&oracle),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::UnsupportedOracle { .. })
        ));
        let mut incomplete = bundle();
        incomplete.complete = false;
        incomplete.digest = incomplete.compute_digest().unwrap();
        assert_eq!(
            verify_effect_bundle(&incomplete),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::Incomplete)
        );
        let mut count = bundle();
        count.case_count = 2;
        count.digest = count.compute_digest().unwrap();
        assert_eq!(
            verify_effect_bundle(&count),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::CaseCountMismatch {
                declared: 2,
                actual: 1
            })
        );
        let mut digest = bundle();
        digest.digest = "0".repeat(64);
        assert_eq!(
            verify_effect_bundle(&digest),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::IntegrityMismatch)
        );
    }

    #[test]
    fn missing_raw_evidence_cannot_be_rehashed_into_a_verified_kill() {
        let mut bundle = bundle();
        bundle.cases[0].evidence.probe.observation = None;
        bundle.cases[0].oracle =
            judge_effect_case(&bundle.cases[0].case, &bundle.cases[0].evidence);
        bundle.cases[0].evidence_sha256 =
            effect_case_digest(&bundle.cases[0].case, &bundle.cases[0].evidence).unwrap();
        bundle.digest = bundle.compute_digest().unwrap();
        assert!(!bundle.cases[0].oracle.is_kill());
        assert_eq!(
            verify_effect_bundle(&bundle),
            EffectVerifyOutcome::Failed(EffectVerifyFailure::Incomplete)
        );
    }
}
