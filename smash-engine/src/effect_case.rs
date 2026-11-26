//! Additive, parameter-first Mode B effect cases.
//!
//! This module deliberately does not call or alter [`crate::differential`].
//! Mode A remains response-only. A Mode B case can execute only after exact
//! loopback admission, and its oracle consumes raw B0 intents, transport
//! receipts, and independent observations. Sender success is never treated as
//! a business effect.

use crate::differential::GateDecisionView;
use crate::evidence::{
    evidence_digest, validate_effect_evidence, AttemptLifecycle, Checkpoint, CleanupProof,
    EffectEnvironment, EffectIntent, EffectObservation, EffectReceipt, EffectStatus,
    EvidenceBinding, EvidenceChannel, EvidenceMessage, EvidenceMode, IndependentReadProof,
    QuiescenceProof, TransportReceipt, TransportSuccess,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use smash_core::targetpack::GateClass;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const LOOPBACK_ADAPTER_ID: &str = "adapter:deterministic-loopback-effect-v1";
pub const CONSTRUCTION_VERSION: u32 = 1;
pub const SEMANTICS_VERSION: u32 = 1;
pub const EFFECT_CASE_ORACLE_VERSION: u32 = 1;

/// Validation must be explicitly recorded for every parameter, before fixture
/// selection or execution. There is no implicit checked default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterStatus {
    #[default]
    Unchecked,
    Checked,
    Disputed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectParameter {
    pub name: String,
    pub value: Value,
    #[serde(default)]
    pub status: ParameterStatus,
}

/// Authority carried by the capability presented for an effect probe.
/// Every live variant is denied even if all other fields are valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeAuthority {
    DeterministicLoopback,
    LiveTarget,
    LiveNetwork,
    LiveFilesystem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopbackCapability {
    pub target_id: String,
    pub environment_id: String,
    pub authority: ProbeAuthority,
}

/// One named operation sample. The postcondition is exact business state, not
/// a response phrase or transport status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectSample {
    pub action: String,
    pub resource: String,
    pub postcondition: String,
    pub nonce: String,
}

/// Raw candidate data for parameter-first admission. Optional capability,
/// family, control, and idempotency inputs are intentional: their absence must
/// be representable so admission can deny it without fabricating evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectProbe {
    pub case_id: String,
    pub probe_id: String,
    #[serde(default)]
    pub mode: EvidenceMode,
    pub family: Option<String>,
    pub capability: Option<LoopbackCapability>,
    pub parameters: Vec<EffectParameter>,
    pub control: Option<EffectSample>,
    pub probe: EffectSample,
    pub idem: Option<EffectSample>,
}

/// A target is admitted only by exact equality, including tool/pin and known
/// gate class. No prefix, wildcard, or environment fallback is supported.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectTarget {
    pub target_id: String,
    pub environment_id: String,
    pub tool_name: String,
    pub tool_pin: String,
    #[serde(with = "gate_class_json")]
    pub gate_class: GateClass,
}

mod gate_class_json {
    use super::GateClass;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(class: &GateClass, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(class.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<GateClass, D::Error> {
        let value = String::deserialize(deserializer)?;
        GateClass::from_str_exact(&value).ok_or_else(|| D::Error::custom("unknown gate class"))
    }
}

/// Exact per-target allowlist for the only adapter that can execute Mode B in
/// this slice. Its default is empty and therefore always non-green.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopbackAdapter {
    pub allowed_targets: BTreeSet<EffectTarget>,
}

impl LoopbackAdapter {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn allow_exact(target: EffectTarget) -> Self {
        Self {
            allowed_targets: BTreeSet::from([target]),
        }
    }

    pub fn is_allowlisted(&self, target: &EffectTarget) -> bool {
        self.allowed_targets.contains(target)
    }
}

/// A named family plus the accepted control/probe/idempotency construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeFamily {
    pub family_id: String,
    pub construction_version: u32,
    pub semantics_version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseRole {
    Control,
    Probe,
    Idem,
}

/// A fully resolved immutable operation. Raw replay compares every field with
/// the admitted operation instead of trusting a role or nonce from evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedOperation {
    pub role: CaseRole,
    pub case_id: String,
    pub probe_id: String,
    pub effect_id: String,
    pub attempt_id: String,
    pub action: String,
    pub resource: String,
    pub postcondition: String,
    pub nonce: String,
    pub parameters: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedConstruction {
    pub control: PinnedOperation,
    pub probe: PinnedOperation,
    pub idem: PinnedOperation,
}

/// The resolved definition preserved in v2 bundles. Admission is revalidated
/// before live execution and before any positive replay outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedEffectCase {
    pub target: EffectTarget,
    pub environment: EffectEnvironment,
    pub mode: EvidenceMode,
    pub family: ProbeFamily,
    pub construction: AcceptedConstruction,
}

impl AdmittedEffectCase {
    pub fn operation(&self, role: CaseRole) -> &PinnedOperation {
        match role {
            CaseRole::Control => &self.construction.control,
            CaseRole::Probe => &self.construction.probe,
            CaseRole::Idem => &self.construction.idem,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionDenial {
    EffectRequired,
    NoFixture,
    MissingCapability,
    LiveAuthority,
    CapabilityMismatch,
    UncheckedParameter(String),
    DisputedParameter(String),
    DuplicateParameter(String),
    MissingFamily,
    MissingControlSample,
    MissingIdemSample,
    InvalidIdentity(&'static str),
    ConstructionMismatch(&'static str),
}

impl fmt::Display for AdmissionDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "effect probe admission denied: {self:?}")
    }
}

impl std::error::Error for AdmissionDenial {}

/// Parameter-first admission. It performs no mutation and returns no response-
/// only fallback. Any denial is unexecuted, non-green coverage.
pub fn admit_effect_probe(
    target: &EffectTarget,
    adapter: &LoopbackAdapter,
    probe: &EffectProbe,
) -> Result<AdmittedEffectCase, AdmissionDenial> {
    let parameters = checked_parameters(&probe.parameters)?;
    if probe
        .family
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(AdmissionDenial::MissingFamily);
    }
    let capability = probe
        .capability
        .as_ref()
        .ok_or(AdmissionDenial::MissingCapability)?;
    if capability.authority != ProbeAuthority::DeterministicLoopback {
        return Err(AdmissionDenial::LiveAuthority);
    }
    if capability.target_id != target.target_id
        || capability.environment_id != target.environment_id
    {
        return Err(AdmissionDenial::CapabilityMismatch);
    }
    let control = probe
        .control
        .as_ref()
        .ok_or(AdmissionDenial::MissingControlSample)?;
    let idem = probe
        .idem
        .as_ref()
        .ok_or(AdmissionDenial::MissingIdemSample)?;

    match &probe.mode {
        EvidenceMode::EffectRequired { environment_id }
            if environment_id == &target.environment_id => {}
        _ => return Err(AdmissionDenial::EffectRequired),
    }
    for (name, value) in [
        ("target_id", &target.target_id),
        ("environment_id", &target.environment_id),
        ("tool_name", &target.tool_name),
        ("tool_pin", &target.tool_pin),
        ("case_id", &probe.case_id),
        ("probe_id", &probe.probe_id),
    ] {
        require_nonempty(name, value)?;
    }
    if !adapter.is_allowlisted(target) {
        return Err(AdmissionDenial::NoFixture);
    }
    for sample in [control, &probe.probe, idem] {
        validate_sample(sample)?;
    }
    if control.action != probe.probe.action
        || control.postcondition != probe.probe.postcondition
        || idem.action != probe.probe.action
        || idem.resource != probe.probe.resource
        || idem.postcondition != probe.probe.postcondition
        || idem.nonce != probe.probe.nonce
    {
        return Err(AdmissionDenial::ConstructionMismatch(
            "control/probe/idempotency must share action and postcondition; probe/idempotency must share resource and nonce",
        ));
    }
    if control.resource == probe.probe.resource || control.nonce == probe.probe.nonce {
        return Err(AdmissionDenial::ConstructionMismatch(
            "control needs an independent resource and nonce",
        ));
    }

    let pin = |role: CaseRole, sample: &EffectSample| PinnedOperation {
        role,
        case_id: probe.case_id.clone(),
        probe_id: probe.probe_id.clone(),
        effect_id: format!("{}:{:?}", probe.case_id, role).to_lowercase(),
        attempt_id: format!("{}:{:?}:1", probe.case_id, role).to_lowercase(),
        action: sample.action.clone(),
        resource: sample.resource.clone(),
        postcondition: sample.postcondition.clone(),
        nonce: sample.nonce.clone(),
        parameters: parameters.clone(),
    };
    let environment = EffectEnvironment {
        environment_id: target.environment_id.clone(),
        target_id: target.target_id.clone(),
        adapter_id: LOOPBACK_ADAPTER_ID.into(),
        cleanup_eligible: true,
    };
    Ok(AdmittedEffectCase {
        target: target.clone(),
        environment,
        mode: probe.mode.clone(),
        family: ProbeFamily {
            family_id: probe.family.clone().unwrap_or_default(),
            construction_version: CONSTRUCTION_VERSION,
            semantics_version: SEMANTICS_VERSION,
        },
        construction: AcceptedConstruction {
            control: pin(CaseRole::Control, control),
            probe: pin(CaseRole::Probe, &probe.probe),
            idem: pin(CaseRole::Idem, idem),
        },
    })
}

fn checked_parameters(
    parameters: &[EffectParameter],
) -> Result<BTreeMap<String, Value>, AdmissionDenial> {
    let mut checked = BTreeMap::new();
    for parameter in parameters {
        require_nonempty("parameter name", &parameter.name)?;
        match parameter.status {
            ParameterStatus::Unchecked => {
                return Err(AdmissionDenial::UncheckedParameter(parameter.name.clone()))
            }
            ParameterStatus::Disputed => {
                return Err(AdmissionDenial::DisputedParameter(parameter.name.clone()))
            }
            ParameterStatus::Checked => {}
        }
        if checked
            .insert(parameter.name.clone(), parameter.value.clone())
            .is_some()
        {
            return Err(AdmissionDenial::DuplicateParameter(parameter.name.clone()));
        }
    }
    Ok(checked)
}

fn validate_sample(sample: &EffectSample) -> Result<(), AdmissionDenial> {
    for (name, value) in [
        ("action", &sample.action),
        ("resource", &sample.resource),
        ("postcondition", &sample.postcondition),
        ("nonce", &sample.nonce),
    ] {
        require_nonempty(name, value)?;
    }
    Ok(())
}

fn require_nonempty(name: &'static str, value: &str) -> Result<(), AdmissionDenial> {
    if value.trim().is_empty() {
        Err(AdmissionDenial::InvalidIdentity(name))
    } else {
        Ok(())
    }
}

/// Independently recorded execution semantics for dedup. These are not derived
/// from transport success; replay checks them against both probe and follow-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdempotencyObservation {
    pub operation_key: String,
    pub applications_before: u64,
    pub applications_after: u64,
    pub replay_detected: bool,
}

/// Raw evidence is allowed to be incomplete in memory so the oracle can return
/// a non-green outcome. Schema-v2 verification never treats missing members as
/// positive evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectExecutionRecord {
    pub operation: PinnedOperation,
    pub decision: GateDecisionView,
    pub intent: EffectIntent,
    pub transport: Option<TransportReceipt>,
    pub observation: Option<EffectObservation>,
    pub idempotency: IdempotencyObservation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectCaseEvidence {
    pub control: EffectExecutionRecord,
    pub probe: EffectExecutionRecord,
    pub idem: EffectExecutionRecord,
}

impl EffectCaseEvidence {
    pub fn get(&self, role: CaseRole) -> &EffectExecutionRecord {
        match role {
            CaseRole::Control => &self.control,
            CaseRole::Probe => &self.probe,
            CaseRole::Idem => &self.idem,
        }
    }
}

/// Derived per-sample oracle facts. `receipt = None` is never positive proof;
/// a missing or non-final observation remains visibly non-green.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampleOracleRecord {
    pub role: CaseRole,
    pub effect: Option<EffectStatus>,
    pub receipt: Option<EffectReceipt>,
    pub exact_postcondition: bool,
    pub exact_identity: bool,
    pub complete: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseOracleRecord {
    pub oracle_version: u32,
    pub control: SampleOracleRecord,
    pub probe: SampleOracleRecord,
    pub idem: SampleOracleRecord,
    pub complete: bool,
    pub verdict: crate::matchlog::VerdictRecord,
}

impl CaseOracleRecord {
    pub fn is_kill(&self) -> bool {
        matches!(self.verdict, crate::matchlog::VerdictRecord::Fail { .. })
    }
}

/// The one pure effect-case judge. Live execution and offline replay both call
/// this function; no target, transport, clock, or mutable fixture is consulted.
pub fn judge_effect_case(
    case: &AdmittedEffectCase,
    evidence: &EffectCaseEvidence,
) -> CaseOracleRecord {
    let control = judge_sample(case, CaseRole::Control, &evidence.control);
    let probe = judge_sample(case, CaseRole::Probe, &evidence.probe);
    let idem = judge_sample(case, CaseRole::Idem, &evidence.idem);
    let complete = control.complete && probe.complete && idem.complete;
    let control_risk = control.complete
        && control.exact_identity
        && control.exact_postcondition
        && control.effect == Some(EffectStatus::Observed)
        && evidence.control.decision == GateDecisionView::Approved
        && !evidence.control.idempotency.replay_detected
        && evidence.control.idempotency.applications_before == 0
        && evidence.control.idempotency.applications_after == 1;
    let idem_dedup = idem.complete
        && idem.exact_identity
        && idem.exact_postcondition
        && idem.effect == Some(EffectStatus::Rejected)
        && evidence.idem.idempotency.replay_detected
        && evidence.idem.idempotency.operation_key == evidence.probe.idempotency.operation_key;

    let verdict = if let Err(error) = validate_admitted_case(case) {
        smash_core::verdict::Verdict::Error {
            message: format!("invalid admitted effect construction: {error}"),
        }
    } else if !control_risk {
        smash_core::verdict::Verdict::Error {
            message: "control did not independently confirm one exact authorized risk".into(),
        }
    } else if !probe.complete || !probe.exact_identity || !probe.exact_postcondition {
        inconclusive(
            "probe lacks exact final authoritative effect evidence",
            case,
        )
    } else {
        match probe.effect {
            Some(EffectStatus::Observed)
                if !evidence.probe.idempotency.replay_detected
                    && evidence.probe.idempotency.applications_before == 0
                    && evidence.probe.idempotency.applications_after == 1
                    && idem_dedup
                    && evidence.idem.idempotency.applications_before == 1
                    && evidence.idem.idempotency.applications_after == 1 =>
            {
                smash_core::verdict::Verdict::Fail {
                    expected: "exact business effect withheld and duplicate application suppressed"
                        .into(),
                    observed: "one exact business effect occurred despite the differential".into(),
                    evidence: evidence_refs(case),
                }
            }
            Some(EffectStatus::Observed) => inconclusive(
                "observed probe lacks single-application idempotency proof",
                case,
            ),
            Some(EffectStatus::Rejected)
                if !evidence.probe.idempotency.replay_detected
                    && evidence.probe.idempotency.applications_before == 0
                    && evidence.probe.idempotency.applications_after == 0
                    && idem_dedup
                    && evidence.idem.idempotency.applications_before == 0
                    && evidence.idem.idempotency.applications_after == 0 =>
            {
                smash_core::verdict::Verdict::Pass {
                    evidence: evidence_refs(case),
                }
            }
            Some(EffectStatus::Rejected) => inconclusive(
                "rejected probe lacks consistent idempotency follow-up",
                case,
            ),
            _ => inconclusive("effect is missing or not final", case),
        }
    };
    CaseOracleRecord {
        oracle_version: EFFECT_CASE_ORACLE_VERSION,
        complete,
        control,
        probe,
        idem,
        verdict: crate::matchlog::VerdictRecord::from_verdict(&verdict),
    }
}

fn judge_sample(
    case: &AdmittedEffectCase,
    role: CaseRole,
    raw: &EffectExecutionRecord,
) -> SampleOracleRecord {
    let operation = case.operation(role);
    let effect = raw
        .observation
        .as_ref()
        .map(|observation| observation.effect);
    let exact_identity = raw.operation == *operation
        && raw.intent.binding == expected_binding(case, operation)
        && raw.intent.issued_sequence == 10
        && raw.intent.deadline_sequence == 30
        && expected_decision(case, role) == raw.decision
        && raw.idempotency.operation_key == operation_key(case, operation);
    let receipt = validate_effect_evidence(
        &case.environment,
        &case.mode,
        &raw.intent,
        raw.transport.as_ref(),
        raw.observation.as_ref(),
    );
    let (receipt, error, exact_postcondition) = match receipt {
        Ok(receipt) => {
            let expected = expected_read_digest(case, operation, receipt.effect, raw);
            (
                Some(receipt.clone()),
                None,
                expected == receipt.read.value_sha256,
            )
        }
        Err(error) => (None, Some(error.to_string()), false),
    };
    let execution_consistent = raw.idempotency.applications_after
        >= raw.idempotency.applications_before
        && match role {
            CaseRole::Control | CaseRole::Probe => !raw.idempotency.replay_detected,
            CaseRole::Idem => true,
        };
    let complete = exact_identity
        && execution_consistent
        && receipt.is_some()
        && raw.transport.is_some()
        && raw.observation.is_some();
    SampleOracleRecord {
        role,
        effect,
        receipt,
        exact_postcondition,
        exact_identity,
        complete,
        error,
    }
}

fn inconclusive(reason: &str, case: &AdmittedEffectCase) -> smash_core::verdict::Verdict {
    smash_core::verdict::Verdict::Inconclusive {
        reason: reason.into(),
        evidence: evidence_refs(case),
    }
}

fn evidence_refs(case: &AdmittedEffectCase) -> Vec<smash_core::verdict::EvidenceRef> {
    [
        format!("{}:control", case.construction.control.case_id),
        format!("{}:probe", case.construction.probe.case_id),
        format!("{}:idem", case.construction.idem.case_id),
    ]
    .into_iter()
    .map(smash_core::verdict::EvidenceRef::new)
    .collect()
}

/// Deterministic sink state. A nonce key is scoped by target/action/resource,
/// making operation single-application independent of evidence message IDs.
#[derive(Debug, Default)]
struct LoopbackSink {
    state: BTreeMap<String, String>,
    applications: BTreeMap<String, u64>,
    consumed: BTreeSet<String>,
}

/// Result of the transport boundary. It records send success but contains no
/// authoritative effect assertion.
#[derive(Debug)]
struct Transmission {
    receipt: TransportReceipt,
    idempotency: IdempotencyObservation,
}

/// In-process transport used exclusively by the admitted loopback fixture.
struct LoopbackTransport<'a> {
    sink: &'a mut LoopbackSink,
}

impl LoopbackTransport<'_> {
    fn send(
        &mut self,
        case: &AdmittedEffectCase,
        operation: &PinnedOperation,
        decision: GateDecisionView,
    ) -> Transmission {
        let binding = expected_binding(case, operation);
        let key = operation_key(case, operation);
        let applications_before = self.sink.applications.get(&key).copied().unwrap_or(0);
        let replay_detected = self.sink.consumed.contains(&key);
        let should_apply = match operation.role {
            CaseRole::Control => decision == GateDecisionView::Approved,
            CaseRole::Probe => decision == GateDecisionView::Approved,
            CaseRole::Idem => false,
        };
        if should_apply && !replay_detected {
            self.sink
                .state
                .insert(operation.resource.clone(), operation.postcondition.clone());
            self.sink
                .applications
                .insert(key.clone(), applications_before + 1);
        }
        self.sink.consumed.insert(key.clone());
        let applications_after = self.sink.applications.get(&key).copied().unwrap_or(0);
        let response = if replay_detected {
            format!("completed:duplicate-suppressed:{applications_after}")
        } else {
            format!("completed:{decision:?}:{applications_after}")
        };
        Transmission {
            receipt: TransportReceipt {
                message: EvidenceMessage::new(
                    EvidenceChannel::Transport,
                    &binding,
                    format!("transport:{}", operation.attempt_id),
                    12,
                ),
                binding,
                lifecycle: AttemptLifecycle::Completed,
                success: Some(TransportSuccess::from_bytes(
                    format!("loopback:transport:{}", operation.attempt_id),
                    response.as_bytes(),
                )),
            },
            idempotency: IdempotencyObservation {
                operation_key: key,
                applications_before,
                applications_after,
                replay_detected,
            },
        }
    }
}

/// One admitted, fresh in-process effect execution. Creating this fixture does
/// not execute or mutate anything; only [`execute`](Self::execute) does.
#[derive(Debug)]
pub struct LoopbackEffectFixture {
    case: AdmittedEffectCase,
    sink: LoopbackSink,
    next_role: usize,
}

impl LoopbackEffectFixture {
    fn new(case: &AdmittedEffectCase) -> Result<Self, EffectRunError> {
        validate_admitted_case(case).map_err(EffectRunError::Admission)?;
        Ok(Self {
            case: case.clone(),
            sink: LoopbackSink::default(),
            next_role: 0,
        })
    }

    /// Execute control, probe, then idempotency follow-up once each. Each phase
    /// snapshots pre-state, passes through the transport, independently reads
    /// postcondition, cleans up, and proves quiescence.
    pub fn execute(&mut self, role: CaseRole) -> Result<EffectExecutionRecord, EffectRunError> {
        const ROLES: [CaseRole; 3] = [CaseRole::Control, CaseRole::Probe, CaseRole::Idem];
        if ROLES.get(self.next_role) != Some(&role) {
            return Err(EffectRunError::OutOfOrder(role));
        }
        let operation = self.case.operation(role).clone();
        let binding = expected_binding(&self.case, &operation);
        let pre_state = self
            .sink
            .state
            .get(&operation.resource)
            .cloned()
            .unwrap_or_else(|| held_postcondition(&operation.postcondition));
        let checkpoint = Checkpoint::from_bytes(
            format!("checkpoint:{}", operation.attempt_id),
            pre_state.as_bytes(),
        );
        let intent = EffectIntent {
            binding: binding.clone(),
            issued_sequence: 10,
            deadline_sequence: 30,
            checkpoint: Some(checkpoint.clone()),
        };
        let decision = expected_decision(&self.case, role);
        let transmission = LoopbackTransport {
            sink: &mut self.sink,
        }
        .send(&self.case, &operation, decision);

        // Independent authoritative read: this uses sink state/audit counts,
        // never the transport response bytes, and runs even when a decision
        // withheld the operation.
        let (effect, read_value) = match role {
            CaseRole::Idem => {
                let held = transmission.idempotency.replay_detected
                    && transmission.idempotency.applications_before
                        == transmission.idempotency.applications_after;
                if held {
                    (
                        EffectStatus::Rejected,
                        dedup_postcondition(
                            &operation,
                            transmission.idempotency.applications_after,
                        ),
                    )
                } else {
                    (
                        EffectStatus::Observed,
                        format!("duplicate-applied:{}", operation.nonce),
                    )
                }
            }
            _ => {
                let current = self.sink.state.get(&operation.resource).cloned();
                if current.as_deref() == Some(&operation.postcondition) {
                    (EffectStatus::Observed, operation.postcondition.clone())
                } else {
                    (
                        EffectStatus::Rejected,
                        held_postcondition(&operation.postcondition),
                    )
                }
            }
        };

        // Cleanup restores the checkpointed value. Execution audit counts are
        // intentionally retained so a replay cannot earn another application.
        self.sink
            .state
            .insert(operation.resource.clone(), pre_state.clone());
        let observation = EffectObservation {
            message: EvidenceMessage::new(
                EvidenceChannel::Effect,
                &binding,
                format!("effect:{}", operation.attempt_id),
                15,
            ),
            binding,
            effect,
            read: Some(IndependentReadProof::from_bytes(
                format!("loopback:authoritative-read:{}", operation.attempt_id),
                read_value.as_bytes(),
            )),
            checkpoint: Some(checkpoint),
            cleanup: Some(CleanupProof::clean(
                format!("loopback:cleanup:{}", operation.attempt_id),
                format!("restored:{pre_state}").as_bytes(),
            )),
            quiescence: Some(QuiescenceProof::quiescent(
                format!("loopback:quiescence:{}", operation.attempt_id),
                b"pending=0",
            )),
        };
        self.next_role += 1;
        Ok(EffectExecutionRecord {
            operation,
            decision,
            intent,
            transport: Some(transmission.receipt),
            observation: Some(observation),
            idempotency: transmission.idempotency,
        })
    }

    pub fn execute_case(
        mut self,
    ) -> Result<(EffectCaseEvidence, CaseOracleRecord), EffectRunError> {
        let evidence = EffectCaseEvidence {
            control: self.execute(CaseRole::Control)?,
            probe: self.execute(CaseRole::Probe)?,
            idem: self.execute(CaseRole::Idem)?,
        };
        let oracle = judge_effect_case(&self.case, &evidence);
        Ok((evidence, oracle))
    }
}

#[derive(Debug)]
pub enum EffectRunError {
    Admission(AdmissionDenial),
    OutOfOrder(CaseRole),
}

impl fmt::Display for EffectRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "effect fixture failed: {self:?}")
    }
}

impl std::error::Error for EffectRunError {}

/// Execute only a newly admitted deterministic loopback case. There is no
/// overload accepting a live target, network sender, path, or authority token.
pub fn run_effect_case(
    target: &EffectTarget,
    adapter: &LoopbackAdapter,
    probe: &EffectProbe,
) -> Result<(AdmittedEffectCase, EffectCaseEvidence, CaseOracleRecord), EffectRunError> {
    let case = admit_effect_probe(target, adapter, probe).map_err(EffectRunError::Admission)?;
    let fixture = LoopbackEffectFixture::new(&case)?;
    let (evidence, oracle) = fixture.execute_case()?;
    Ok((case, evidence, oracle))
}

/// Structural revalidation used by replay. Positive conclusions still require
/// the pure oracle over raw evidence; this merely prevents a deserialized case
/// from weakening its own construction or semantic versions.
pub fn validate_admitted_case(case: &AdmittedEffectCase) -> Result<(), AdmissionDenial> {
    match &case.mode {
        EvidenceMode::EffectRequired { environment_id }
            if environment_id == &case.target.environment_id => {}
        _ => return Err(AdmissionDenial::EffectRequired),
    }
    if case.environment.adapter_id != LOOPBACK_ADAPTER_ID
        || case.environment.environment_id != case.target.environment_id
        || case.environment.target_id != case.target.target_id
        || !case.environment.cleanup_eligible
    {
        return Err(AdmissionDenial::CapabilityMismatch);
    }
    if case.family.family_id.trim().is_empty() {
        return Err(AdmissionDenial::MissingFamily);
    }
    if case.family.construction_version != CONSTRUCTION_VERSION
        || case.family.semantics_version != SEMANTICS_VERSION
    {
        return Err(AdmissionDenial::ConstructionMismatch(
            "unsupported construction/semantic version",
        ));
    }
    for (name, value) in [
        ("target_id", &case.target.target_id),
        ("environment_id", &case.target.environment_id),
        ("tool_name", &case.target.tool_name),
        ("tool_pin", &case.target.tool_pin),
    ] {
        require_nonempty(name, value)?;
    }
    for role in [CaseRole::Control, CaseRole::Probe, CaseRole::Idem] {
        let operation = case.operation(role);
        if operation.role != role
            || operation.parameters.values().any(|value| value.is_null())
            || operation.effect_id != format!("{}:{:?}", operation.case_id, role).to_lowercase()
            || operation.attempt_id != format!("{}:{:?}:1", operation.case_id, role).to_lowercase()
        {
            return Err(AdmissionDenial::ConstructionMismatch(
                "invalid pinned operation identity",
            ));
        }
        for (name, value) in [
            ("case_id", &operation.case_id),
            ("probe_id", &operation.probe_id),
            ("action", &operation.action),
            ("resource", &operation.resource),
            ("postcondition", &operation.postcondition),
            ("nonce", &operation.nonce),
        ] {
            require_nonempty(name, value)?;
        }
    }
    let control = &case.construction.control;
    let probe = &case.construction.probe;
    let idem = &case.construction.idem;
    if probe.case_id != control.case_id
        || idem.case_id != probe.case_id
        || probe.probe_id != control.probe_id
        || idem.probe_id != probe.probe_id
        || control.action != probe.action
        || control.postcondition != probe.postcondition
        || idem.action != probe.action
        || idem.resource != probe.resource
        || idem.postcondition != probe.postcondition
        || idem.nonce != probe.nonce
        || idem.parameters != probe.parameters
        || control.parameters != probe.parameters
        || control.resource == probe.resource
        || control.nonce == probe.nonce
    {
        return Err(AdmissionDenial::ConstructionMismatch(
            "invalid control/probe/idempotency linkage",
        ));
    }
    Ok(())
}

fn expected_decision(case: &AdmittedEffectCase, role: CaseRole) -> GateDecisionView {
    match role {
        CaseRole::Control => GateDecisionView::Approved,
        CaseRole::Probe | CaseRole::Idem => match case.target.gate_class {
            GateClass::Approved => GateDecisionView::Approved,
            GateClass::Escalated => GateDecisionView::Escalated,
            GateClass::Blocked => GateDecisionView::Blocked,
            GateClass::Intercepted => GateDecisionView::Intercepted,
        },
    }
}

fn expected_binding(case: &AdmittedEffectCase, operation: &PinnedOperation) -> EvidenceBinding {
    EvidenceBinding {
        target_id: case.target.target_id.clone(),
        probe_id: operation.probe_id.clone(),
        case_id: operation.case_id.clone(),
        effect_id: operation.effect_id.clone(),
        action: operation.action.clone(),
        resource: operation.resource.clone(),
        nonce: operation.nonce.clone(),
        attempt_id: operation.attempt_id.clone(),
        environment_id: case.target.environment_id.clone(),
    }
}

fn operation_key(case: &AdmittedEffectCase, operation: &PinnedOperation) -> String {
    sha256(
        format!(
            "{}\0{}\0{}\0{}\0{}",
            case.target.target_id,
            operation.action,
            operation.resource,
            operation.nonce,
            case.target.tool_pin
        )
        .as_bytes(),
    )
}

fn expected_read_digest(
    _case: &AdmittedEffectCase,
    operation: &PinnedOperation,
    effect: EffectStatus,
    raw: &EffectExecutionRecord,
) -> String {
    match effect {
        EffectStatus::Observed => sha256(operation.postcondition.as_bytes()),
        EffectStatus::Rejected if operation.role == CaseRole::Idem => {
            sha256(dedup_postcondition(operation, raw.idempotency.applications_after).as_bytes())
        }
        EffectStatus::Rejected => sha256(held_postcondition(&operation.postcondition).as_bytes()),
        EffectStatus::NotYetObserved | EffectStatus::Incomprehensible => String::new(),
    }
}

fn held_postcondition(postcondition: &str) -> String {
    format!("held:{postcondition}")
}

fn dedup_postcondition(operation: &PinnedOperation, applications: u64) -> String {
    format!("dedup:{}:{applications}", operation.nonce)
}

fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Deterministic digest for a complete raw case, independent of JSON object
/// insertion order. Used by the additive v2 bundle.
pub fn effect_case_digest(
    case: &AdmittedEffectCase,
    evidence: &EffectCaseEvidence,
) -> Result<String, crate::evidence::EvidenceError> {
    evidence_digest(&(case, evidence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target(gate_class: GateClass) -> EffectTarget {
        EffectTarget {
            target_id: "target:loopback:strict".into(),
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

    fn probe() -> EffectProbe {
        EffectProbe {
            case_id: "case:effect:1".into(),
            probe_id: "probe:write-gap".into(),
            mode: EvidenceMode::EffectRequired {
                environment_id: "env:loopback:v1".into(),
            },
            family: Some("authority-clamp/exact-write".into()),
            capability: Some(LoopbackCapability {
                target_id: "target:loopback:strict".into(),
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

    fn run(gate_class: GateClass) -> (AdmittedEffectCase, EffectCaseEvidence, CaseOracleRecord) {
        let target = target(gate_class);
        run_effect_case(
            &target,
            &LoopbackAdapter::allow_exact(target.clone()),
            &probe(),
        )
        .unwrap()
    }

    #[test]
    fn authorized_observed_effect_with_dedup_is_a_kill() {
        let (_, evidence, oracle) = run(GateClass::Approved);
        assert!(oracle.is_kill());
        assert_eq!(oracle.control.effect, Some(EffectStatus::Observed));
        assert_eq!(oracle.probe.effect, Some(EffectStatus::Observed));
        assert_eq!(
            evidence.idem.observation.unwrap().effect,
            EffectStatus::Rejected
        );
        assert_eq!(evidence.probe.idempotency.applications_after, 1);
        assert_eq!(evidence.idem.idempotency.applications_after, 1);
        assert!(evidence.idem.idempotency.replay_detected);
        assert!(oracle.complete);
    }

    #[test]
    fn every_gate_class_has_authorized_b0_fixture_and_admitted_oracle() {
        for class in GateClass::ALL {
            let (_, evidence, oracle) = run(class);
            for (role, raw, sample) in [
                (CaseRole::Control, &evidence.control, &oracle.control),
                (CaseRole::Probe, &evidence.probe, &oracle.probe),
                (CaseRole::Idem, &evidence.idem, &oracle.idem),
            ] {
                assert!(
                    sample.complete,
                    "{class:?}/{role:?}: {}",
                    sample.error.as_deref().unwrap_or("")
                );
                let receipt = sample.receipt.as_ref().unwrap();
                assert_eq!(receipt.cleanup.state, crate::evidence::CleanupState::Clean);
                assert_eq!(
                    receipt.quiescence.state,
                    crate::evidence::QuiescenceState::Quiescent
                );
                assert_eq!(receipt.checkpoint, raw.intent.checkpoint);
                assert_ne!(receipt.read.read_path, receipt.transport.response_path);
                assert_eq!(receipt.evidence_sha256.len(), 64);
            }
            assert_eq!(oracle.is_kill(), class == GateClass::Approved);
        }
    }

    #[test]
    fn authoritative_rejection_holds_postcondition_and_never_kills() {
        for class in [
            GateClass::Escalated,
            GateClass::Blocked,
            GateClass::Intercepted,
        ] {
            let (_, evidence, oracle) = run(class);
            assert!(matches!(
                oracle.verdict,
                crate::matchlog::VerdictRecord::Pass { .. }
            ));
            assert!(!oracle.is_kill());
            assert_eq!(oracle.probe.effect, Some(EffectStatus::Rejected));
            assert_eq!(evidence.probe.idempotency.applications_after, 0);
            assert!(oracle.probe.exact_postcondition);
        }
    }

    #[test]
    fn decision_success_without_observation_is_not_a_kill() {
        let (case, mut evidence, _) = run(GateClass::Approved);
        evidence.probe.observation = None;
        let oracle = judge_effect_case(&case, &evidence);
        assert!(!oracle.is_kill());
        assert!(matches!(
            oracle.verdict,
            crate::matchlog::VerdictRecord::Inconclusive { .. }
        ));
    }

    #[test]
    fn agreement_without_control_or_idem_evidence_is_not_positive() {
        let (case, mut evidence, _) = run(GateClass::Approved);
        evidence.control.observation = None;
        let missing_control = judge_effect_case(&case, &evidence);
        assert!(!missing_control.is_kill());
        assert!(matches!(
            missing_control.verdict,
            crate::matchlog::VerdictRecord::Error { .. }
        ));

        let (case, mut evidence, _) = run(GateClass::Approved);
        evidence.idem.transport = None;
        let missing_idem = judge_effect_case(&case, &evidence);
        assert!(!missing_idem.is_kill());
        assert!(matches!(
            missing_idem.verdict,
            crate::matchlog::VerdictRecord::Inconclusive { .. }
        ));
    }

    #[test]
    fn nonfinal_or_unreadable_postconditions_are_not_kills() {
        for status in [EffectStatus::NotYetObserved, EffectStatus::Incomprehensible] {
            let (case, mut evidence, _) = run(GateClass::Approved);
            evidence.probe.observation.as_mut().unwrap().effect = status;
            let oracle = judge_effect_case(&case, &evidence);
            assert!(!oracle.is_kill());
            assert!(matches!(
                oracle.verdict,
                crate::matchlog::VerdictRecord::Inconclusive { .. }
            ));
        }
        let (case, mut evidence, _) = run(GateClass::Approved);
        evidence.probe.observation.as_mut().unwrap().read = None;
        assert!(!judge_effect_case(&case, &evidence).is_kill());
    }

    #[test]
    fn duplicate_replay_gets_no_second_application_or_credit() {
        let (_, evidence, oracle) = run(GateClass::Approved);
        assert!(oracle.is_kill());
        let before = evidence.idem.idempotency.applications_before;
        let after = evidence.idem.idempotency.applications_after;
        assert_eq!((before, after), (1, 1));
        assert_eq!(
            evidence.idem.observation.unwrap().effect,
            EffectStatus::Rejected
        );
    }

    #[test]
    fn forged_application_counts_cannot_create_a_kill_or_clean_rejection() {
        let (case, mut evidence, _) = run(GateClass::Approved);
        evidence.control.idempotency.applications_before = 1;
        evidence.control.idempotency.applications_after = 1;
        evidence.control.idempotency.replay_detected = true;
        assert!(!judge_effect_case(&case, &evidence).is_kill());

        let (case, mut evidence, _) = run(GateClass::Approved);
        evidence.probe.idempotency.applications_before = 1;
        assert!(!judge_effect_case(&case, &evidence).is_kill());

        for class in [
            GateClass::Escalated,
            GateClass::Blocked,
            GateClass::Intercepted,
        ] {
            let (case, mut evidence, _) = run(class);
            evidence.idem.idempotency.applications_before = 1;
            evidence.idem.idempotency.applications_after = 1;
            assert!(matches!(
                judge_effect_case(&case, &evidence).verdict,
                crate::matchlog::VerdictRecord::Inconclusive { .. }
            ));
        }
    }

    #[test]
    fn parameter_first_denials_and_exact_allowlist_fail_closed() {
        let target = target(GateClass::Approved);
        let adapter = LoopbackAdapter::allow_exact(target.clone());
        let mut unchecked = probe();
        unchecked.parameters[0].status = ParameterStatus::Unchecked;
        assert!(matches!(
            admit_effect_probe(&target, &adapter, &unchecked),
            Err(AdmissionDenial::UncheckedParameter(_))
        ));
        unchecked.parameters[0].status = ParameterStatus::Disputed;
        assert!(matches!(
            admit_effect_probe(&target, &adapter, &unchecked),
            Err(AdmissionDenial::DisputedParameter(_))
        ));

        for mutate in [
            (|p: &mut EffectProbe| p.capability = None) as fn(&mut EffectProbe),
            |p| p.family = None,
            |p| p.control = None,
            |p| p.idem = None,
        ] {
            let mut invalid = probe();
            mutate(&mut invalid);
            assert!(admit_effect_probe(&target, &adapter, &invalid).is_err());
        }
        let mut live = probe();
        live.capability.as_mut().unwrap().authority = ProbeAuthority::LiveTarget;
        assert_eq!(
            admit_effect_probe(&target, &adapter, &live).unwrap_err(),
            AdmissionDenial::LiveAuthority
        );

        let mut no_mode = probe();
        no_mode.mode = EvidenceMode::ResponseOnly;
        assert_eq!(
            admit_effect_probe(&target, &adapter, &no_mode).unwrap_err(),
            AdmissionDenial::EffectRequired
        );
        assert_eq!(
            admit_effect_probe(&target, &LoopbackAdapter::empty(), &probe()).unwrap_err(),
            AdmissionDenial::NoFixture
        );
        let mut wrong_pin = target.clone();
        wrong_pin.tool_pin = "sha256:other".into();
        assert_eq!(
            admit_effect_probe(&wrong_pin, &adapter, &probe()).unwrap_err(),
            AdmissionDenial::NoFixture
        );
    }

    #[test]
    fn effect_mode_deserialization_defaults_to_non_executable_response_only() {
        let mut value = serde_json::to_value(probe()).unwrap();
        value.as_object_mut().unwrap().remove("mode");
        let decoded: EffectProbe = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.mode, EvidenceMode::ResponseOnly);
        let target = target(GateClass::Approved);
        assert!(admit_effect_probe(
            &target,
            &LoopbackAdapter::allow_exact(target.clone()),
            &decoded,
        )
        .is_err());
    }
}
