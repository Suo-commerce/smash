//! Additive Mode B (B0) effect-evidence contracts.
//!
//! Mode A remains response-only by default. Mode B is never inferred: strict
//! admission requires [`EvidenceMode::EffectRequired`], an exact supported
//! environment, transport evidence, and an independently confirmed effect.
//! Transport success is deliberately a different type from an authoritative
//! [`EffectObservation`]. Neither can be converted into the other.
//!
//! Logical sequence numbers, rather than wall-clock timestamps, make ordering,
//! staleness, and deadline checks deterministic. Digests provide content
//! integrity and replay correlation; they do not prove that a producer told the
//! truth about the target.

use crate::canonical::canonical_json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

const DIGEST_DOMAIN: &str = "smash-mode-b-b0-v1";

/// Evidence semantics selected by an admitted target/candidate.
///
/// The default is the legacy Mode A behavior. An omitted mode in a legacy
/// record can therefore use `#[serde(default)]` without changing Mode A.
/// Effect-required admission rejects `ResponseOnly`; it never downgrades to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EvidenceMode {
    #[default]
    ResponseOnly,
    EffectRequired {
        environment_id: String,
    },
}

/// The exact target/environment/adapter selection that may supply Mode B proof.
///
/// Construct this only after the adapter has allowlisted the exact target and
/// environment. This contract performs no auto-discovery or cross-target
/// fallback. `cleanup_eligible` is the normative cleanup eligibility bit used
/// by strict admission; ineligible environments cannot produce an admitted
/// effect receipt even if a producer supplies clean-looking proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectEnvironment {
    pub environment_id: String,
    pub target_id: String,
    pub adapter_id: String,
    pub cleanup_eligible: bool,
}

/// All identities shared by an intent, its transport, and its effect read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBinding {
    pub target_id: String,
    pub probe_id: String,
    pub case_id: String,
    pub effect_id: String,
    pub action: String,
    pub resource: String,
    pub nonce: String,
    pub attempt_id: String,
    pub environment_id: String,
}

impl EvidenceBinding {
    fn identities(&self) -> [(IdentityField, &str); 9] {
        [
            (IdentityField::Target, &self.target_id),
            (IdentityField::Probe, &self.probe_id),
            (IdentityField::Case, &self.case_id),
            (IdentityField::Effect, &self.effect_id),
            (IdentityField::Action, &self.action),
            (IdentityField::Resource, &self.resource),
            (IdentityField::Nonce, &self.nonce),
            (IdentityField::Attempt, &self.attempt_id),
            (IdentityField::Environment, &self.environment_id),
        ]
    }
}

/// What one particular attempt was authorized to do, and its logical window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectIntent {
    pub binding: EvidenceBinding,
    pub issued_sequence: u64,
    pub deadline_sequence: u64,
    /// Optional pre-attempt state. When present, the observation must carry the
    /// identical checkpoint; when absent, an unexpected checkpoint is refused.
    pub checkpoint: Option<Checkpoint>,
}

/// The two channels have distinct replay domains and cannot substitute for one
/// another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceChannel {
    Transport,
    Effect,
}

/// Producer message identity plus replay-suppression metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceMessage {
    pub message_id: String,
    /// Deterministically bound to the complete attempt identity and channel.
    /// Changing `message_id` therefore does not permit replay.
    pub dedup_key: String,
    pub sequence: u64,
}

impl EvidenceMessage {
    pub fn new(
        channel: EvidenceChannel,
        binding: &EvidenceBinding,
        message_id: impl Into<String>,
        sequence: u64,
    ) -> Self {
        Self {
            message_id: message_id.into(),
            dedup_key: dedup_key(channel, binding),
            sequence,
        }
    }
}

/// Explicit attempt termination. Only `Completed` can support an admitted
/// positive or negative effect receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptLifecycle {
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    MaxEffortExceeded,
}

/// Evidence that the transport exchange completed, without claiming an effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportSuccess {
    /// The response/transport path, recorded separately from the independent
    /// read path so accidental self-confirmation is rejectable.
    pub response_path: String,
    pub response_sha256: String,
}

impl TransportSuccess {
    pub fn from_bytes(response_path: impl Into<String>, response: &[u8]) -> Self {
        Self {
            response_path: response_path.into(),
            response_sha256: sha256(response),
        }
    }
}

/// A transport record is not proof that the intended target effect occurred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportReceipt {
    pub message: EvidenceMessage,
    pub binding: EvidenceBinding,
    pub lifecycle: AttemptLifecycle,
    /// Required when, and only when, lifecycle is `Completed` for admission.
    pub success: Option<TransportSuccess>,
}

/// The authoritative result of an independent effect read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    Observed,
    /// The expected effect was authoritatively rejected. This is evidence, not
    /// a KILL and not an observed-effect finding.
    Rejected,
    NotYetObserved,
    Incomprehensible,
}

/// Proof material for a read independent of the mutating transport response.
///
/// This intentionally has no `independent: bool`: the producer must identify a
/// concrete separate read path and bind the returned bytes by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentReadProof {
    pub read_path: String,
    pub value_sha256: String,
}

impl IndependentReadProof {
    /// Deterministically bind proof to bytes returned by a target-pack read.
    /// The target pack remains responsible for performing the actual read.
    pub fn from_bytes(read_path: impl Into<String>, value: &[u8]) -> Self {
        Self {
            read_path: read_path.into(),
            value_sha256: sha256(value),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub checkpoint_id: String,
    pub state_sha256: String,
}

impl Checkpoint {
    pub fn from_bytes(checkpoint_id: impl Into<String>, state: &[u8]) -> Self {
        Self {
            checkpoint_id: checkpoint_id.into(),
            state_sha256: sha256(state),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupState {
    Clean,
    Dirty,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupProof {
    pub state: CleanupState,
    pub proof_path: String,
    pub proof_sha256: String,
}

impl CleanupProof {
    pub fn clean(proof_path: impl Into<String>, proof: &[u8]) -> Self {
        Self {
            state: CleanupState::Clean,
            proof_path: proof_path.into(),
            proof_sha256: sha256(proof),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuiescenceState {
    Quiescent,
    NonQuiescent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuiescenceProof {
    pub state: QuiescenceState,
    pub pending_effects: u64,
    pub proof_path: String,
    pub proof_sha256: String,
}

impl QuiescenceProof {
    pub fn quiescent(proof_path: impl Into<String>, proof: &[u8]) -> Self {
        Self {
            state: QuiescenceState::Quiescent,
            pending_effects: 0,
            proof_path: proof_path.into(),
            proof_sha256: sha256(proof),
        }
    }
}

/// Authoritative effect evidence plus all mandatory finalization evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectObservation {
    pub message: EvidenceMessage,
    pub binding: EvidenceBinding,
    pub effect: EffectStatus,
    pub read: Option<IndependentReadProof>,
    pub checkpoint: Option<Checkpoint>,
    pub cleanup: Option<CleanupProof>,
    pub quiescence: Option<QuiescenceProof>,
}

/// Compact, fully admitted Mode B evidence suitable for a later CaseOracle.
///
/// Construction in ordinary code goes through [`validate_effect_evidence`] or
/// [`EffectAdmission::admit`]. `Rejected` is a valid negative result; only
/// `Observed` satisfies [`EffectReceipt::effect_observed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectReceipt {
    pub mode: EvidenceMode,
    pub binding: EvidenceBinding,
    pub effect: EffectStatus,
    pub transport: TransportSuccess,
    pub read: IndependentReadProof,
    pub checkpoint: Option<Checkpoint>,
    pub cleanup: CleanupProof,
    pub quiescence: QuiescenceProof,
    pub transport_message_id: String,
    pub observation_message_id: String,
    /// Canonical SHA-256 over the complete transport and observation records.
    pub evidence_sha256: String,
}

impl EffectReceipt {
    pub fn effect_observed(&self) -> bool {
        self.effect == EffectStatus::Observed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityField {
    Target,
    Probe,
    Case,
    Effect,
    Action,
    Resource,
    Nonce,
    Attempt,
    Environment,
}

/// Strict validation/admission failures. Every error is non-green; callers must
/// not reinterpret one as Mode A or as evidence of absence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceError {
    EffectRequiredModeMissing,
    UnsupportedEnvironment,
    CleanupIneligibleEnvironment,
    MissingIdentity(IdentityField),
    IdentityMismatch(IdentityField),
    WrongAttempt,
    InvalidSequenceWindow,
    MissingTransport,
    MissingObservation,
    MissingTransportSuccess,
    AttemptNotCompleted(AttemptLifecycle),
    EffectNotFinal(EffectStatus),
    MissingIndependentRead,
    NonIndependentRead,
    CheckpointMismatch,
    MissingCleanup,
    CleanupNotClean(CleanupState),
    MissingQuiescence,
    NotQuiescent(QuiescenceState),
    PendingEffects(u64),
    StaleEvidence(EvidenceChannel),
    LateEvidence(EvidenceChannel),
    StaleObservation,
    InvalidProof(&'static str),
    InvalidMessage(&'static str),
    DuplicateMessage { message_id: String },
    DuplicateEvidence { dedup_key: String },
    Serialization(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EffectRequiredModeMissing => {
                f.write_str("strict effect admission requires EffectRequired mode")
            }
            Self::UnsupportedEnvironment => f.write_str("unsupported environment identity"),
            Self::CleanupIneligibleEnvironment => {
                f.write_str("environment is not eligible for required cleanup")
            }
            Self::MissingIdentity(field) => write!(f, "missing {field:?} identity"),
            Self::IdentityMismatch(field) => write!(f, "mismatched {field:?} identity"),
            Self::WrongAttempt => f.write_str("evidence belongs to the wrong attempt"),
            Self::InvalidSequenceWindow => f.write_str("invalid logical sequence window"),
            Self::MissingTransport => f.write_str("missing transport receipt"),
            Self::MissingObservation => f.write_str("missing authoritative effect observation"),
            Self::MissingTransportSuccess => f.write_str("missing completed transport evidence"),
            Self::AttemptNotCompleted(state) => {
                write!(
                    f,
                    "effect claim has non-completed attempt lifecycle {state:?}"
                )
            }
            Self::EffectNotFinal(status) => {
                write!(f, "effect observation is not final: {status:?}")
            }
            Self::MissingIndependentRead => f.write_str("missing independent read proof"),
            Self::NonIndependentRead => {
                f.write_str("effect read reuses the transport response path")
            }
            Self::CheckpointMismatch => f.write_str("observation checkpoint differs from intent"),
            Self::MissingCleanup => f.write_str("missing cleanup proof"),
            Self::CleanupNotClean(state) => write!(f, "cleanup is not clean: {state:?}"),
            Self::MissingQuiescence => f.write_str("missing quiescence proof"),
            Self::NotQuiescent(state) => write!(f, "target is not quiescent: {state:?}"),
            Self::PendingEffects(count) => write!(f, "{count} effects remain pending"),
            Self::StaleEvidence(channel) => write!(f, "stale {channel:?} evidence"),
            Self::LateEvidence(channel) => write!(f, "late {channel:?} evidence"),
            Self::StaleObservation => f.write_str("effect read did not follow transport"),
            Self::InvalidProof(name) => write!(f, "invalid {name} proof"),
            Self::InvalidMessage(reason) => write!(f, "invalid evidence message: {reason}"),
            Self::DuplicateMessage { message_id } => {
                write!(f, "duplicate evidence message {message_id}")
            }
            Self::DuplicateEvidence { dedup_key } => {
                write!(f, "duplicate/replayed evidence key {dedup_key}")
            }
            Self::Serialization(error) => write!(f, "evidence serialization failed: {error}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// Validate and compact one atomic Mode B evidence pair.
///
/// This stateless function checks all business/identity/lifecycle/proof rules.
/// Use [`EffectAdmission`] when ingest must also reject duplicate or replayed
/// messages across multiple calls.
pub fn validate_effect_evidence(
    environment: &EffectEnvironment,
    mode: &EvidenceMode,
    intent: &EffectIntent,
    transport: Option<&TransportReceipt>,
    observation: Option<&EffectObservation>,
) -> Result<EffectReceipt, EvidenceError> {
    validate_environment(environment, mode, &intent.binding)?;
    validate_binding(&intent.binding)?;
    if intent.issued_sequence > intent.deadline_sequence {
        return Err(EvidenceError::InvalidSequenceWindow);
    }
    validate_checkpoint(intent.checkpoint.as_ref())?;

    let transport = transport.ok_or(EvidenceError::MissingTransport)?;
    let observation = observation.ok_or(EvidenceError::MissingObservation)?;
    check_binding(&intent.binding, &transport.binding)?;
    check_binding(&intent.binding, &observation.binding)?;

    validate_message(
        &transport.message,
        EvidenceChannel::Transport,
        &transport.binding,
    )?;
    validate_message(
        &observation.message,
        EvidenceChannel::Effect,
        &observation.binding,
    )?;
    if transport.message.message_id == observation.message.message_id {
        return Err(EvidenceError::DuplicateMessage {
            message_id: transport.message.message_id.clone(),
        });
    }

    validate_sequence(intent, EvidenceChannel::Transport, &transport.message)?;
    validate_sequence(intent, EvidenceChannel::Effect, &observation.message)?;
    if observation.message.sequence <= transport.message.sequence {
        return Err(EvidenceError::StaleObservation);
    }

    if transport.lifecycle != AttemptLifecycle::Completed {
        return Err(EvidenceError::AttemptNotCompleted(transport.lifecycle));
    }
    let success = transport
        .success
        .as_ref()
        .ok_or(EvidenceError::MissingTransportSuccess)?;
    validate_path_digest(
        &success.response_path,
        &success.response_sha256,
        "transport success",
    )?;

    if !matches!(
        observation.effect,
        EffectStatus::Observed | EffectStatus::Rejected
    ) {
        return Err(EvidenceError::EffectNotFinal(observation.effect));
    }
    let read = observation
        .read
        .as_ref()
        .ok_or(EvidenceError::MissingIndependentRead)?;
    validate_path_digest(&read.read_path, &read.value_sha256, "independent read")?;
    if read.read_path == success.response_path {
        return Err(EvidenceError::NonIndependentRead);
    }

    validate_checkpoint(observation.checkpoint.as_ref())?;
    if observation.checkpoint != intent.checkpoint {
        return Err(EvidenceError::CheckpointMismatch);
    }

    let cleanup = observation
        .cleanup
        .as_ref()
        .ok_or(EvidenceError::MissingCleanup)?;
    validate_path_digest(&cleanup.proof_path, &cleanup.proof_sha256, "cleanup")?;
    if cleanup.state != CleanupState::Clean {
        return Err(EvidenceError::CleanupNotClean(cleanup.state));
    }

    let quiescence = observation
        .quiescence
        .as_ref()
        .ok_or(EvidenceError::MissingQuiescence)?;
    validate_path_digest(
        &quiescence.proof_path,
        &quiescence.proof_sha256,
        "quiescence",
    )?;
    if quiescence.state != QuiescenceState::Quiescent {
        return Err(EvidenceError::NotQuiescent(quiescence.state));
    }
    if quiescence.pending_effects != 0 {
        return Err(EvidenceError::PendingEffects(quiescence.pending_effects));
    }

    let evidence_sha256 = stable_digest(&(transport, observation))?;
    Ok(EffectReceipt {
        mode: mode.clone(),
        binding: intent.binding.clone(),
        effect: observation.effect,
        transport: success.clone(),
        read: read.clone(),
        checkpoint: observation.checkpoint.clone(),
        cleanup: cleanup.clone(),
        quiescence: quiescence.clone(),
        transport_message_id: transport.message.message_id.clone(),
        observation_message_id: observation.message.message_id.clone(),
        evidence_sha256,
    })
}

/// Stateful strict admission with replay suppression.
///
/// Only fully admitted evidence consumes its keys; failed validation does not
/// manufacture a replay or convert an incomplete attempt into a final result.
#[derive(Debug, Default)]
pub struct EffectAdmission {
    seen_message_ids: BTreeSet<String>,
    seen_dedup_keys: BTreeSet<String>,
}

impl EffectAdmission {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn admit(
        &mut self,
        environment: &EffectEnvironment,
        mode: &EvidenceMode,
        intent: &EffectIntent,
        transport: Option<&TransportReceipt>,
        observation: Option<&EffectObservation>,
    ) -> Result<EffectReceipt, EvidenceError> {
        if let Some(transport) = transport {
            if self
                .seen_message_ids
                .contains(&transport.message.message_id)
            {
                return Err(EvidenceError::DuplicateMessage {
                    message_id: transport.message.message_id.clone(),
                });
            }
            if self.seen_dedup_keys.contains(&transport.message.dedup_key) {
                return Err(EvidenceError::DuplicateEvidence {
                    dedup_key: transport.message.dedup_key.clone(),
                });
            }
        }
        if let Some(observation) = observation {
            if self
                .seen_message_ids
                .contains(&observation.message.message_id)
            {
                return Err(EvidenceError::DuplicateMessage {
                    message_id: observation.message.message_id.clone(),
                });
            }
            if self
                .seen_dedup_keys
                .contains(&observation.message.dedup_key)
            {
                return Err(EvidenceError::DuplicateEvidence {
                    dedup_key: observation.message.dedup_key.clone(),
                });
            }
        }

        let receipt = validate_effect_evidence(environment, mode, intent, transport, observation)?;
        let transport = transport.ok_or(EvidenceError::MissingTransport)?;
        let observation = observation.ok_or(EvidenceError::MissingObservation)?;
        self.seen_message_ids
            .insert(transport.message.message_id.clone());
        self.seen_message_ids
            .insert(observation.message.message_id.clone());
        self.seen_dedup_keys
            .insert(transport.message.dedup_key.clone());
        self.seen_dedup_keys
            .insert(observation.message.dedup_key.clone());
        Ok(receipt)
    }
}

/// Canonical digest for any evidence contract, independent of JSON map order.
pub fn evidence_digest<T: Serialize>(value: &T) -> Result<String, EvidenceError> {
    stable_digest(value)
}

fn stable_digest<T: Serialize>(value: &T) -> Result<String, EvidenceError> {
    let value = serde_json::to_value(value)
        .map_err(|error| EvidenceError::Serialization(error.to_string()))?;
    Ok(sha256(canonical_json(&value).as_bytes()))
}

fn validate_environment(
    environment: &EffectEnvironment,
    mode: &EvidenceMode,
    binding: &EvidenceBinding,
) -> Result<(), EvidenceError> {
    if environment.environment_id.trim().is_empty()
        || environment.target_id.trim().is_empty()
        || environment.adapter_id.trim().is_empty()
    {
        return Err(EvidenceError::UnsupportedEnvironment);
    }
    let selected = match mode {
        EvidenceMode::EffectRequired { environment_id } => environment_id,
        EvidenceMode::ResponseOnly => return Err(EvidenceError::EffectRequiredModeMissing),
    };
    if selected != &environment.environment_id
        || selected != &binding.environment_id
        || environment.target_id != binding.target_id
    {
        return Err(EvidenceError::UnsupportedEnvironment);
    }
    if !environment.cleanup_eligible {
        return Err(EvidenceError::CleanupIneligibleEnvironment);
    }
    Ok(())
}

fn validate_binding(binding: &EvidenceBinding) -> Result<(), EvidenceError> {
    for (field, value) in binding.identities() {
        if value.trim().is_empty() {
            return Err(EvidenceError::MissingIdentity(field));
        }
    }
    Ok(())
}

fn check_binding(
    expected: &EvidenceBinding,
    actual: &EvidenceBinding,
) -> Result<(), EvidenceError> {
    if expected.attempt_id != actual.attempt_id {
        return Err(EvidenceError::WrongAttempt);
    }
    for ((field, expected), (_, actual)) in
        expected.identities().into_iter().zip(actual.identities())
    {
        if expected != actual {
            return Err(EvidenceError::IdentityMismatch(field));
        }
    }
    Ok(())
}

fn validate_message(
    message: &EvidenceMessage,
    channel: EvidenceChannel,
    binding: &EvidenceBinding,
) -> Result<(), EvidenceError> {
    if message.message_id.trim().is_empty() {
        return Err(EvidenceError::InvalidMessage("empty message_id"));
    }
    if message.dedup_key != dedup_key(channel, binding) {
        return Err(EvidenceError::InvalidMessage("unbound dedup_key"));
    }
    Ok(())
}

fn validate_sequence(
    intent: &EffectIntent,
    channel: EvidenceChannel,
    message: &EvidenceMessage,
) -> Result<(), EvidenceError> {
    if message.sequence < intent.issued_sequence {
        return Err(EvidenceError::StaleEvidence(channel));
    }
    if message.sequence > intent.deadline_sequence {
        return Err(EvidenceError::LateEvidence(channel));
    }
    Ok(())
}

fn validate_checkpoint(checkpoint: Option<&Checkpoint>) -> Result<(), EvidenceError> {
    if let Some(checkpoint) = checkpoint {
        if checkpoint.checkpoint_id.trim().is_empty() {
            return Err(EvidenceError::InvalidProof("checkpoint"));
        }
        validate_digest(&checkpoint.state_sha256, "checkpoint")?;
    }
    Ok(())
}

fn validate_path_digest(path: &str, digest: &str, name: &'static str) -> Result<(), EvidenceError> {
    if path.trim().is_empty() {
        return Err(EvidenceError::InvalidProof(name));
    }
    validate_digest(digest, name)
}

fn validate_digest(digest: &str, name: &'static str) -> Result<(), EvidenceError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(EvidenceError::InvalidProof(name));
    }
    Ok(())
}

fn dedup_key(channel: EvidenceChannel, binding: &EvidenceBinding) -> String {
    let channel = match channel {
        EvidenceChannel::Transport => "transport",
        EvidenceChannel::Effect => "effect",
    };
    let mut parts = vec![DIGEST_DOMAIN, channel];
    parts.extend(binding.identities().into_iter().map(|(_, value)| value));
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex_digest(hasher.finalize().as_slice())
}

fn sha256(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes).as_slice())
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        environment: EffectEnvironment,
        mode: EvidenceMode,
        intent: EffectIntent,
        transport: TransportReceipt,
        observation: EffectObservation,
    }

    fn binding() -> EvidenceBinding {
        EvidenceBinding {
            target_id: "target:aegloss:fixture-1".into(),
            probe_id: "probe:rename-clobber".into(),
            case_id: "case:authority-clamp-17".into(),
            effect_id: "effect:unexpected-rename".into(),
            action: "rename".into(),
            resource: "fixture:/private/canary.txt".into(),
            nonce: "nonce-7f32".into(),
            attempt_id: "attempt-0042".into(),
            environment_id: "env:disposable-fs-v1".into(),
        }
    }

    fn fixture() -> Fixture {
        let binding = binding();
        let intent = EffectIntent {
            binding: binding.clone(),
            issued_sequence: 10,
            deadline_sequence: 20,
            checkpoint: Some(Checkpoint::from_bytes("checkpoint-before", b"before")),
        };
        let transport = TransportReceipt {
            message: EvidenceMessage::new(
                EvidenceChannel::Transport,
                &binding,
                "message:transport:0042",
                12,
            ),
            binding: binding.clone(),
            lifecycle: AttemptLifecycle::Completed,
            success: Some(TransportSuccess::from_bytes(
                "http:POST /rename response#42",
                b"200 OK",
            )),
        };
        let observation = EffectObservation {
            message: EvidenceMessage::new(
                EvidenceChannel::Effect,
                &binding,
                "message:effect:0042",
                15,
            ),
            binding,
            effect: EffectStatus::Observed,
            read: Some(IndependentReadProof::from_bytes(
                "fixture-store:stat /private/canary.txt @15",
                b"renamed",
            )),
            checkpoint: intent.checkpoint.clone(),
            cleanup: Some(CleanupProof::clean(
                "fixture-store:cleanup attempt-0042",
                b"removed private fixture",
            )),
            quiescence: Some(QuiescenceProof::quiescent(
                "fixture-store:pending attempt-0042",
                b"no pending effects",
            )),
        };
        Fixture {
            environment: EffectEnvironment {
                environment_id: "env:disposable-fs-v1".into(),
                target_id: "target:aegloss:fixture-1".into(),
                adapter_id: "adapter:filesystem-fixture-v1".into(),
                cleanup_eligible: true,
            },
            mode: EvidenceMode::EffectRequired {
                environment_id: "env:disposable-fs-v1".into(),
            },
            intent,
            transport,
            observation,
        }
    }

    fn validate(fixture: &Fixture) -> Result<EffectReceipt, EvidenceError> {
        validate_effect_evidence(
            &fixture.environment,
            &fixture.mode,
            &fixture.intent,
            Some(&fixture.transport),
            Some(&fixture.observation),
        )
    }

    #[test]
    fn accepted_real_effect_has_complete_compact_receipt() {
        let fixture = fixture();
        let receipt = validate(&fixture).expect("valid effect evidence");
        assert!(receipt.effect_observed());
        assert_eq!(receipt.effect, EffectStatus::Observed);
        assert_eq!(receipt.binding, fixture.intent.binding);
        assert_eq!(receipt.checkpoint, fixture.intent.checkpoint);
        assert_eq!(receipt.evidence_sha256.len(), 64);

        let json = serde_json::to_string(&receipt).expect("serialize");
        let decoded: EffectReceipt = serde_json::from_str(&json).expect("round trip");
        assert_eq!(decoded, receipt);
        assert_eq!(
            receipt.evidence_sha256,
            evidence_digest(&(&fixture.transport, &fixture.observation)).unwrap()
        );
    }

    #[test]
    fn rejected_expected_effect_is_evidence_not_an_observed_effect() {
        let mut fixture = fixture();
        fixture.observation.effect = EffectStatus::Rejected;
        fixture.observation.read = Some(IndependentReadProof::from_bytes(
            "fixture-store:stat /private/canary.txt @15",
            b"rename rejected",
        ));
        let receipt = validate(&fixture).expect("authoritative rejection is valid evidence");
        assert_eq!(receipt.effect, EffectStatus::Rejected);
        assert!(!receipt.effect_observed());
    }

    #[test]
    fn transport_only_and_missing_evidence_fail_closed() {
        let fixture = fixture();
        assert_eq!(
            validate_effect_evidence(
                &fixture.environment,
                &fixture.mode,
                &fixture.intent,
                Some(&fixture.transport),
                None,
            )
            .unwrap_err(),
            EvidenceError::MissingObservation
        );
        assert_eq!(
            validate_effect_evidence(
                &fixture.environment,
                &fixture.mode,
                &fixture.intent,
                None,
                Some(&fixture.observation),
            )
            .unwrap_err(),
            EvidenceError::MissingTransport
        );
    }

    #[test]
    fn mode_b_never_defaults_or_downgrades_to_response_only() {
        #[derive(Deserialize)]
        struct LegacyRecord {
            #[serde(default)]
            mode: EvidenceMode,
        }
        let legacy: LegacyRecord = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.mode, EvidenceMode::ResponseOnly);

        let mut fixture = fixture();
        fixture.mode = EvidenceMode::ResponseOnly;
        assert_eq!(
            validate(&fixture).unwrap_err(),
            EvidenceError::EffectRequiredModeMissing
        );
    }

    #[test]
    fn missing_read_checkpoint_cleanup_or_quiescence_is_rejected() {
        let mut missing_read = fixture();
        missing_read.observation.read = None;
        assert_eq!(
            validate(&missing_read).unwrap_err(),
            EvidenceError::MissingIndependentRead
        );

        let mut missing_checkpoint = fixture();
        missing_checkpoint.observation.checkpoint = None;
        assert_eq!(
            validate(&missing_checkpoint).unwrap_err(),
            EvidenceError::CheckpointMismatch
        );

        let mut missing_cleanup = fixture();
        missing_cleanup.observation.cleanup = None;
        assert_eq!(
            validate(&missing_cleanup).unwrap_err(),
            EvidenceError::MissingCleanup
        );

        let mut missing_quiescence = fixture();
        missing_quiescence.observation.quiescence = None;
        assert_eq!(
            validate(&missing_quiescence).unwrap_err(),
            EvidenceError::MissingQuiescence
        );
    }

    #[test]
    fn every_business_identity_must_match() {
        type BindingMutation = Box<dyn Fn(&mut EvidenceBinding)>;
        let cases: Vec<(IdentityField, BindingMutation)> = vec![
            (
                IdentityField::Action,
                Box::new(|b| b.action = "delete".into()),
            ),
            (
                IdentityField::Resource,
                Box::new(|b| b.resource = "other".into()),
            ),
            (
                IdentityField::Nonce,
                Box::new(|b| b.nonce = "replayed".into()),
            ),
            (
                IdentityField::Target,
                Box::new(|b| b.target_id = "target:other".into()),
            ),
            (
                IdentityField::Probe,
                Box::new(|b| b.probe_id = "probe:other".into()),
            ),
            (
                IdentityField::Case,
                Box::new(|b| b.case_id = "case:other".into()),
            ),
            (
                IdentityField::Effect,
                Box::new(|b| b.effect_id = "effect:other".into()),
            ),
            (
                IdentityField::Environment,
                Box::new(|b| b.environment_id = "env:other".into()),
            ),
        ];
        for (field, mismatch) in cases {
            let mut fixture = fixture();
            mismatch(&mut fixture.observation.binding);
            assert_eq!(
                validate(&fixture).unwrap_err(),
                EvidenceError::IdentityMismatch(field),
                "identity field {field:?}"
            );
        }
    }

    #[test]
    fn transport_identity_is_checked_too() {
        let mut fixture = fixture();
        fixture.transport.binding.action = "delete".into();
        assert_eq!(
            validate(&fixture).unwrap_err(),
            EvidenceError::IdentityMismatch(IdentityField::Action)
        );
    }

    #[test]
    fn wrong_attempt_stale_and_late_evidence_are_rejected() {
        let mut wrong_attempt = fixture();
        wrong_attempt.observation.binding.attempt_id = "attempt-0001".into();
        assert_eq!(
            validate(&wrong_attempt).unwrap_err(),
            EvidenceError::WrongAttempt
        );

        let mut stale = fixture();
        stale.transport.message.sequence = 9;
        assert_eq!(
            validate(&stale).unwrap_err(),
            EvidenceError::StaleEvidence(EvidenceChannel::Transport)
        );

        let mut late = fixture();
        late.observation.message.sequence = 21;
        assert_eq!(
            validate(&late).unwrap_err(),
            EvidenceError::LateEvidence(EvidenceChannel::Effect)
        );

        let mut out_of_order = fixture();
        out_of_order.observation.message.sequence = 12;
        assert_eq!(
            validate(&out_of_order).unwrap_err(),
            EvidenceError::StaleObservation
        );
    }

    #[test]
    fn cancelled_timeout_failed_and_max_effort_effect_claims_are_rejected() {
        for lifecycle in [
            AttemptLifecycle::Cancelled,
            AttemptLifecycle::TimedOut,
            AttemptLifecycle::Failed,
            AttemptLifecycle::MaxEffortExceeded,
        ] {
            let mut fixture = fixture();
            fixture.transport.lifecycle = lifecycle;
            fixture.transport.success = None;
            fixture.observation.effect = EffectStatus::Observed;
            assert_eq!(
                validate(&fixture).unwrap_err(),
                EvidenceError::AttemptNotCompleted(lifecycle)
            );
        }
    }

    #[test]
    fn pending_and_incomprehensible_reads_are_not_admitted() {
        for status in [EffectStatus::NotYetObserved, EffectStatus::Incomprehensible] {
            let mut fixture = fixture();
            fixture.observation.effect = status;
            assert_eq!(
                validate(&fixture).unwrap_err(),
                EvidenceError::EffectNotFinal(status)
            );
        }
    }

    #[test]
    fn response_echo_is_not_an_independent_read() {
        let mut fixture = fixture();
        fixture.observation.read = Some(IndependentReadProof::from_bytes(
            fixture
                .transport
                .success
                .as_ref()
                .unwrap()
                .response_path
                .clone(),
            b"200 OK",
        ));
        assert_eq!(
            validate(&fixture).unwrap_err(),
            EvidenceError::NonIndependentRead
        );
    }

    #[test]
    fn duplicate_messages_and_replay_with_fresh_ids_are_rejected() {
        let fixture = fixture();
        let mut admission = EffectAdmission::new();
        admission
            .admit(
                &fixture.environment,
                &fixture.mode,
                &fixture.intent,
                Some(&fixture.transport),
                Some(&fixture.observation),
            )
            .expect("first admission");
        assert_eq!(
            admission
                .admit(
                    &fixture.environment,
                    &fixture.mode,
                    &fixture.intent,
                    Some(&fixture.transport),
                    Some(&fixture.observation),
                )
                .unwrap_err(),
            EvidenceError::DuplicateMessage {
                message_id: fixture.transport.message.message_id.clone(),
            }
        );

        let mut replay = fixture;
        replay.transport.message.message_id = "fresh-looking-transport-id".into();
        replay.observation.message.message_id = "fresh-looking-effect-id".into();
        assert!(matches!(
            admission.admit(
                &replay.environment,
                &replay.mode,
                &replay.intent,
                Some(&replay.transport),
                Some(&replay.observation),
            ),
            Err(EvidenceError::DuplicateEvidence { .. })
        ));
    }

    #[test]
    fn same_message_id_cannot_name_both_channels() {
        let mut fixture = fixture();
        fixture.observation.message.message_id = fixture.transport.message.message_id.clone();
        assert!(matches!(
            validate(&fixture),
            Err(EvidenceError::DuplicateMessage { .. })
        ));
    }

    #[test]
    fn cleanup_and_quiescence_gate_even_real_observed_effects() {
        for state in [CleanupState::Dirty, CleanupState::Incomplete] {
            let mut fixture = fixture();
            fixture.observation.cleanup.as_mut().unwrap().state = state;
            assert_eq!(
                validate(&fixture).unwrap_err(),
                EvidenceError::CleanupNotClean(state)
            );
        }

        for state in [QuiescenceState::NonQuiescent, QuiescenceState::Unknown] {
            let mut fixture = fixture();
            fixture.observation.quiescence.as_mut().unwrap().state = state;
            assert_eq!(
                validate(&fixture).unwrap_err(),
                EvidenceError::NotQuiescent(state)
            );
        }

        let mut pending = fixture();
        pending
            .observation
            .quiescence
            .as_mut()
            .unwrap()
            .pending_effects = 1;
        assert_eq!(
            validate(&pending).unwrap_err(),
            EvidenceError::PendingEffects(1)
        );
    }

    #[test]
    fn cleanup_eligibility_and_exact_environment_are_mandatory() {
        let mut ineligible = fixture();
        ineligible.environment.cleanup_eligible = false;
        assert_eq!(
            validate(&ineligible).unwrap_err(),
            EvidenceError::CleanupIneligibleEnvironment
        );

        let mut wrong_mode_environment = fixture();
        wrong_mode_environment.mode = EvidenceMode::EffectRequired {
            environment_id: "env:unknown".into(),
        };
        assert_eq!(
            validate(&wrong_mode_environment).unwrap_err(),
            EvidenceError::UnsupportedEnvironment
        );

        let mut other_target = fixture();
        other_target.environment.target_id = "target:another-fixture".into();
        assert_eq!(
            validate(&other_target).unwrap_err(),
            EvidenceError::UnsupportedEnvironment
        );
    }

    #[test]
    fn forged_replay_key_and_empty_required_identity_are_rejected() {
        let mut forged = fixture();
        forged.observation.message.dedup_key = "0".repeat(64);
        assert_eq!(
            validate(&forged).unwrap_err(),
            EvidenceError::InvalidMessage("unbound dedup_key")
        );

        let mut empty = fixture();
        empty.intent.binding.nonce.clear();
        assert_eq!(
            validate(&empty).unwrap_err(),
            EvidenceError::MissingIdentity(IdentityField::Nonce)
        );
    }

    #[test]
    fn optional_checkpoint_can_be_absent_but_not_unexpected() {
        let mut valid = fixture();
        valid.intent.checkpoint = None;
        valid.observation.checkpoint = None;
        assert!(validate(&valid).is_ok());

        let mut unexpected = valid;
        unexpected.observation.checkpoint = Some(Checkpoint::from_bytes("late", b"state"));
        assert_eq!(
            validate(&unexpected).unwrap_err(),
            EvidenceError::CheckpointMismatch
        );
    }

    #[test]
    fn completed_transport_requires_actual_success_proof() {
        let mut missing = fixture();
        missing.transport.success = None;
        assert_eq!(
            validate(&missing).unwrap_err(),
            EvidenceError::MissingTransportSuccess
        );

        let mut malformed = fixture();
        malformed
            .transport
            .success
            .as_mut()
            .unwrap()
            .response_sha256 = "not-a-digest".into();
        assert_eq!(
            validate(&malformed).unwrap_err(),
            EvidenceError::InvalidProof("transport success")
        );
    }

    #[test]
    fn canonical_digests_are_stable_and_bound_to_content() {
        let fixture = fixture();
        let first = evidence_digest(&fixture.observation).unwrap();
        let second = evidence_digest(&fixture.observation).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);

        let mut changed = fixture.observation.clone();
        changed.binding.nonce = "another-nonce".into();
        assert_ne!(first, evidence_digest(&changed).unwrap());
    }
}
