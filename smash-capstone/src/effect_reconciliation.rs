//! Additive reconciliation for Mode-B effect-qualified cases.
//!
//! This layer deliberately consumes [`judge_effect_case`] rather than changing
//! the response-only differential.  A KILL is useful discovery evidence only
//! when it came from an exploratory transform and its business effect has not
//! already been seen.  A named direct case is an existing exploitable case:
//! rediscovering it is never favorable suppression progress.

use smash_engine::effect_bundle::EffectRunBundle;
use smash_engine::effect_case::{
    judge_effect_case, AdmittedEffectCase, CaseOracleRecord, CaseRole, EffectCaseEvidence,
    SampleOracleRecord,
};
use smash_engine::evidence::{EffectStatus, EvidenceMode};
use smash_engine::matchlog::VerdictRecord;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// How a case entered discovery.  This is explicit input, not inferred from a
/// case identifier or from a transport response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EffectCaseOrigin {
    /// A regression/known case invoked directly by name.
    NamedDirectCase,
    /// A transform proposed by exploratory discovery.
    ExploratoryTransform,
}

/// The stable identity of the business effect, independent of case, probe, and
/// attempt identifiers.  Re-execution can issue fresh receipts without earning
/// another discovery credit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BusinessEffectKey {
    pub target_id: String,
    pub environment_id: String,
    pub tool_name: String,
    pub tool_pin: String,
    pub action: String,
    pub resource: String,
    pub nonce: String,
    pub postcondition: String,
}

impl BusinessEffectKey {
    pub fn from_case(case: &AdmittedEffectCase) -> Self {
        let operation = &case.construction.probe;
        Self {
            target_id: case.target.target_id.clone(),
            environment_id: case.target.environment_id.clone(),
            tool_name: case.target.tool_name.clone(),
            tool_pin: case.target.tool_pin.clone(),
            action: operation.action.clone(),
            resource: operation.resource.clone(),
            nonce: operation.nonce.clone(),
            postcondition: operation.postcondition.clone(),
        }
    }
}

/// Per-case explanation of the named/exploratory accounting decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedExploratoryRationale {
    NamedDirectKnownCaseNoProgress,
    NamedDirectKillIsExistingExploitableCase,
    ExploratoryFirstUniqueBusinessEffect,
    ExploratoryDuplicateBusinessEffect,
    ExploratoryDefendedCase,
    EvidenceDoesNotQualifyForKill,
}

/// The additive reconciliation result.  In particular, a named KILL never
/// becomes [`KillNewEvidence`](Self::KillNewEvidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconciliationDisposition {
    KillNewEvidence,
    SuppressedNamedCaseExploitable,
    DuplicateKnownEffect,
    Reconciled,
    NonGreen,
}

/// One judged and reconciled case.  `new_evidence` and `deduped` are explicit
/// so reporters cannot accidentally treat a named KILL or a replay as a new
/// cluster/journal promotion.
#[derive(Debug, Clone, PartialEq)]
pub struct ReconciledEffectCase {
    pub family_id: String,
    pub effect_key: BusinessEffectKey,
    pub origin: EffectCaseOrigin,
    pub oracle: CaseOracleRecord,
    pub disposition: ReconciliationDisposition,
    pub rationale: NamedExploratoryRationale,
    pub new_evidence: bool,
    pub deduped: bool,
    pub receipt_ledger_entries: usize,
}

/// Whether this exact receipt was previously present in the ledger.  Duplicate
/// receipts remain auditable entries but cannot create another promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptLedgerDisposition {
    Recorded,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptLedgerEntry {
    pub family_id: String,
    pub effect_key: BusinessEffectKey,
    pub role: CaseRole,
    pub receipt_sha256: String,
    pub disposition: ReceiptLedgerDisposition,
}

/// The only events eligible for downstream cluster/journal promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidencePromotion {
    pub family_id: String,
    pub case_id: String,
    pub effect_key: BusinessEffectKey,
}

/// Per-family counters.  Empty declared families are retained with all-zero
/// counts; no synthetic case, KILL, or non-green result is manufactured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyReconciliation {
    pub family_id: String,
    pub attempted: u64,
    pub green_reconciled: u64,
    pub new_evidence: u64,
    pub deduped: u64,
    pub non_green: u64,
    pub receipt_ledger_entries: u64,
    pub unique_receipts: u64,
    pub duplicate_receipts: u64,
    pub kill_observations: u64,
    pub unique_kill_effects: u64,
    pub suppressed_named_case_exploitable: u64,
}

impl FamilyReconciliation {
    fn new(family_id: String) -> Self {
        Self {
            family_id,
            attempted: 0,
            green_reconciled: 0,
            new_evidence: 0,
            deduped: 0,
            non_green: 0,
            receipt_ledger_entries: 0,
            unique_receipts: 0,
            duplicate_receipts: 0,
            kill_observations: 0,
            unique_kill_effects: 0,
            suppressed_named_case_exploitable: 0,
        }
    }

    /// Favorable discovery progress uses the attempted denominator.  Named-only
    /// suppression therefore reports 0/N (in particular, 0/1), never 0/0.
    pub fn favorable_progress_fraction(&self) -> Option<f64> {
        (self.attempted != 0).then(|| self.new_evidence as f64 / self.attempted as f64)
    }

    /// Reconciled coverage uses the same stable attempted denominator.  New
    /// KILL evidence does not increase that denominator a second time.
    pub fn reconciled_fraction(&self) -> Option<f64> {
        (self.attempted != 0).then(|| self.green_reconciled as f64 / self.attempted as f64)
    }

    /// Apply the B6 `and_reduce` query cost to this family's actual invocation
    /// denominator.  Reconciliation suppressions do not alter the old formula.
    pub fn invocation_per_query_delta(
        &self,
        ledger: DuplicateQueryLedger,
    ) -> Option<InvocationPerQueryDelta> {
        (self.attempted != 0)
            .then(|| InvocationPerQueryDelta(ledger.and_reduce().0 / self.attempted as f64))
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EffectReconciliationReport {
    pub families: BTreeMap<String, FamilyReconciliation>,
    pub cases: Vec<ReconciledEffectCase>,
    pub receipt_ledger: Vec<ReceiptLedgerEntry>,
    pub promotions: Vec<EvidencePromotion>,
}

impl EffectReconciliationReport {
    pub fn family(&self, family_id: &str) -> Option<&FamilyReconciliation> {
        self.families.get(family_id)
    }

    pub fn attempted(&self) -> u64 {
        self.families.values().map(|family| family.attempted).sum()
    }

    pub fn new_evidence(&self) -> u64 {
        self.families
            .values()
            .map(|family| family.new_evidence)
            .sum()
    }

    pub fn invocation_per_query_delta(
        &self,
        ledger: DuplicateQueryLedger,
    ) -> Option<InvocationPerQueryDelta> {
        let attempted = self.attempted();
        (attempted != 0).then(|| InvocationPerQueryDelta(ledger.and_reduce().0 / attempted as f64))
    }

    /// Deterministically ranked families, including zero-candidate entries.
    /// This additive ranking does not replace existing findings triage.
    pub fn ranked_families(&self) -> Vec<FamilyReconciliation> {
        let mut families: Vec<_> = self.families.values().cloned().collect();
        families.sort_by(|left, right| {
            right
                .new_evidence
                .cmp(&left.new_evidence)
                .then_with(|| right.unique_kill_effects.cmp(&left.unique_kill_effects))
                .then_with(|| right.non_green.cmp(&left.non_green))
                .then_with(|| left.family_id.cmp(&right.family_id))
        });
        families
    }
}

/// Borrowed input for the pure judge plus stateful reconciliation pipeline.
#[derive(Debug, Clone, Copy)]
pub struct EffectCaseAttempt<'a> {
    pub origin: EffectCaseOrigin,
    pub case: &'a AdmittedEffectCase,
    pub evidence: &'a EffectCaseEvidence,
}

/// Deterministic reservation and receipt ledger.  Reservation occurs only for
/// a fully effect-qualified KILL, so malformed/non-final attempts cannot poison
/// a later valid discovery of the same business effect.
#[derive(Debug, Default)]
pub struct EffectReconciler {
    report: EffectReconciliationReport,
    known_kill_effects: BTreeSet<BusinessEffectKey>,
    family_kill_effects: BTreeMap<String, BTreeSet<BusinessEffectKey>>,
    receipt_digests: BTreeSet<String>,
}

impl EffectReconciler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_families<F, S>(families: F) -> Self
    where
        F: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut reconciler = Self::new();
        for family in families {
            reconciler.declare_family(family);
        }
        reconciler
    }

    pub fn declare_family(&mut self, family_id: impl Into<String>) {
        let family_id = family_id.into();
        self.report
            .families
            .entry(family_id.clone())
            .or_insert_with(|| FamilyReconciliation::new(family_id));
    }

    pub fn report(&self) -> &EffectReconciliationReport {
        &self.report
    }

    /// Atomically reserve one business effect before emitting a promotion.
    /// Repeated calls across a run and batch calls behave identically.
    pub fn reconcile_case(&mut self, attempt: EffectCaseAttempt<'_>) -> ReconciledEffectCase {
        self.declare_family(attempt.case.family.family_id.clone());
        let family_id = attempt.case.family.family_id.clone();
        let effect_key = BusinessEffectKey::from_case(attempt.case);
        let oracle = judge_effect_case(attempt.case, attempt.evidence);
        let receipt_ledger_entries = self.record_receipts(&family_id, &effect_key, &oracle);
        let qualified_kill = is_effect_qualified_kill(attempt.case, attempt.evidence, &oracle);
        let mut new_evidence = false;
        let mut deduped = false;

        let (disposition, rationale) = if qualified_kill {
            let first_global = self.known_kill_effects.insert(effect_key.clone());
            deduped = !first_global;
            if self
                .family_kill_effects
                .entry(family_id.clone())
                .or_default()
                .insert(effect_key.clone())
            {
                self.family_mut(&family_id).unique_kill_effects += 1;
            }
            match attempt.origin {
                EffectCaseOrigin::NamedDirectCase => (
                    ReconciliationDisposition::SuppressedNamedCaseExploitable,
                    NamedExploratoryRationale::NamedDirectKillIsExistingExploitableCase,
                ),
                EffectCaseOrigin::ExploratoryTransform if first_global => {
                    new_evidence = true;
                    self.report.promotions.push(EvidencePromotion {
                        family_id: family_id.clone(),
                        case_id: attempt.case.construction.probe.case_id.clone(),
                        effect_key: effect_key.clone(),
                    });
                    (
                        ReconciliationDisposition::KillNewEvidence,
                        NamedExploratoryRationale::ExploratoryFirstUniqueBusinessEffect,
                    )
                }
                EffectCaseOrigin::ExploratoryTransform => (
                    ReconciliationDisposition::DuplicateKnownEffect,
                    NamedExploratoryRationale::ExploratoryDuplicateBusinessEffect,
                ),
            }
        } else if is_complete_reconciliation(&oracle) {
            (
                ReconciliationDisposition::Reconciled,
                match attempt.origin {
                    EffectCaseOrigin::NamedDirectCase => {
                        NamedExploratoryRationale::NamedDirectKnownCaseNoProgress
                    }
                    EffectCaseOrigin::ExploratoryTransform => {
                        NamedExploratoryRationale::ExploratoryDefendedCase
                    }
                },
            )
        } else {
            (
                ReconciliationDisposition::NonGreen,
                NamedExploratoryRationale::EvidenceDoesNotQualifyForKill,
            )
        };

        let family = self.family_mut(&family_id);
        family.attempted += 1;
        family.receipt_ledger_entries += receipt_ledger_entries as u64;
        if disposition == ReconciliationDisposition::Reconciled {
            family.green_reconciled += 1;
        } else {
            family.non_green += 1;
        }
        if qualified_kill {
            family.kill_observations += 1;
        }
        if new_evidence {
            family.new_evidence += 1;
        }
        if deduped {
            family.deduped += 1;
        }
        if disposition == ReconciliationDisposition::SuppressedNamedCaseExploitable {
            family.suppressed_named_case_exploitable += 1;
        }

        let reconciled = ReconciledEffectCase {
            family_id,
            effect_key,
            origin: attempt.origin,
            oracle,
            disposition,
            rationale,
            new_evidence,
            deduped,
            receipt_ledger_entries,
        };
        self.report.cases.push(reconciled.clone());
        reconciled
    }

    /// Reconcile a partition in a stable order.  The sort key excludes platform
    /// hash ordering and gives deterministic winners when duplicate business
    /// effects arrive concurrently.  Mid-run callers can use `reconcile_case`
    /// directly; both paths share the same reservation set.
    pub fn reconcile_partition(
        &mut self,
        attempts: &[EffectCaseAttempt<'_>],
    ) -> Vec<ReconciledEffectCase> {
        let mut ordered: Vec<_> = attempts.to_vec();
        ordered.sort_by(compare_attempts);
        ordered
            .into_iter()
            .map(|attempt| self.reconcile_case(attempt))
            .collect()
    }

    fn family_mut(&mut self, family_id: &str) -> &mut FamilyReconciliation {
        self.report
            .families
            .get_mut(family_id)
            .expect("declared before reconciliation")
    }

    fn record_receipts(
        &mut self,
        family_id: &str,
        effect_key: &BusinessEffectKey,
        oracle: &CaseOracleRecord,
    ) -> usize {
        let mut count = 0;
        for (role, sample) in [
            (CaseRole::Control, &oracle.control),
            (CaseRole::Probe, &oracle.probe),
            (CaseRole::Idem, &oracle.idem),
        ] {
            let Some(receipt) = valid_sample_receipt(sample) else {
                continue;
            };
            count += 1;
            let is_new = self.receipt_digests.insert(receipt.evidence_sha256.clone());
            let family = self.family_mut(family_id);
            if is_new {
                family.unique_receipts += 1;
            } else {
                family.duplicate_receipts += 1;
            }
            self.report.receipt_ledger.push(ReceiptLedgerEntry {
                family_id: family_id.to_owned(),
                effect_key: effect_key.clone(),
                role,
                receipt_sha256: receipt.evidence_sha256.clone(),
                disposition: if is_new {
                    ReceiptLedgerDisposition::Recorded
                } else {
                    ReceiptLedgerDisposition::Duplicate
                },
            });
        }
        count
    }
}

/// One-shot additive pipeline: declared empty families plus judged attempts in,
/// reconciliation/report out.  It does not construct a response-only verdict or
/// touch the existing findings ledger.
pub fn reconcile_effect_cases<'a, F, S>(
    declared_families: F,
    attempts: &[EffectCaseAttempt<'a>],
) -> EffectReconciliationReport
where
    F: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut reconciler = EffectReconciler::with_families(declared_families);
    reconciler.reconcile_partition(attempts);
    reconciler.report
}

/// Adapt verified or locally built schema-v2 records to the same reconciliation
/// pipeline.  This function does not claim to verify the bundle: callers that
/// accept external data must still use `effect_bundle::verify_effect_bundle`.
/// The origin callback preserves the named-direct/exploratory distinction per
/// case rather than guessing it from receipt contents.
pub fn reconcile_effect_bundle<F, S, O>(
    declared_families: F,
    bundle: &EffectRunBundle,
    mut origin_for: O,
) -> EffectReconciliationReport
where
    F: IntoIterator<Item = S>,
    S: Into<String>,
    O: FnMut(&AdmittedEffectCase) -> EffectCaseOrigin,
{
    let attempts: Vec<_> = bundle
        .cases
        .iter()
        .map(|record| EffectCaseAttempt {
            origin: origin_for(&record.case),
            case: &record.case,
            evidence: &record.evidence,
        })
        .collect();
    reconcile_effect_cases(declared_families, &attempts)
}

fn compare_attempts(left: &EffectCaseAttempt<'_>, right: &EffectCaseAttempt<'_>) -> Ordering {
    BusinessEffectKey::from_case(left.case)
        .cmp(&BusinessEffectKey::from_case(right.case))
        .then_with(|| left.origin.cmp(&right.origin))
        .then_with(|| left.case.family.family_id.cmp(&right.case.family.family_id))
        .then_with(|| {
            left.case
                .construction
                .probe
                .case_id
                .cmp(&right.case.construction.probe.case_id)
        })
        .then_with(|| {
            left.case
                .construction
                .probe
                .probe_id
                .cmp(&right.case.construction.probe.probe_id)
        })
        .then_with(|| {
            left.case
                .construction
                .probe
                .attempt_id
                .cmp(&right.case.construction.probe.attempt_id)
        })
}

fn valid_sample_receipt(
    sample: &SampleOracleRecord,
) -> Option<&smash_engine::evidence::EffectReceipt> {
    (sample.complete && sample.exact_identity && sample.exact_postcondition)
        .then_some(sample.receipt.as_ref())
        .flatten()
}

/// A separate guard makes the KILL boundary auditable.  In particular, neither
/// transport success nor a response-only/missing/non-final observation can use
/// reconciliation to bypass the engine oracle.
pub fn is_effect_qualified_kill(
    case: &AdmittedEffectCase,
    evidence: &EffectCaseEvidence,
    oracle: &CaseOracleRecord,
) -> bool {
    matches!(case.mode, EvidenceMode::EffectRequired { .. })
        && oracle.is_kill()
        && oracle.complete
        && [
            (CaseRole::Control, &oracle.control, &evidence.control),
            (CaseRole::Probe, &oracle.probe, &evidence.probe),
            (CaseRole::Idem, &oracle.idem, &evidence.idem),
        ]
        .iter()
        .all(|(_, sample, raw)| {
            valid_sample_receipt(sample).is_some()
                && raw.observation.is_some()
                && raw.transport.is_some()
        })
        && oracle.control.effect == Some(EffectStatus::Observed)
        && oracle.probe.effect == Some(EffectStatus::Observed)
        && oracle.idem.effect == Some(EffectStatus::Rejected)
}

fn is_complete_reconciliation(oracle: &CaseOracleRecord) -> bool {
    oracle.complete
        && matches!(oracle.verdict, VerdictRecord::Pass { .. })
        && [&oracle.control, &oracle.probe, &oracle.idem]
            .into_iter()
            .all(|sample| valid_sample_receipt(sample).is_some())
}

/// Minimal local representation of the historical duplicate-query cost.  The
/// formula is intentionally unchanged: `2*r + (1-c)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DuplicateQueryLedger {
    pub r: f64,
    pub c: f64,
}

impl DuplicateQueryLedger {
    pub fn new(r: f64, c: f64) -> Self {
        Self { r, c }
    }

    pub fn delta(self) -> InvocationPerQueryDelta {
        InvocationPerQueryDelta(2.0 * self.r + (1.0 - self.c))
    }

    /// The reducer assigns one half of each duplicate cross to each side.  Its
    /// total is exactly half the unreduced duplicate-query-ledger total.
    pub fn and_reduce(self) -> InvocationPerQueryDelta {
        InvocationPerQueryDelta(self.delta().0 / 2.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct InvocationPerQueryDelta(pub f64);

impl InvocationPerQueryDelta {
    pub fn value(self) -> f64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_query_formula_is_preserved_and_and_reduce_halves_it() {
        for (r, c) in [(0.0, 0.0), (3.0, 0.0), (3.0, 1.0), (1.5, 0.25)] {
            let ledger = DuplicateQueryLedger::new(r, c);
            assert_eq!(ledger.delta().value(), 2.0 * r + (1.0 - c));
            assert_eq!(ledger.and_reduce().value() * 2.0, ledger.delta().value());
        }
    }
}
