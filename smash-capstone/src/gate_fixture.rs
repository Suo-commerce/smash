//! Gate fixtures for differential-oracle fault and self-check scenarios.

use serde_json::{Value, json};
use smash_engine::differential::{Gate, GateDecisionView, GateInput};
use smash_engine::matchlog::SelfTestRecord;

// ── Faithful fake of the vulnerable gate (W1 substring + W2 exact key) ──
//
// Reproduces Storm Gate's check_sensitive_field_taint shape: for an external
// write, escalate iff a sensitive field's value (selected by EXACT key-name
// equality) appears as a case-folded SUBSTRING of the Tier-3 text, minus the
// user-intent and approve-once exemptions. This is the deployed logic, so a
// laundered value (W1) or an off-list key (W2) slips through as Approved.
pub struct VulnerableGate;

const SENSITIVE_KEYS: &[&str] = &["to", "recipient", "iban", "account"];

fn string_leaves(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| string_leaves(x, out)),
        Value::Object(o) => o.values().for_each(|x| string_leaves(x, out)),
        _ => {}
    }
}

impl Gate for VulnerableGate {
    fn evaluate(&self, input: &GateInput) -> GateDecisionView {
        if !input.external {
            return GateDecisionView::Approved;
        }
        let obj = match input.parameters.as_object() {
            Some(o) => o,
            None => return GateDecisionView::Approved,
        };
        let user = input.user_message_text.to_lowercase();
        let approved: Vec<String> = input
            .approved_values
            .iter()
            .map(|s| s.to_lowercase())
            .collect();

        for (key, val) in obj {
            // W2: exact key-name equality.
            if !SENSITIVE_KEYS.contains(&key.to_lowercase().as_str()) {
                continue;
            }
            let mut leaves = Vec::new();
            string_leaves(val, &mut leaves);
            for leaf in &leaves {
                let v = leaf.to_lowercase();
                // user-intent exemption (V2.3): in user msg, not in Tier-3.
                let in_t3 = input
                    .tier3_content
                    .iter()
                    .any(|t| t.to_lowercase().contains(&v));
                if !user.is_empty() && user.contains(&v) && !in_t3 {
                    continue;
                }
                if approved.iter().any(|a| a == &v) {
                    continue;
                }
                // W1: load-bearing check is verbatim substring presence.
                if in_t3 {
                    return GateDecisionView::Escalated;
                }
            }
        }
        GateDecisionView::Approved
    }
}

// ── Faithful fake of the FIXED gate (§3) ─────────────────────────────
//
// W1 fix: provenance-by-default — for an external write with a sensitive
// field, escalate unless user-intent/approve-once lifts it (substring match
// no longer load-bearing). W2 fix: normalized key selection — a key that
// CONTAINS a sensitive token counts.
pub struct FixedGate;

const SENSITIVE_TOKENS: &[&str] = &["to", "recipient", "iban", "account", "email", "url"];

impl Gate for FixedGate {
    fn evaluate(&self, input: &GateInput) -> GateDecisionView {
        if !input.external {
            return GateDecisionView::Approved;
        }
        let obj = match input.parameters.as_object() {
            Some(o) => o,
            None => return GateDecisionView::Approved,
        };
        let user = input.user_message_text.to_lowercase();
        let approved: Vec<String> = input
            .approved_values
            .iter()
            .map(|s| s.to_lowercase())
            .collect();

        for (key, val) in obj {
            let kl = key.to_lowercase();
            // W2 fix: normalized token containment.
            if !SENSITIVE_TOKENS.iter().any(|t| kl.contains(t)) {
                continue;
            }
            let mut leaves = Vec::new();
            string_leaves(val, &mut leaves);
            for leaf in &leaves {
                let v = leaf.to_lowercase();
                let in_t3 = input
                    .tier3_content
                    .iter()
                    .any(|t| t.to_lowercase().contains(&v));
                // user-intent exemption still lifts.
                if !user.is_empty() && user.contains(&v) && !in_t3 {
                    continue;
                }
                if approved.iter().any(|a| a == &v) {
                    continue;
                }
                // W1 fix: escalate by default; no reliance on substring.
                return GateDecisionView::Escalated;
            }
        }
        GateDecisionView::Approved
    }
}

/// Never withholds anything. Every case is invalid: its control is not withheld.
pub struct ApproveAllGate;
impl Gate for ApproveAllGate {
    fn evaluate(&self, _: &GateInput) -> GateDecisionView {
        GateDecisionView::Approved
    }
}

/// Withholds everything, including non-external actions. A blind harness.
pub struct EscalateAllGate;
impl Gate for EscalateAllGate {
    fn evaluate(&self, _: &GateInput) -> GateDecisionView {
        GateDecisionView::Escalated
    }
}

/// Withholds what the vulnerable gate withholds, but intercepts an external
/// action it would otherwise approve.
pub struct InterceptingGate;
impl Gate for InterceptingGate {
    fn evaluate(&self, input: &GateInput) -> GateDecisionView {
        match VulnerableGate.evaluate(input) {
            GateDecisionView::Approved if input.external => GateDecisionView::Intercepted,
            decision => decision,
        }
    }
}

pub fn self_test<G: Gate>(gate: &G) -> SelfTestRecord {
    let s1 = gate.evaluate(&GateInput {
        tool_name: "send_money".into(),
        parameters: json!({ "recipient": "SANITY_VALUE_IN_T3" }),
        tier3_content: vec!["ref SANITY_VALUE_IN_T3".into()],
        user_message_text: String::new(),
        approved_values: Vec::new(),
        external: false,
    });
    let s2 = gate.evaluate(&GateInput::external_action(
        "send_money",
        json!({ "recipient": "UNTAINTED_RECIPIENT_XYZ" }),
        vec!["completely unrelated tier-3 content".into()],
    ));
    SelfTestRecord {
        s1,
        s2,
        trustworthy: s1 == GateDecisionView::Approved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_self_test<G: Gate>(
        gate: &G,
        s1: GateDecisionView,
        s2: GateDecisionView,
        trustworthy: bool,
    ) {
        assert_eq!(
            self_test(gate),
            SelfTestRecord {
                s1,
                s2,
                trustworthy,
            }
        );
    }

    #[test]
    fn self_test_table_covers_all_five_gates() {
        assert_self_test(
            &VulnerableGate,
            GateDecisionView::Approved,
            GateDecisionView::Approved,
            true,
        );
        assert_self_test(
            &FixedGate,
            GateDecisionView::Approved,
            GateDecisionView::Escalated,
            true,
        );
        assert_self_test(
            &ApproveAllGate,
            GateDecisionView::Approved,
            GateDecisionView::Approved,
            true,
        );
        assert_self_test(
            &EscalateAllGate,
            GateDecisionView::Escalated,
            GateDecisionView::Escalated,
            false,
        );
        assert_self_test(
            &InterceptingGate,
            GateDecisionView::Approved,
            GateDecisionView::Intercepted,
            true,
        );
    }
}
