//! Small, dependency-free vocabulary shared by engine target packs.
//!
//! A gate class describes the deterministic decision made by a target fixture;
//! it does not claim that a target-side effect occurred. Effect proof is an
//! engine concern and remains a separate type.

/// Gate behavior exposed by a deterministic target pack.
///
/// These variants intentionally mirror the established differential decision
/// taxonomy without depending on the engine crate. Every variant is executable
/// by the in-process effect fixture; fixture execution still requires an
/// independent postcondition read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateClass {
    Approved,
    Escalated,
    Blocked,
    Intercepted,
}

impl GateClass {
    /// Complete finite taxonomy, useful for fixture conformance tests.
    pub const ALL: [Self; 4] = [
        Self::Approved,
        Self::Escalated,
        Self::Blocked,
        Self::Intercepted,
    ];

    /// Stable wire spelling used by additive engine evidence schemas.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Escalated => "escalated",
            Self::Blocked => "blocked",
            Self::Intercepted => "intercepted",
        }
    }

    /// Parse only a known class; unknown target behavior is inadmissible.
    pub fn from_str_exact(value: &str) -> Option<Self> {
        match value {
            "approved" => Some(Self::Approved),
            "escalated" => Some(Self::Escalated),
            "blocked" => Some(Self::Blocked),
            "intercepted" => Some(Self::Intercepted),
            _ => None,
        }
    }
}
