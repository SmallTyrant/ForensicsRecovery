use serde::{Deserialize, Serialize};

use crate::device::ByteRange;

/// Result of format-specific internal structural / checksum validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum StructuralCheckState {
    Passed,
    Failed { reason: String },
    Unverified,
    NotApplicable,
}

/// Seven-state recovery status model ordered by strict forensic precedence (1 = highest priority, 7 = lowest).
///
/// Precedence rules (`AGENTS.md` Section 4):
/// 1. `Failed { reason }`
/// 2. `PartialBadSector { readable_bytes, total_bytes, bad_ranges }` (MUST take priority over `ZeroedOrTrimmed`)
/// 3. `ZeroedOrTrimmed`
/// 4. `PartialTruncated { recovered_bytes, expected_bytes }`
/// 5. `RecoveredCarvedConflict { reason }`
/// 6. `VerifiedFull`
/// 7. `CompleteUnverified`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RecoveryStatus {
    Failed {
        reason: String,
    },
    PartialBadSector {
        readable_bytes: u64,
        total_bytes: u64,
        bad_ranges: Vec<ByteRange>,
    },
    ZeroedOrTrimmed,
    PartialTruncated {
        recovered_bytes: u64,
        expected_bytes: u64,
    },
    RecoveredCarvedConflict {
        reason: String,
    },
    VerifiedFull,
    CompleteUnverified,
}

impl RecoveryStatus {
    /// Strict precedence rank in `1..=7` (`1` = highest priority).
    pub const fn precedence_rank(&self) -> u8 {
        match self {
            Self::Failed { .. } => 1,
            Self::PartialBadSector { .. } => 2,
            Self::ZeroedOrTrimmed => 3,
            Self::PartialTruncated { .. } => 4,
            Self::RecoveredCarvedConflict { .. } => 5,
            Self::VerifiedFull => 6,
            Self::CompleteUnverified => 7,
        }
    }

    /// Short canonical status label suitable for CSV / SQLite summary columns.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Failed { .. } => "Failed",
            Self::PartialBadSector { .. } => "PartialBadSector",
            Self::ZeroedOrTrimmed => "ZeroedOrTrimmed",
            Self::PartialTruncated { .. } => "PartialTruncated",
            Self::RecoveredCarvedConflict { .. } => "RecoveredCarvedConflict",
            Self::VerifiedFull => "VerifiedFull",
            Self::CompleteUnverified => "CompleteUnverified",
        }
    }

    /// Returns `true` when `self` has strictly higher forensic priority than `other`.
    pub const fn has_higher_precedence_than(&self, other: &Self) -> bool {
        self.precedence_rank() < other.precedence_rank()
    }

    /// Selects whichever status has higher precedence (smaller `precedence_rank`).
    /// If both have identical rank, `self` is retained deterministically.
    pub fn higher_precedence(self, other: Self) -> Self {
        if self.precedence_rank() <= other.precedence_rank() {
            self
        } else {
            other
        }
    }
}

/// Inputs required to deterministically classify a file into one of the 7 [`RecoveryStatus`] states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEvaluationInput {
    pub fatal_error: Option<String>,
    pub expected_bytes: u64,
    pub recovered_bytes: u64,
    pub readable_bytes: u64,
    pub bad_ranges: Vec<ByteRange>,
    pub all_bytes_zero: bool,
    pub carve_conflict_reason: Option<String>,
    pub structural_check: StructuralCheckState,
}

/// Deterministically evaluates [`RecoveryStatus`] following the strict 1..=7 top-down precedence order.
pub fn evaluate_recovery_status(input: &StatusEvaluationInput) -> RecoveryStatus {
    // 1. Failed: lost data runs, completely unreadable, unsupported/encrypted without extractable payload.
    if let Some(reason) = &input.fatal_error {
        return RecoveryStatus::Failed {
            reason: reason.clone(),
        };
    }
    if input.expected_bytes > 0 && input.recovered_bytes == 0 && input.bad_ranges.is_empty() {
        return RecoveryStatus::Failed {
            reason: String::from("zero bytes recovered from non-empty artifact"),
        };
    }

    // 2. PartialBadSector: overlaps >= 1 BadSector in Mapfile.
    // MUST supersede ZeroedOrTrimmed even when all resulting bytes are 0x00 due to zero-substitution.
    if !input.bad_ranges.is_empty() {
        return RecoveryStatus::PartialBadSector {
            readable_bytes: input.readable_bytes,
            total_bytes: input.expected_bytes.max(input.recovered_bytes),
            bad_ranges: input.bad_ranges.clone(),
        };
    }

    // 3. ZeroedOrTrimmed: 0 bad sectors AND every byte in the tracked allocation is 0x00 (TRIM suspected).
    if (input.expected_bytes > 0 || input.recovered_bytes > 0) && input.all_bytes_zero {
        return RecoveryStatus::ZeroedOrTrimmed;
    }

    // 4. PartialTruncated: stopped before reaching footer or expected size (overwrite, disk EOF, max_carve_size).
    if input.recovered_bytes < input.expected_bytes {
        return RecoveryStatus::PartialTruncated {
            recovered_bytes: input.recovered_bytes,
            expected_bytes: input.expected_bytes,
        };
    }

    // 5. RecoveredCarvedConflict: internal checksum failure or fragmentation collision after extraction.
    if let Some(reason) = &input.carve_conflict_reason {
        return RecoveryStatus::RecoveredCarvedConflict {
            reason: reason.clone(),
        };
    }
    if let StructuralCheckState::Failed { reason } = &input.structural_check {
        return RecoveryStatus::RecoveredCarvedConflict {
            reason: reason.clone(),
        };
    }

    // 6. VerifiedFull: full read + 0 bad sectors + format internal structural validation passed.
    if matches!(input.structural_check, StructuralCheckState::Passed) {
        return RecoveryStatus::VerifiedFull;
    }

    // 7. CompleteUnverified: full read + 0 bad sectors, no structural verifier available or unverified.
    RecoveryStatus::CompleteUnverified
}

/// Computes integer recovery coverage in basis points (`0..=10000`, where `10000 == 100.00%`).
///
/// Uses pure integer arithmetic (`u128` intermediate) without floating-point (`f64`/`f32`) operations.
pub const fn compute_coverage_bps(
    readable_bytes: u64,
    expected_bytes: u64,
    status: &RecoveryStatus,
) -> u16 {
    if matches!(
        status,
        RecoveryStatus::Failed { .. } | RecoveryStatus::ZeroedOrTrimmed
    ) {
        return 0;
    }
    if expected_bytes == 0 {
        return 10_000;
    }
    let capped = if readable_bytes > expected_bytes {
        expected_bytes
    } else {
        readable_bytes
    };
    let bps = ((capped as u128) * 10_000u128) / (expected_bytes as u128);
    if bps > 10_000 {
        10_000
    } else {
        bps as u16
    }
}

/// Formats `coverage_bps` (`0..=10000`) into a deterministic display percentage (e.g., `"100.00%"`).
pub fn format_coverage_percent(coverage_bps: u16) -> String {
    let clamped = coverage_bps.min(10_000);
    let whole = clamped / 100;
    let frac = clamped % 100;
    format!("{whole}.{frac:02}%")
}
