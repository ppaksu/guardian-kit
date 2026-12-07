//! Shared, evidence-backed action record for the upgrade and fee adapters.
//! This is a JSONL event, not a durable incident database.
use serde::Serialize;
use serde_json::Value;
use solana_sdk::{pubkey::Pubkey, signature::Signature};
use std::io::Write;

#[derive(Serialize)]
pub(crate) struct CaseRecord {
    kind: &'static str,
    schema_version: u8,
    /// Stable within one Solana network. A future durable store must add genesis hash.
    case_id: String,
    protocol: &'static str,
    program: String,
    config: String,
    subject: String,
    risk_type: &'static str,
    proposal: String,
    proposal_id: u64,
    observed_slot: u64,
    observed_unix_ns: String,
    commitment: &'static str,
    action: &'static str,
    outcome: &'static str,
    control: &'static str,
    allowed_actions: [&'static str; 2],
    proposal_eta_slot: u64,
    slots_until_proposal_eta: u64,
    evidence: Value,
}

pub(crate) struct CaseInput {
    pub protocol: &'static str,
    pub program: Pubkey,
    pub config: Pubkey,
    pub subject: Pubkey,
    pub risk_type: &'static str,
    pub proposal: Pubkey,
    pub proposal_id: u64,
    /// Slot of the confirmed account snapshot, not the transaction inclusion slot.
    pub observed_slot: u64,
    pub action: &'static str,
    pub signature: Signature,
    pub proposal_eta_slot: u64,
    /// A confirmed Ack may already have been consumed by Execute before the
    /// account snapshot is read. Do not call that execution prevention.
    pub executed_after_ack: bool,
    pub details: Value,
}

impl CaseRecord {
    pub(crate) fn confirmed(input: CaseInput) -> Self {
        Self {
            kind: "guardian_case",
            schema_version: 1,
            case_id: format!("solana:{}:{}", input.program, input.proposal),
            protocol: input.protocol,
            program: input.program.to_string(),
            config: input.config.to_string(),
            subject: input.subject.to_string(),
            risk_type: input.risk_type,
            proposal: input.proposal.to_string(),
            proposal_id: input.proposal_id,
            observed_slot: input.observed_slot,
            observed_unix_ns: crate::unix_ns(),
            commitment: "confirmed",
            action: input.action,
            outcome: if input.executed_after_ack {
                "confirmed_ack_then_executed"
            } else {
                "confirmed_effect_observed"
            },
            control: if input.executed_after_ack {
                "execution_observation"
            } else if input.action == "cancel" {
                "execution_prevention"
            } else {
                "execution_authorization"
            },
            allowed_actions: ["ack", "cancel"],
            proposal_eta_slot: input.proposal_eta_slot,
            slots_until_proposal_eta: input.proposal_eta_slot.saturating_sub(input.observed_slot),
            evidence: serde_json::json!({
                "signature": input.signature.to_string(),
                "proposal_fields": input.details,
            }),
        }
    }
}

pub(crate) fn emit(record: CaseRecord) -> Result<(), String> {
    #[cfg(feature = "test-hooks")]
    if let Some(marker) = std::env::var_os("GUARDIAN_TEST_EXIT_BEFORE_CASE_MARKER") {
        use std::fs::OpenOptions;
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .is_ok()
        {
            eprintln!("guardian test: exiting before case output");
            std::process::exit(90);
        }
    }
    let line = serde_json::to_string(&record).map_err(|error| error.to_string())?;
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "{line}").map_err(|error| error.to_string())?;
    output.flush().map_err(|error| error.to_string())
}

#[cfg(feature = "test-hooks")]
pub(crate) fn pause_before_confirmation_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    static ENTERED: AtomicBool = AtomicBool::new(false);
    let Some(prefix) = std::env::var_os("GUARDIAN_TEST_ACK_CONFIRMATION_GATE") else {
        return;
    };
    if ENTERED.swap(true, Ordering::SeqCst) {
        return;
    }
    let entered = std::path::PathBuf::from(format!("{}.entered", prefix.to_string_lossy()));
    let release = std::path::PathBuf::from(format!("{}.release", prefix.to_string_lossy()));
    std::fs::write(&entered, b"entered\n").expect("test confirmation gate marker");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !release.exists() {
        assert!(
            Instant::now() < deadline,
            "test confirmation gate timed out"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_schema_preserves_adapter_evidence_and_snapshot_semantics() {
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let proposal = Pubkey::new_unique();
        let signature = Signature::new_unique();
        let build = |protocol, risk_type, details| {
            serde_json::to_value(CaseRecord::confirmed(CaseInput {
                protocol,
                program,
                config,
                subject: Pubkey::new_unique(),
                risk_type,
                proposal,
                proposal_id: 4,
                observed_slot: 101,
                action: "cancel",
                signature,
                proposal_eta_slot: 110,
                executed_after_ack: false,
                details,
            }))
            .unwrap()
        };
        let upgrade = build(
            "loader_v3",
            "program_upgrade",
            serde_json::json!({"buffer_hash":"ab"}),
        );
        let fee = build(
            "token_2022",
            "transfer_fee_change",
            serde_json::json!({"basis_points":9000}),
        );
        for record in [&upgrade, &fee] {
            assert_eq!(record["kind"], "guardian_case");
            assert_eq!(record["commitment"], "confirmed");
            assert_eq!(record["outcome"], "confirmed_effect_observed");
            assert_eq!(record["control"], "execution_prevention");
            assert_eq!(record["observed_slot"], 101);
            assert_eq!(record["slots_until_proposal_eta"], 9);
            assert_eq!(record["evidence"]["signature"], signature.to_string());
        }
        assert_eq!(upgrade["case_id"], fee["case_id"]);
        assert_eq!(upgrade["evidence"]["proposal_fields"]["buffer_hash"], "ab");
        assert_eq!(fee["evidence"]["proposal_fields"]["basis_points"], 9000);
    }

    #[test]
    fn executed_ack_is_observation_not_prevention() {
        let record = serde_json::to_value(CaseRecord::confirmed(CaseInput {
            protocol: "loader_v3",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            subject: Pubkey::new_unique(),
            risk_type: "program_upgrade",
            proposal: Pubkey::new_unique(),
            proposal_id: 1,
            observed_slot: 10,
            action: "ack",
            signature: Signature::new_unique(),
            proposal_eta_slot: 9,
            executed_after_ack: true,
            details: serde_json::json!({"proposal_status": 2}),
        }))
        .unwrap();
        assert_eq!(record["outcome"], "confirmed_ack_then_executed");
        assert_eq!(record["control"], "execution_observation");
    }

    #[test]
    fn pending_ack_is_authorization_not_prevention() {
        let record = serde_json::to_value(CaseRecord::confirmed(CaseInput {
            protocol: "defi_admin",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            subject: Pubkey::new_unique(),
            risk_type: "withdraw_cap_change",
            proposal: Pubkey::new_unique(),
            proposal_id: 1,
            observed_slot: 20,
            action: "ack",
            signature: Signature::new_unique(),
            proposal_eta_slot: 30,
            executed_after_ack: false,
            details: serde_json::json!({"operation_kind":3}),
        }))
        .unwrap();
        assert_eq!(record["control"], "execution_authorization");
    }
}
