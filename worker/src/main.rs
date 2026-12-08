mod action_replay;
mod cancel_replay;
mod config_guard;
mod evidence;
mod fee;
mod incident;
mod local_file;
mod operator_approval;
mod policy_lock;

use serde::Deserialize;
use serde_json::{json, Value};
use solana_account_decoder_client_types::UiAccountEncoding;
use solana_client::{
    rpc_client::RpcClient,
    rpc_config::{RpcAccountInfoConfig, RpcProgramAccountsConfig},
    rpc_filter::{Memcmp, RpcFilterType},
    rpc_request::RpcRequest,
    rpc_response::{Response, RpcBlockhash},
};
use solana_sdk::{
    account::Account,
    commitment_config::CommitmentConfig,
    hash::Hash,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
    transaction::Transaction,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::str::FromStr;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, RwLock,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONFIG_TAG: u8 = 0xC1;
const RELEASED_CONFIG_TAG: u8 = 0xC2;
const PROPOSAL_TAG: u8 = 0xD1;
const CONFIG_LEN: usize = 452;
const PROPOSAL_LEN: usize = 211;
const STATUS_PENDING: u8 = 0;
const STATUS_CANCELLED: u8 = 1;
const STATUS_EXECUTED: u8 = 2;
const IX_CANCEL: u8 = 2;
const IX_ACK: u8 = 4;
const IX_VETO_RECOVERY: u8 = 7;
const RESUBMIT_AFTER: Duration = Duration::from_secs(3);
const CANCEL_CONFIRMATION_WARN_AFTER: Duration = cancel_replay::WARN_AFTER;
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_SLOW_AFTER: Duration = Duration::from_secs(1);
const ALERT_REPEAT: Duration = Duration::from_secs(30);
const MIN_FEE_LAMPORTS: u64 = 5_000;
const FEE_RESERVE_LAMPORTS: u64 = 2_000_000;
const DEFAULT_FEED_STALE_SECS: u64 = 30;
const RENT_REFRESH: Duration = Duration::from_secs(3_600);
const FEED_RETRY_AFTER: Duration = Duration::from_millis(100);
const FEED_RETRY_FOR: Duration = Duration::from_secs(5);
const MAX_PENDING_FEED: usize = 1024;
const MAX_INPUT_EVENTS: usize = 1024;
const MAX_PRIORITY_INPUT_EVENTS: usize = 64;
const MAX_FEED_RETRIES_PER_TICK: usize = 4;
const SUBMISSION_CHECK_INTERVAL: Duration = Duration::from_millis(250);
const REPLAY_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const SUPERSEDED_ACK_RETENTION: Duration = Duration::from_secs(120);
const MAX_SUBMISSION_CHECKS_IN_FLIGHT: usize = 32;
const SUBMISSION_POLLER_RESTART_BACKOFF: Duration = Duration::from_secs(1);
const SUBMISSION_POLLER_RECOVERY_GRACE: Duration = Duration::from_secs(5);
const SUBMISSION_POLLER_RECOVERING: &str = "submission poller recovering after restart";
#[cfg(feature = "test-hooks")]
static UPGRADE_POLLER_TEST_EXIT_COUNT: AtomicUsize = AtomicUsize::new(0);
const SLOT_CONFIRMED: u64 = 2;
const SLOT_ROOTED: u64 = 3;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    rpc_url: String,
    timelock_program: String,
    config_account: String,
    guardian_keypair: String,
    #[serde(default)]
    alert_webhook_url: Option<String>,
    #[serde(default = "default_feed_stale_secs")]
    feed_stale_after_secs: u64,
    #[serde(default)]
    policy_revision: u64,
    approved_proposals: Vec<PolicyApproval>,
    #[serde(default)]
    fee_guard: Option<fee::FeeGuardFile>,
    #[serde(default)]
    fee_guards: Vec<fee::FeeGuardFile>,
    #[serde(default)]
    config_guards: Vec<config_guard::ConfigGuardFile>,
}

impl PolicyFile {
    fn configured_fee_guards(&self) -> Result<Vec<fee::FeeGuardFile>, String> {
        if self.fee_guard.is_some() && !self.fee_guards.is_empty() {
            return Err("use fee_guard or fee_guards, not both".into());
        }
        let guards = self
            .fee_guard
            .iter()
            .chain(self.fee_guards.iter())
            .cloned()
            .collect::<Vec<_>>();
        fee::validate_guard_files(&guards)?;
        Ok(guards)
    }
}

#[derive(PartialEq, Eq)]
struct PolicyIdentity {
    rpc_url: String,
    timelock_program: String,
    config_account: String,
    guardian_keypair: String,
    alert_webhook_url: Option<String>,
    feed_stale_after_secs: u64,
    fee_guards: Vec<fee::FeeIdentity>,
    config_guards: Vec<config_guard::Identity>,
}

impl From<&PolicyFile> for PolicyIdentity {
    fn from(file: &PolicyFile) -> Self {
        Self {
            rpc_url: file.rpc_url.clone(),
            timelock_program: file.timelock_program.clone(),
            config_account: file.config_account.clone(),
            guardian_keypair: file.guardian_keypair.clone(),
            alert_webhook_url: file.alert_webhook_url.clone(),
            feed_stale_after_secs: file.feed_stale_after_secs,
            fee_guards: file
                .fee_guard
                .iter()
                .chain(file.fee_guards.iter())
                .map(fee::FeeIdentity::from)
                .collect(),
            config_guards: file
                .config_guards
                .iter()
                .map(config_guard::Identity::from)
                .collect(),
        }
    }
}

fn parse_approvals(entries: &[PolicyApproval]) -> Result<HashMap<u64, Approval>, String> {
    let mut approved = HashMap::new();
    let mut approved_epochs = HashMap::new();
    for entry in entries {
        if entry.review_seconds > 86_400 || entry.expires_at_slot == 0 {
            return Err(format!(
                "invalid review or expiry for proposal {}",
                entry.id
            ));
        }
        let bytes = hex::decode(&entry.buffer_hash).map_err(|error| error.to_string())?;
        let hash: [u8; 32] = bytes.try_into().map_err(|_| "hash must be 32 bytes")?;
        if let Some(previous_id) = approved_epochs.insert(entry.expected_execution_epoch, entry.id)
        {
            return Err(format!(
                "proposals {} and {} approve the same execution epoch {}; remove the old approval before resubmitting",
                previous_id, entry.id, entry.expected_execution_epoch
            ));
        }
        if approved
            .insert(
                entry.id,
                Approval {
                    buffer_hash: hash,
                    expected_execution_epoch: entry.expected_execution_epoch,
                    expires_at_slot: entry.expires_at_slot,
                    review_seconds: entry.review_seconds,
                },
            )
            .is_some()
        {
            return Err(format!("duplicate approval for proposal {}", entry.id));
        }
    }
    Ok(approved)
}

fn default_feed_stale_secs() -> u64 {
    DEFAULT_FEED_STALE_SECS
}

fn priority_input_event(line: &str, config_hex: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return true; // malformed input must be surfaced, not silently discarded
    };
    match value["kind"].as_str() {
        Some("receiver_ready" | "receiver_down" | "ws_gap" | "feed_health") => true,
        Some("account") => {
            value["pubkey_hex"].as_str() == Some(config_hex)
                || value["data_hex"]
                    .as_str()
                    .is_some_and(|data| data.starts_with("e1") || data.starts_with("c7"))
        }
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyApproval {
    id: u64,
    buffer_hash: String,
    expected_execution_epoch: u64,
    expires_at_slot: u64,
    #[serde(default)]
    review_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Approval {
    buffer_hash: [u8; 32],
    expected_execution_epoch: u64,
    expires_at_slot: u64,
    review_seconds: u64,
}

fn upgrade_review_ready(
    seen: &mut HashMap<Pubkey, (Approval, Instant)>,
    proposal: Pubkey,
    approval: Approval,
    now: Instant,
) -> bool {
    if seen.len() > 4096 {
        seen.retain(|_, (_, started)| {
            now.saturating_duration_since(*started) < Duration::from_secs(86_400)
        });
        if seen.len() > 4096 {
            seen.clear(); // Restarting a review is safer than unbounded memory.
        }
    }
    let review = seen.entry(proposal).or_insert((approval, now));
    if review.0 != approval {
        *review = (approval, now);
    }
    now.saturating_duration_since(review.1) >= Duration::from_secs(approval.review_seconds)
}

/// Onchain proposal fields the worker needs (layout mirrors gf-timelock `Proposal`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProposalView {
    status: u8,
    id: u64,
    buffer: Pubkey,
    spill: Pubkey,
    eta_slot: u64,
    buffer_hash: [u8; 32],
    ack_hash: [u8; 32],
    ack_expiry_slot: u64,
    ack_epoch: u64,
    expected_execution_epoch: u64,
}

impl ProposalView {
    fn has_ack(&self, authority_epoch: u64) -> bool {
        self.ack_expiry_slot != 0
            && self.ack_hash == self.buffer_hash
            && self.ack_epoch == authority_epoch
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Ack,
    Cancel,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Action::Ack => "ack",
            Action::Cancel => "cancel",
        }
    }
    /// True once `p` (read at confirmed commitment) shows this action's effect.
    fn took_effect(self, p: &ProposalView, authority_epoch: u64) -> bool {
        match self {
            Action::Ack => {
                (p.status == STATUS_PENDING && p.has_ack(authority_epoch))
                    || (p.status == STATUS_EXECUTED
                        && p.ack_expiry_slot != 0
                        && p.ack_hash == p.buffer_hash)
            }
            Action::Cancel => p.status == STATUS_CANCELLED,
        }
    }
}

fn replayed_action_took_effect(action: Action, p: &ProposalView, authority_epoch: u64) -> bool {
    if action == Action::Ack && p.status == STATUS_CANCELLED {
        // Cancel is terminal but retains the previously written Ack fields.
        // The separately confirmed Ack signature proves this was our action.
        return p.ack_expiry_slot != 0 && p.ack_hash == p.buffer_hash;
    }
    action.took_effect(p, authority_epoch)
}

fn upgrade_case(
    program: Pubkey,
    config: Pubkey,
    subject: Pubkey,
    proposal: Pubkey,
    view: &ProposalView,
    observed_slot: u64,
    action: Action,
    signature: Signature,
) -> incident::CaseRecord {
    incident::CaseRecord::confirmed(incident::CaseInput {
        protocol: "loader_v3",
        program,
        config,
        subject,
        risk_type: "program_upgrade",
        proposal,
        proposal_id: view.id,
        observed_slot,
        action: action.name(),
        signature,
        proposal_eta_slot: view.eta_slot,
        executed_after_ack: action == Action::Ack && view.status == STATUS_EXECUTED,
        details: json!({
            "proposal_status": view.status,
            "buffer": view.buffer.to_string(),
            "buffer_hash": hex::encode(view.buffer_hash),
            "expected_execution_epoch": view.expected_execution_epoch,
            "ack_expiry_slot": view.ack_expiry_slot,
        }),
    })
}

struct Submitted {
    action: Action,
    signature: Signature,
    proposal_id: u64,
    subject: Pubkey,
    at: Instant,
    first_cancel_at: Option<Instant>,
    last_checked: Instant,
    uncertain: bool,
    check_error: Option<String>,
}

struct ReplayPending {
    record: action_replay::Record,
    last_checked: Instant,
    check_error: Option<String>,
}

/// An Ack can be superseded by an urgent Cancel before its status RPC returns.
/// Preserve the confirmed account view observed before Cancel, but emit an Ack
/// case only after the Ack's own signature is confirmed independently.
struct SupersededAck {
    key: Pubkey,
    proposal_id: u64,
    subject: Pubkey,
    at: Instant,
    last_checked: Instant,
    witnessed: Option<ProposalView>,
    witnessed_slot: Option<u64>,
    check_error: Option<String>,
}

fn superseded_ack_witness(
    ack: &SupersededAck,
    signature_slot: u64,
    observed_slot: u64,
    post_cancel: Option<ProposalView>,
    authority_epoch: u64,
) -> Option<(ProposalView, u64, &'static str)> {
    if observed_slot < signature_slot {
        return None;
    }
    ack.witnessed
        .as_ref()
        .zip(ack.witnessed_slot)
        .filter(|(view, slot)| view.id == ack.proposal_id && *slot >= signature_slot)
        .map(|(view, slot)| (view.clone(), slot, "confirmed_pre_cancel_snapshot"))
        .or_else(|| {
            post_cancel
                .filter(|view| view.id == ack.proposal_id && view.has_ack(authority_epoch))
                .map(|view| (view, observed_slot, "confirmed_post_cancel_snapshot"))
        })
}

fn record_submission(
    submitted: &mut HashMap<Pubkey, Submitted>,
    key: Pubkey,
    action: Action,
    proposal_id: u64,
    subject: Pubkey,
    signed_signature: Signature,
    result: Result<Signature, String>,
) -> Option<String> {
    let error = match result {
        Ok(returned) if returned == signed_signature => None,
        Ok(_) => Some("RPC returned a different transaction signature".into()),
        Err(error) => Some(error),
    };
    let at = Instant::now();
    let first_cancel_at = if action == Action::Cancel {
        submitted
            .get(&key)
            .filter(|previous| previous.action == Action::Cancel)
            .and_then(|previous| previous.first_cancel_at)
            .or(Some(at))
    } else {
        None
    };
    let check_error = submitted
        .get(&key)
        .and_then(|previous| previous.check_error.clone());
    submitted.insert(
        key,
        Submitted {
            action,
            signature: signed_signature,
            proposal_id,
            subject,
            at,
            first_cancel_at,
            last_checked: if error.is_some() {
                at - SUBMISSION_CHECK_INTERVAL
            } else {
                at
            },
            uncertain: error.is_some(),
            check_error,
        },
    );
    error
}

fn apply_failed_cancel_age(
    failed_cancel_since: &mut HashMap<Pubkey, Instant>,
    submitted: &mut HashMap<Pubkey, Submitted>,
    key: Pubkey,
    action: Action,
) {
    if action == Action::Cancel {
        let prior = failed_cancel_since.remove(&key);
        if let (Some(first), Some(submission)) = (prior, submitted.get_mut(&key)) {
            submission.first_cancel_at = Some(first);
        }
    }
}

fn retain_cancel_age_before_ack(
    failed_cancel_since: &mut HashMap<Pubkey, Instant>,
    submitted: &HashMap<Pubkey, Submitted>,
    key: Pubkey,
    action: Action,
) {
    if action == Action::Ack {
        if let Some(first) = submitted
            .get(&key)
            .filter(|prior| prior.action == Action::Cancel)
            .and_then(|prior| prior.first_cancel_at)
        {
            failed_cancel_since.entry(key).or_insert(first);
        }
    }
}

fn clear_failed_cancel_if_cancelled(
    failed_cancel_since: &mut HashMap<Pubkey, Instant>,
    key: &Pubkey,
    status: u8,
) -> bool {
    if status == STATUS_CANCELLED {
        return failed_cancel_since.remove(key).is_some();
    }
    false
}

struct SubmittedRecovery {
    nonce: u64,
    signature: Signature,
    at: Instant,
    first_at: Instant,
    prior_cooldown_until: u64,
}

#[derive(Clone, Copy)]
struct SubmissionCheck {
    key: Pubkey,
    signature: Signature,
    verify_transaction: bool,
}

enum SubmissionEvidence {
    Unconfirmed,
    Failed(String),
    Confirmed {
        signature_slot: u64,
        transaction_proven: bool,
        observed_slot: u64,
        proposal: Option<Account>,
        config: Option<Account>,
    },
}

struct SubmissionCheckResult {
    check: SubmissionCheck,
    evidence: Result<SubmissionEvidence, String>,
}

struct SubmissionPoller {
    rpc_url: String,
    config: Pubkey,
    request: SyncSender<SubmissionCheck>,
    result: Receiver<SubmissionCheckResult>,
    in_flight: HashSet<Pubkey>,
}

impl SubmissionPoller {
    fn start(rpc_url: String, config: Pubkey) -> Self {
        let (request, requests) =
            mpsc::sync_channel::<SubmissionCheck>(MAX_SUBMISSION_CHECKS_IN_FLIGHT);
        let (results, result) =
            mpsc::sync_channel::<SubmissionCheckResult>(MAX_SUBMISSION_CHECKS_IN_FLIGHT);
        let worker_rpc_url = rpc_url.clone();
        let trace_confirmation = std::env::var_os("GUARDIAN_TRACE_CONFIRM").is_some();
        thread::spawn(move || {
            let rpc = RpcClient::new_with_timeout_and_commitment(
                worker_rpc_url,
                RPC_TIMEOUT,
                CommitmentConfig::confirmed(),
            );
            while let Ok(check) = requests.recv() {
                #[cfg(feature = "test-hooks")]
                if std::env::var_os("GUARDIAN_TEST_UPGRADE_POLLER_EXIT_ONCE").is_some()
                    && UPGRADE_POLLER_TEST_EXIT_COUNT.fetch_add(1, Ordering::SeqCst) == 0
                {
                    eprintln!(
                        "guardian worker test: upgrade submission poller exited after request"
                    );
                    return;
                }
                let started = Instant::now();
                #[cfg(feature = "test-hooks")]
                crate::incident::pause_before_confirmation_once();
                if trace_confirmation {
                    println!(
                        "{}",
                        json!({"kind":"guardian_submission_check_timing", "stage":"rpc_started",
                            "proposal":check.key.to_string(), "signature":check.signature.to_string(),
                            "observed_unix_ns":unix_ns()})
                    );
                }
                let evidence = (|| -> Result<SubmissionEvidence, String> {
                    let status = (if check.verify_transaction {
                        rpc.get_signature_statuses_with_history(&[check.signature])
                    } else {
                        rpc.get_signature_statuses(&[check.signature])
                    })
                    .map_err(|error| error.to_string())?
                    .value
                    .into_iter()
                    .next()
                    .flatten()
                    .filter(|status| status.satisfies_commitment(CommitmentConfig::confirmed()));
                    match status {
                        None => Ok(SubmissionEvidence::Unconfirmed),
                        Some(status) if status.err.is_some() || status.status.is_err() => {
                            Ok(SubmissionEvidence::Failed(
                                status
                                    .status
                                    .err()
                                    .or(status.err)
                                    .expect("checked error")
                                    .to_string(),
                            ))
                        }
                        Some(status) => {
                            if check.verify_transaction {
                                let transaction: Option<Value> = rpc
                                    .send(
                                        RpcRequest::GetTransaction,
                                        json!([check.signature.to_string(), {
                                            "encoding":"json", "commitment":"confirmed",
                                            "maxSupportedTransactionVersion":0,
                                        }]),
                                    )
                                    .map_err(|error| error.to_string())?;
                                let Some(transaction) = transaction else {
                                    return Ok(SubmissionEvidence::Unconfirmed);
                                };
                                let expected_signature = check.signature.to_string();
                                if transaction["slot"].as_u64() != Some(status.slot)
                                    || !transaction["meta"].is_object()
                                    || transaction["meta"]["err"] != Value::Null
                                    || transaction["transaction"]["signatures"][0].as_str()
                                        != Some(expected_signature.as_str())
                                {
                                    return Err("superseded Ack transaction proof mismatch".into());
                                }
                            }
                            let snapshot = rpc
                                .get_multiple_accounts_with_commitment(
                                    &[check.key, config],
                                    CommitmentConfig::confirmed(),
                                )
                                .map_err(|error| error.to_string())?;
                            Ok(SubmissionEvidence::Confirmed {
                                signature_slot: status.slot,
                                transaction_proven: check.verify_transaction,
                                observed_slot: snapshot.context.slot,
                                proposal: snapshot.value.first().cloned().flatten(),
                                config: snapshot.value.get(1).cloned().flatten(),
                            })
                        }
                    }
                })();
                #[cfg(feature = "test-hooks")]
                if let Some(delay_ms) = std::env::var("GUARDIAN_TEST_UPGRADE_RESULT_DELAY_MS")
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| *value > 0 && *value <= 10_000)
                {
                    eprintln!(
                        "guardian worker test: upgrade result delay {delay_ms}ms signature={}",
                        check.signature
                    );
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                if trace_confirmation {
                    let outcome = match &evidence {
                        Ok(SubmissionEvidence::Unconfirmed) => "unconfirmed",
                        Ok(SubmissionEvidence::Failed(_)) => "failed",
                        Ok(SubmissionEvidence::Confirmed { .. }) => "confirmed_status",
                        Err(_) => "rpc_error",
                    };
                    println!(
                        "{}",
                        json!({"kind":"guardian_submission_check_timing", "stage":"rpc_finished",
                            "proposal":check.key.to_string(), "signature":check.signature.to_string(),
                            "outcome":outcome, "rpc_ms":started.elapsed().as_secs_f64()*1000.0,
                            "observed_unix_ns":unix_ns()})
                    );
                }
                if results
                    .send(SubmissionCheckResult { check, evidence })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            rpc_url,
            config,
            request,
            result,
            in_flight: HashSet::new(),
        }
    }

    fn restart(&mut self) {
        *self = Self::start(self.rpc_url.clone(), self.config);
    }

    fn request(&mut self, check: SubmissionCheck) -> Result<bool, String> {
        if self.in_flight.len() >= MAX_SUBMISSION_CHECKS_IN_FLIGHT
            || self.in_flight.contains(&check.key)
        {
            return Ok(false);
        }
        match self.request.try_send(check) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => return Ok(false),
            Err(TrySendError::Disconnected(_)) => {
                return Err("submission poller stopped".into());
            }
        }
        self.in_flight.insert(check.key);
        Ok(true)
    }

    fn poll(&mut self) -> Result<Option<SubmissionCheckResult>, String> {
        match self.result.try_recv() {
            Ok(result) => {
                self.in_flight.remove(&result.check.key);
                Ok(Some(result))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("submission poller stopped".into()),
        }
    }
}

fn restart_disconnected_submission_poller(
    poller: &mut SubmissionPoller,
    submitted: &mut HashMap<Pubkey, Submitted>,
    last_restart: &mut Option<Instant>,
    poller_error: &mut Option<String>,
) -> bool {
    if last_restart.is_some_and(|at| at.elapsed() < SUBMISSION_POLLER_RESTART_BACKOFF) {
        return false;
    }
    poller.restart();
    for submission in submitted.values_mut() {
        submission.check_error = Some(SUBMISSION_POLLER_RECOVERING.into());
        submission.last_checked = Instant::now() - SUBMISSION_CHECK_INTERVAL;
    }
    *last_restart = Some(Instant::now());
    *poller_error = Some(SUBMISSION_POLLER_RECOVERING.into());
    eprintln!("guardian worker submission poller restarted after disconnect");
    true
}

fn finish_submission_poller_recovery(
    last_restart: Option<Instant>,
    poller_error: &mut Option<String>,
) {
    if poller_error.as_deref() == Some(SUBMISSION_POLLER_RECOVERING)
        && last_restart.is_some_and(|at| at.elapsed() >= SUBMISSION_POLLER_RECOVERY_GRACE)
    {
        *poller_error = None;
    }
}

#[derive(Debug, Clone, Copy)]
struct RecoveryView {
    guardian: Pubkey,
    active: bool,
    nonce: u64,
    ready_slot: u64,
    cooldown_until: u64,
}

/// The receiver and worker clocks are comparable only when they run on the same host.
/// These values are evidence, not inputs to the policy decision.
#[derive(Clone)]
struct FeedStamp {
    callback_unix_ns: Option<String>,
    receiver_unix_ns: Option<String>,
    slot: Option<u64>,
    worker_unix_ns: String,
}

struct PendingFeed {
    stamp: FeedStamp,
    due: Instant,
    first_seen: Instant,
}

struct PendingRecoveryFeed {
    due: Instant,
    first_seen: Instant,
}

enum ScanWork {
    Inspect(Pubkey),
    TrackSubmission(Pubkey),
}

struct ScanResult {
    keys: Result<Vec<Pubkey>, String>,
    confirmed_slot: Option<u64>,
    processed_tip: Option<u64>,
    gap_epoch: Option<u64>,
    bounded_snapshot: bool,
    started_unix_ns: String,
    finished_unix_ns: String,
    elapsed: Duration,
}

struct PendingScanner {
    request: SyncSender<Option<(u64, bool, u64)>>,
    result: Receiver<ScanResult>,
    in_flight: bool,
    queue: VecDeque<ScanWork>,
    queued: HashSet<Pubkey>,
}

fn list_pending_proposals(
    rpc: &RpcClient,
    program: Pubkey,
    config: Pubkey,
    min_context_slot: Option<u64>,
) -> Result<Vec<Pubkey>, String> {
    let filters = vec![
        RpcFilterType::DataSize(PROPOSAL_LEN as u64),
        RpcFilterType::Memcmp(Memcmp::new_raw_bytes(0, vec![PROPOSAL_TAG])),
        RpcFilterType::Memcmp(Memcmp::new_raw_bytes(2, vec![STATUS_PENDING])),
        RpcFilterType::Memcmp(Memcmp::new_raw_bytes(3, config.to_bytes().to_vec())),
    ];
    let accounts = rpc
        .get_program_accounts_with_config(
            &program,
            RpcProgramAccountsConfig {
                filters: Some(filters),
                account_config: RpcAccountInfoConfig {
                    encoding: Some(UiAccountEncoding::Base64),
                    commitment: Some(CommitmentConfig::confirmed()),
                    min_context_slot,
                    ..RpcAccountInfoConfig::default()
                },
                ..RpcProgramAccountsConfig::default()
            },
        )
        .map_err(|error| format!("cannot enumerate proposals: {error}"))?;
    Ok(accounts
        .into_iter()
        .filter_map(|(key, account)| {
            decode_proposal(&account.data, &config)
                .ok()
                .flatten()
                .filter(|proposal| proposal.status == STATUS_PENDING)
                .map(|_| key)
        })
        .collect())
}

impl PendingScanner {
    fn start(rpc_url: String, program: Pubkey, config: Pubkey) -> Self {
        let (request, requests) = mpsc::sync_channel::<Option<(u64, bool, u64)>>(1);
        let (results, result) = mpsc::sync_channel::<ScanResult>(1);
        thread::spawn(move || {
            let rpc = RpcClient::new_with_timeout_and_commitment(
                rpc_url,
                RPC_TIMEOUT,
                CommitmentConfig::confirmed(),
            );
            while let Ok(gap_request) = requests.recv() {
                let started = Instant::now();
                let started_unix_ns = unix_ns();
                // Capture the processed tip once per gap, then wait for a
                // confirmed scan to catch up to it. Neither slot read may
                // suppress enumeration or delay an actionable old proposal.
                let processed_tip =
                    gap_request
                        .filter(|(_, needs_tip, _)| *needs_tip)
                        .and_then(|_| {
                            rpc.get_slot_with_commitment(CommitmentConfig::processed())
                                .ok()
                        });
                let confirmed_slot = gap_request.and_then(|_| {
                    rpc.get_slot_with_commitment(CommitmentConfig::confirmed())
                        .ok()
                });
                let bound =
                    gap_request.map(|(_, _, minimum)| minimum.max(processed_tip.unwrap_or(0)));
                let (keys, bounded_snapshot) = match bound {
                    Some(minimum) => match list_pending_proposals(&rpc, program, config, Some(minimum)) {
                        Ok(keys) => (Ok(keys), true),
                        Err(bounded_error) => (list_pending_proposals(&rpc, program, config, None)
                            .map_err(|fallback_error| format!("bounded scan: {bounded_error}; fallback scan: {fallback_error}")), false),
                    },
                    None => (list_pending_proposals(&rpc, program, config, None), false),
                };
                if results
                    .send(ScanResult {
                        keys,
                        confirmed_slot,
                        processed_tip,
                        gap_epoch: gap_request.map(|(epoch, _, _)| epoch),
                        bounded_snapshot,
                        started_unix_ns,
                        finished_unix_ns: unix_ns(),
                        elapsed: started.elapsed(),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            request,
            result,
            in_flight: false,
            queue: VecDeque::new(),
            queued: HashSet::new(),
        }
    }

    fn request(&mut self, gap_request: Option<(u64, bool, u64)>) -> Result<(), String> {
        if !self.in_flight {
            self.request
                .try_send(gap_request)
                .map_err(|error| format!("proposal scanner unavailable: {error}"))?;
            self.in_flight = true;
        }
        Ok(())
    }

    fn poll(&mut self) -> Result<Option<ScanResult>, String> {
        match self.result.try_recv() {
            Ok(result) => {
                self.in_flight = false;
                Ok(Some(result))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("proposal scanner stopped".into()),
        }
    }

    fn enqueue(&mut self, work: ScanWork) {
        let key = match work {
            ScanWork::Inspect(key) | ScanWork::TrackSubmission(key) => key,
        };
        if self.queued.insert(key) {
            self.queue.push_back(work);
        }
    }

    fn pop(&mut self) -> Option<ScanWork> {
        let work = self.queue.pop_front()?;
        let key = match work {
            ScanWork::Inspect(key) | ScanWork::TrackSubmission(key) => key,
        };
        self.queued.remove(&key);
        Some(work)
    }
}

fn wake_pending_on_confirmed_slot(
    pending_feed: &mut HashMap<Pubkey, PendingFeed>,
    slot: u64,
) -> usize {
    let now = Instant::now();
    let mut woken = 0;
    for pending in pending_feed.values_mut() {
        if pending
            .stamp
            .slot
            .is_some_and(|event_slot| slot >= event_slot)
            && pending.due > now
        {
            pending.due = now;
            woken += 1;
        }
    }
    woken
}

#[derive(Clone, PartialEq, Eq)]
struct HealthState {
    status: &'static str,
    reasons: Vec<String>,
}

struct HealthIssue {
    reason: &'static str,
    detail: String,
}

fn submission_health_issues(
    submitted: &HashMap<Pubkey, Submitted>,
    failed_cancel_since: &HashMap<Pubkey, Instant>,
    poller_error: Option<&str>,
) -> Vec<HealthIssue> {
    let mut issues = Vec::new();
    let check_errors = submitted
        .values()
        .filter(|submission| submission.check_error.is_some())
        .count();
    if check_errors > 0 {
        issues.push(HealthIssue::new(
            "confirmation_unavailable",
            format!("confirmation RPC failed for {check_errors} submitted transaction(s)"),
        ));
    }
    let overdue = submitted
        .values()
        .filter(|item| {
            item.action == Action::Cancel
                && item
                    .first_cancel_at
                    .is_some_and(|first| first.elapsed() >= CANCEL_CONFIRMATION_WARN_AFTER)
        })
        .count()
        + failed_cancel_since
            .values()
            .filter(|first| first.elapsed() >= CANCEL_CONFIRMATION_WARN_AFTER)
            .count();
    if overdue > 0 {
        issues.push(HealthIssue::new(
            "cancel_unconfirmed",
            format!(
                "{overdue} upgrade Cancel submission(s) without confirmed effect for at least {} seconds",
                CANCEL_CONFIRMATION_WARN_AFTER.as_secs()
            ),
        ));
    }
    if let Some(error) = poller_error {
        issues.push(HealthIssue::new("confirmation_unavailable", error));
    }
    issues
}

impl HealthIssue {
    fn new(reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

struct HealthReporter {
    last_state: Option<HealthState>,
    last_alert: Option<Instant>,
    last_ready_unix_ns: Option<String>,
    webhook: Option<SyncSender<Value>>,
}

/// Never forward raw transport errors: RPC and webhook URLs may contain API keys.
fn redact_urls(message: &str) -> String {
    let mut output = String::with_capacity(message.len());
    let mut remaining = message;
    while let Some((index, scheme_len)) = ["https://", "http://"]
        .iter()
        .filter_map(|scheme| remaining.find(scheme).map(|index| (index, scheme.len())))
        .min_by_key(|(index, _)| *index)
    {
        output.push_str(&remaining[..index]);
        let url = &remaining[index..];
        let end = url
            .char_indices()
            .skip(scheme_len)
            .find(|(_, ch)| ch.is_whitespace() || matches!(ch, ')' | '"' | '\'' | '>' | ','))
            .map_or(url.len(), |(index, _)| index);
        output.push_str("[redacted-url]");
        remaining = &url[end..];
    }
    output.push_str(remaining);
    output
}

impl HealthReporter {
    fn new(webhook_url: Option<String>) -> Self {
        let webhook = webhook_url.map(|url| {
            let (sender, receiver) = mpsc::sync_channel::<Value>(16);
            thread::spawn(move || {
                let client = match reqwest::blocking::Client::builder()
                    .timeout(RPC_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                {
                    Ok(client) => client,
                    Err(error) => {
                        eprintln!(
                            "guardian alert webhook client failed: {}",
                            redact_urls(&error.to_string())
                        );
                        return;
                    }
                };
                while let Ok(payload) = receiver.recv() {
                    match client.post(&url).json(&payload).send() {
                        Ok(response) if response.status().is_success() => {}
                        Ok(response) => eprintln!(
                            "guardian alert webhook returned status {}",
                            response.status()
                        ),
                        Err(error) => eprintln!(
                            "guardian alert webhook failed: {}",
                            redact_urls(&error.to_string())
                        ),
                    }
                }
            });
            sender
        });
        Self {
            last_state: None,
            last_alert: None,
            last_ready_unix_ns: None,
            webhook,
        }
    }

    fn publish(
        &mut self,
        status: &'static str,
        reason: &'static str,
        detail: &str,
        elapsed: Duration,
    ) {
        if status == "ready" {
            self.publish_issues(&[], detail, elapsed);
        } else {
            self.publish_issues(&[HealthIssue::new(reason, detail)], "", elapsed);
        }
    }

    fn notify(&self, payload: Value) {
        if let Some(sender) = &self.webhook {
            if let Err(error) = sender.try_send(payload) {
                eprintln!("guardian alert webhook queue failed: {error}");
            }
        }
    }

    fn publish_issues(&mut self, issues: &[HealthIssue], ready_detail: &str, elapsed: Duration) {
        let status = if issues.is_empty() {
            "ready"
        } else {
            "degraded"
        };
        let mut reasons: Vec<String> = issues.iter().map(|issue| issue.reason.to_owned()).collect();
        reasons.sort();
        reasons.dedup();
        let reason = issues.first().map_or("ok", |issue| issue.reason);
        let detail = if issues.is_empty() {
            redact_urls(ready_detail)
        } else {
            issues
                .iter()
                .map(|issue| redact_urls(&issue.detail))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        let state = HealthState {
            status,
            reasons: reasons.clone(),
        };
        let changed = self.last_state.as_ref() != Some(&state);
        let recovered = status == "ready"
            && self
                .last_state
                .as_ref()
                .is_some_and(|previous| previous.status == "degraded");
        let now = unix_ns();
        if status == "ready" {
            self.last_ready_unix_ns = Some(now.clone());
        }
        println!(
            "{}",
            json!({
                "kind": "guardian_health",
                "status": status,
                "reason": reason,
                "reasons": reasons,
                "detail": detail,
                "checked_unix_ns": now,
                "last_ready_unix_ns": self.last_ready_unix_ns,
                "check_ms": elapsed.as_secs_f64() * 1000.0,
            })
        );
        let repeat_due = self
            .last_alert
            .is_none_or(|previous| previous.elapsed() >= ALERT_REPEAT);
        if (status == "degraded" && (changed || repeat_due)) || recovered {
            let message = format!("Guardian Kit {status}: {reason}: {detail}");
            eprintln!("ALERT {message}");
            let payload = json!({
                "kind": "guardian_health_alert",
                "status": status,
                "reason": reason,
                "reasons": reasons,
                "detail": detail,
                "checked_unix_ns": now,
                "content": message,
                "text": message,
            });
            if let Some(sender) = &self.webhook {
                if let Err(error) = sender.try_send(payload) {
                    eprintln!("guardian alert webhook queue failed: {error}");
                }
            }
            self.last_alert = Some(Instant::now());
        }
        self.last_state = Some(state);
    }
}

fn unix_ns() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string()
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn non_regressing_slot(account_slot: u64, blockhash_slot: u64) -> Result<u64, String> {
    if blockhash_slot < account_slot {
        return Err(format!(
            "rpc_context_behind_snapshot: blockhash slot {blockhash_slot} is older than account slot {account_slot}"
        ));
    }
    Ok(blockhash_slot)
}

fn health_reason(error: &str) -> &'static str {
    match error.split_once(':').map(|(reason, _)| reason) {
        Some("rpc_unavailable") => "rpc_unavailable",
        Some("guardian_mismatch") => "guardian_mismatch",
        Some("fees_exhausted") => "fees_exhausted",
        Some("config_invalid") => "config_invalid",
        Some("recovery_veto_failed") => "recovery_veto_failed",
        Some("proposal_processing_failed") => "proposal_processing_failed",
        _ => "reconcile_failed",
    }
}

struct Worker {
    rpc: RpcClient,
    program: Pubkey,
    config: Pubkey,
    guardian: Keypair,
    approved: HashMap<u64, Approval>,
    review_started: HashMap<Pubkey, (Approval, Instant)>,
    submitted: HashMap<Pubkey, Submitted>,
    replay_actions: HashMap<Signature, ReplayPending>,
    action_replay_error: Option<String>,
    superseded_acks: HashMap<Signature, SupersededAck>,
    submission_history_error: Option<String>,
    failed_cancel_since: HashMap<Pubkey, Instant>,
    cancel_replay_error: Option<String>,
    _cancel_journal_lock: Option<std::fs::File>,
    recovery_submitted: Option<SubmittedRecovery>,
    upgrade_released: bool,
    observed_return: Option<(u64, u8, u64)>,
    health: HealthReporter,
    feed_connected: bool,
    log_wakeup_pending: bool,
    feed_session: Option<String>,
    receiver_session: Option<String>,
    feed_armed: bool,
    last_feed_event: Instant,
    max_feed_slot: u64,
    feed_stale_after: Duration,
    rent_exempt_minimum: Option<u64>,
    rent_exempt_fetched_at: Option<Instant>,
    policy_path: String,
    policy_raw: String,
    active_policy_raw: Arc<RwLock<String>>,
    policy_identity: PolicyIdentity,
    policy_revision: u64,
    operator_council: Option<operator_approval::Council>,
    operator_genesis: Option<Hash>,
    policy_reload_error: Option<String>,
    pending_feed: HashMap<Pubkey, PendingFeed>,
    pending_recovery_feed: Option<PendingRecoveryFeed>,
    trace_confirm: bool,
    trace_slots: bool,
    scanner: PendingScanner,
    submission_poller: SubmissionPoller,
    evidence_capture: Option<evidence::CaptureWorker>,
    evidence_attempts: HashMap<Pubkey, Instant>,
    submission_poller_error: Option<String>,
    last_submission_poller_restart: Option<Instant>,
    scan_error: Option<String>,
    feed_gap_recovery: Option<FeedGapRecovery>,
    next_feed_gap_epoch: u64,
    fee_guards: Vec<fee::FeeHandle>,
    config_guards: Vec<config_guard::Handle>,
}

struct FeedGapRecovery {
    epoch: u64,
    min_confirmed_slot: u64,
    tip_captured: bool,
    scan_verified: bool,
}

impl FeedGapRecovery {
    fn accepts_scan_epoch(&self, epoch: Option<u64>) -> bool {
        epoch == Some(self.epoch)
    }
}

fn gap_min_confirmed_slot(max_feed_slot: u64) -> u64 {
    // A receiver sequence counts account and slot messages, not elapsed slots.
    // Waiting sequence_gap slots can keep health degraded long after the bank
    // containing all missed changes has been reconciled.
    max_feed_slot.saturating_add(1)
}

fn accepts_receiver_ready(expected: Option<&str>, announced: Option<&str>) -> bool {
    matches!((expected, announced), (Some(expected), Some(announced)) if expected == announced)
}

fn key(bytes: &[u8]) -> Result<Pubkey, String> {
    Pubkey::try_from(bytes).map_err(|error| error.to_string())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn recovery_view(bytes: &[u8]) -> Result<RecoveryView, String> {
    if bytes.len() != CONFIG_LEN || bytes[0] != CONFIG_TAG {
        return Err("invalid timelock recovery config layout".into());
    }
    Ok(RecoveryView {
        guardian: key(&bytes[35..67])?,
        active: bytes[443] == 1,
        nonce: u64_at(bytes, 259),
        ready_slot: u64_at(bytes, 267),
        cooldown_until: u64_at(bytes, 444),
    })
}

/// Decodes a proposal of any status that belongs to `config`; None for anything else.
fn decode_proposal(bytes: &[u8], config: &Pubkey) -> Result<Option<ProposalView>, String> {
    if bytes.len() != PROPOSAL_LEN || bytes[0] != PROPOSAL_TAG {
        return Ok(None);
    }
    if key(&bytes[3..35])? != *config {
        return Ok(None);
    }
    Ok(Some(ProposalView {
        status: bytes[2],
        id: u64_at(bytes, 35),
        buffer: key(&bytes[43..75])?,
        spill: key(&bytes[75..107])?,
        eta_slot: u64_at(bytes, 107),
        buffer_hash: bytes[123..155].try_into().unwrap(),
        ack_hash: bytes[155..187].try_into().unwrap(),
        ack_expiry_slot: u64_at(bytes, 187),
        ack_epoch: u64_at(bytes, 195),
        expected_execution_epoch: u64_at(bytes, 203),
    }))
}

/// Approval binds the proposal id, bytes, execution epoch, and an absolute deadline.
fn decide(
    p: &ProposalView,
    approved: &HashMap<u64, Approval>,
    now_slot: u64,
    authority_epoch: u64,
    min_executable_id: u64,
    execution_epoch: u64,
) -> Option<Action> {
    if p.status != STATUS_PENDING {
        return None;
    }
    // A proposal cannot be ahead of the real config epoch. If separate RPC reads
    // see different confirmed snapshots, wait for the config to catch up instead
    // of irreversibly cancelling a legitimate new proposal.
    if p.expected_execution_epoch > execution_epoch {
        return None;
    }
    let allowed = approved.get(&p.id).is_some_and(|a| {
        a.buffer_hash == p.buffer_hash
            && a.expected_execution_epoch == p.expected_execution_epoch
            && now_slot.max(p.eta_slot) <= a.expires_at_slot
    });
    if p.id < min_executable_id || p.expected_execution_epoch < execution_epoch || !allowed {
        return Some(Action::Cancel);
    }
    if p.has_ack(authority_epoch) && now_slot <= p.ack_expiry_slot {
        return None;
    }
    Some(Action::Ack)
}

fn ack_window_open(now_slot: u64, eta_slot: u64) -> bool {
    now_slot.saturating_add(32) >= eta_slot
}

fn ack_instruction(
    program: &Pubkey,
    config: &Pubkey,
    guardian: &Pubkey,
    proposal_key: &Pubkey,
    p: &ProposalView,
    not_after_slot: u64,
) -> Instruction {
    let mut data = vec![IX_ACK];
    data.extend_from_slice(&p.id.to_le_bytes());
    data.extend_from_slice(&p.buffer_hash);
    data.extend_from_slice(&not_after_slot.to_le_bytes());
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new_readonly(*guardian, true),
            AccountMeta::new(*config, false),
            AccountMeta::new(*proposal_key, false),
        ],
        data,
    }
}

fn cancel_instruction(
    program: &Pubkey,
    config: &Pubkey,
    guardian: &Pubkey,
    proposal_key: &Pubkey,
    p: &ProposalView,
    target: &Pubkey,
) -> Instruction {
    let (authority, _) = Pubkey::find_program_address(&[b"authority", target.as_ref()], program);
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new_readonly(*guardian, true),
            AccountMeta::new_readonly(*config, false),
            AccountMeta::new(*proposal_key, false),
            AccountMeta::new(p.buffer, false),
            AccountMeta::new(p.spill, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(solana_sdk::bpf_loader_upgradeable::id(), false),
        ],
        data: vec![IX_CANCEL],
    }
}

fn veto_recovery_instruction(
    program: &Pubkey,
    config: &Pubkey,
    guardian: &Pubkey,
    nonce: u64,
) -> Instruction {
    let mut data = vec![IX_VETO_RECOVERY];
    data.extend_from_slice(&nonce.to_le_bytes());
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*config, false),
            AccountMeta::new_readonly(*guardian, true),
        ],
        data,
    }
}

impl Worker {
    fn observe_return_plan(&mut self, account: Option<&Account>) -> Result<(), String> {
        let Some(account) = account else {
            return Ok(());
        };
        if account.owner != self.program
            || account.data.len() != 107
            || account.data[0] != 0xE1
            || account.data[3..35] != self.config.to_bytes()
        {
            return Err("invalid upgrade authority return plan".into());
        }
        let nonce = u64::from_le_bytes(account.data[67..75].try_into().unwrap());
        let status = account.data[2];
        let ack_expiry = u64::from_le_bytes(account.data[83..91].try_into().unwrap());
        let state = (nonce, status, ack_expiry);
        if self.observed_return != Some(state) {
            self.observed_return = Some(state);
            let recipient = Pubkey::new_from_array(account.data[35..67].try_into().unwrap());
            let eta_slot = u64::from_le_bytes(account.data[75..83].try_into().unwrap());
            let message = format!(
                "Guardian Kit authority return status={status} nonce={nonce} recipient={recipient} eta_slot={eta_slot}"
            );
            let event = json!({"kind":"guardian_upgrade_return_request",
                "config":self.config.to_string(),
                "nonce":nonce,"status":status,
                "recipient":recipient.to_string(),
                "eta_slot":eta_slot,
                "ack_expiry_slot":ack_expiry,
                "observed_unix_ns":unix_ns(),
                "content":message,"text":message});
            self.health.notify(event.clone());
            println!("{}", event);
        }
        Ok(())
    }

    fn observe_released_upgrade(&mut self, account: &Account) -> bool {
        if account.owner != self.program
            || account.data.len() != CONFIG_LEN
            || account.data[0] != RELEASED_CONFIG_TAG
        {
            return false;
        }
        let Ok(target) = key(&account.data[67..99]) else {
            return false;
        };
        if Pubkey::find_program_address(&[b"config", target.as_ref()], &self.program).0
            != self.config
        {
            return false;
        }
        let finalized = self
            .rpc
            .get_account_with_commitment(&self.config, CommitmentConfig::finalized());
        let Ok(finalized) = finalized else {
            return false;
        };
        let Some(finalized) = finalized.value else {
            return false;
        };
        if finalized.owner != self.program
            || finalized.data.len() != CONFIG_LEN
            || finalized.data[0] != RELEASED_CONFIG_TAG
            || finalized.data != account.data
        {
            return false;
        }
        if !self.upgrade_released {
            self.upgrade_released = true;
            println!(
                "{}",
                json!({"kind":"guardian_upgrade_released", "config":self.config.to_string(),
                "target":target.to_string(), "observed_unix_ns":unix_ns()})
            );
        }
        true
    }

    fn upgrade_guard_id(&self) -> cancel_replay::GuardId {
        cancel_replay::GuardId {
            adapter: "upgrade",
            program: self.program,
            config: self.config,
            mint: None,
        }
    }

    fn record_cancel_resolution(&mut self, key: Pubkey) {
        if let Err(error) = cancel_replay::resolved(self.upgrade_guard_id(), key) {
            self.cancel_replay_error = Some(error);
        }
    }

    fn new(path: &str) -> Result<Self, String> {
        let raw = local_file::read_private(path)?;
        let file: PolicyFile = serde_json::from_str(&raw).map_err(|error| error.to_string())?;
        if file.feed_stale_after_secs == 0 {
            return Err("feed_stale_after_secs must be positive".into());
        }
        let health = HealthReporter::new(file.alert_webhook_url.clone());
        let approved = parse_approvals(&file.approved_proposals)?;
        let active_policy_raw = Arc::new(RwLock::new(raw.clone()));
        let fee_policies = file.configured_fee_guards()?;
        let operator_council = (!file.config_guards.is_empty())
            .then(operator_approval::Council::from_environment)
            .transpose()?;
        let operator_genesis = if operator_council.is_some() {
            Some(
                RpcClient::new(file.rpc_url.clone())
                    .get_genesis_hash()
                    .map_err(|error| format!("cannot verify operator approval cluster: {error}"))?,
            )
        } else {
            None
        };
        if let (Some(council), Some(genesis)) = (&operator_council, &operator_genesis) {
            config_guard::validate_guard_files(&file.config_guards, council, genesis)?;
        }
        let identity = PolicyIdentity::from(&file);
        let program =
            Pubkey::from_str(&file.timelock_program).map_err(|error| error.to_string())?;
        let config = Pubkey::from_str(&file.config_account).map_err(|error| error.to_string())?;
        let (replay, mut cancel_replay_error, cancel_journal_lock) =
            cancel_replay::load_from_environment()?;
        let action_replay = action_replay::load_from_environment()
            .unwrap_or_else(action_replay::ReplayState::unavailable);
        let mut action_replay_error = action_replay.error.clone();
        let upgrade_guard = cancel_replay::GuardId {
            adapter: "upgrade",
            program,
            config,
            mint: None,
        };
        let fee_guard_ids = fee_policies
            .iter()
            .map(|fee| {
                Ok(cancel_replay::GuardId {
                    adapter: "fee",
                    program: Pubkey::from_str(&fee.program).map_err(|error| error.to_string())?,
                    config: Pubkey::from_str(&fee.config_account)
                        .map_err(|error| error.to_string())?,
                    mint: Some(Pubkey::from_str(&fee.mint).map_err(|error| error.to_string())?),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut configured_guards = vec![upgrade_guard];
        configured_guards.extend(fee_guard_ids.iter().copied());
        configured_guards.extend(
            file.config_guards
                .iter()
                .map(|guard| {
                    Ok(cancel_replay::GuardId {
                        adapter: "defi_admin",
                        program: Pubkey::from_str(&guard.program).map_err(|e| e.to_string())?,
                        config: Pubkey::from_str(&guard.config_account)
                            .map_err(|e| e.to_string())?,
                        mint: None,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?,
        );
        let unmatched_actions = action_replay.unmatched_count(&configured_guards);
        if unmatched_actions > 0 {
            action_replay_error = Some(format!(
                "{unmatched_actions} unresolved action(s) belong to guards absent from current policy"
            ));
        }
        let unmatched = replay.unmatched_count(&configured_guards);
        if unmatched > 0 {
            let detail = format!("{unmatched} unresolved Cancel alarm(s) belong to guards absent from the current policy");
            cancel_replay_error = Some(match cancel_replay_error {
                Some(error) => format!("{error}; {detail}"),
                None => detail,
            });
        }
        let restored_cancels = replay.alarms(upgrade_guard);
        let mut scanner = PendingScanner::start(file.rpc_url.clone(), program, config);
        for key in restored_cancels.keys() {
            scanner.enqueue(ScanWork::Inspect(*key));
        }
        let submission_poller = SubmissionPoller::start(file.rpc_url.clone(), config);
        let evidence_capture = match evidence::CaptureWorker::start(file.rpc_url.clone()) {
            Ok(worker) => worker,
            Err(error) => {
                eprintln!(
                    "guardian evidence capture disabled: {}",
                    redact_urls(&error)
                );
                None
            }
        };
        let fee_guards = fee_policies
            .iter()
            .zip(fee_guard_ids)
            .map(|(fee, guard_id)| {
                fee::FeeHandle::start(
                    file.rpc_url.clone(),
                    path.to_owned(),
                    raw.clone(),
                    Arc::clone(&active_policy_raw),
                    fee.guardian_keypair
                        .as_deref()
                        .unwrap_or(&file.guardian_keypair),
                    fee,
                    replay.alarms(guard_id),
                    action_replay.for_guard(guard_id),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let config_guards = file
            .config_guards
            .iter()
            .map(|guard| {
                config_guard::Handle::start(
                    file.rpc_url.clone(),
                    path.to_owned(),
                    raw.clone(),
                    Arc::clone(&active_policy_raw),
                    guard
                        .guardian_keypair
                        .as_deref()
                        .unwrap_or(&file.guardian_keypair),
                    guard,
                    operator_council
                        .as_ref()
                        .expect("config guard requires operator council"),
                    operator_genesis.expect("config guard requires genesis hash"),
                    action_replay.for_guard(cancel_replay::GuardId {
                        adapter: "defi_admin",
                        program: Pubkey::from_str(&guard.program).map_err(|e| e.to_string())?,
                        config: Pubkey::from_str(&guard.config_account)
                            .map_err(|e| e.to_string())?,
                        mint: None,
                    }),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let feed_session = std::env::var("GUARDIAN_FEED_SESSION").ok();
        let feed_armed = feed_session.is_none();
        Ok(Self {
            rpc: RpcClient::new_with_timeout_and_commitment(
                file.rpc_url,
                RPC_TIMEOUT,
                CommitmentConfig::confirmed(),
            ),
            evidence_capture,
            evidence_attempts: HashMap::new(),
            program,
            config,
            guardian: local_file::read_keypair(&file.guardian_keypair)?,
            approved,
            review_started: HashMap::new(),
            submitted: HashMap::new(),
            replay_actions: action_replay
                .for_guard(upgrade_guard)
                .into_iter()
                .map(|record| {
                    (
                        record.signature,
                        ReplayPending {
                            record,
                            last_checked: Instant::now() - REPLAY_CHECK_INTERVAL,
                            check_error: None,
                        },
                    )
                })
                .collect(),
            action_replay_error,
            superseded_acks: HashMap::new(),
            submission_history_error: None,
            failed_cancel_since: restored_cancels,
            cancel_replay_error,
            _cancel_journal_lock: cancel_journal_lock,
            recovery_submitted: None,
            upgrade_released: false,
            observed_return: None,
            health,
            feed_connected: false,
            log_wakeup_pending: false,
            feed_session,
            receiver_session: None,
            feed_armed,
            last_feed_event: Instant::now(),
            max_feed_slot: 0,
            feed_stale_after: Duration::from_secs(file.feed_stale_after_secs),
            rent_exempt_minimum: None,
            rent_exempt_fetched_at: None,
            policy_path: path.to_owned(),
            policy_raw: raw,
            active_policy_raw,
            policy_identity: identity,
            policy_revision: file.policy_revision,
            operator_council,
            operator_genesis,
            policy_reload_error: None,
            pending_feed: HashMap::new(),
            pending_recovery_feed: None,
            trace_confirm: std::env::var_os("GUARDIAN_TRACE_CONFIRM").is_some(),
            trace_slots: std::env::var_os("GUARDIAN_TRACE_SLOTS").is_some(),
            scanner,
            submission_poller,
            submission_poller_error: None,
            last_submission_poller_restart: None,
            scan_error: None,
            feed_gap_recovery: None,
            next_feed_gap_epoch: 0,
            fee_guards,
            config_guards,
        })
    }

    fn enter_policy_emergency(&mut self, error: String) {
        let first = self.policy_reload_error.is_none();
        self.policy_reload_error = Some(error.clone());
        if let Ok(mut active) = self.active_policy_raw.write() {
            active.clear();
        }
        self.review_started.clear();
        for handle in &self.fee_guards {
            handle.request_scan();
        }
        for handle in &self.config_guards {
            handle.request_scan();
        }
        if first {
            eprintln!("guardian policy emergency denial: {}", redact_urls(&error));
        }
    }

    fn maybe_reload_policy(&mut self) {
        let raw = match local_file::read_private(&self.policy_path) {
            Ok(raw) => raw,
            Err(error) => {
                self.enter_policy_emergency(format!("cannot read policy: {error}"));
                return;
            }
        };
        if raw == self.policy_raw {
            if self.policy_reload_error.is_some() {
                // Recover all adapter snapshots before publishing the last
                // accepted policy again. An earlier failed update may have
                // touched only some adapters.
                let restore = (|| -> Result<(), String> {
                    let file: PolicyFile =
                        serde_json::from_str(&self.policy_raw).map_err(|e| e.to_string())?;
                    let fee_policies = file.configured_fee_guards()?;
                    let mut active = self
                        .active_policy_raw
                        .write()
                        .map_err(|_| "active policy lock is unavailable".to_string())?;
                    for (handle, policy) in self.fee_guards.iter().zip(&fee_policies) {
                        handle.update(policy, &self.policy_raw)?;
                    }
                    for (handle, policy) in self.config_guards.iter().zip(&file.config_guards) {
                        handle.update(policy, &self.policy_raw)?;
                    }
                    *active = self.policy_raw.clone();
                    Ok(())
                })();
                if let Err(error) = restore {
                    self.enter_policy_emergency(error);
                    return;
                }
                println!("guardian policy emergency denial cleared");
            }
            self.policy_reload_error = None;
            return;
        }
        let candidate =
            (|| -> Result<(u64, HashMap<u64, Approval>, Vec<fee::FeeGuardFile>, Vec<config_guard::ConfigGuardFile>), String> {
                let file: PolicyFile =
                    serde_json::from_str(&raw).map_err(|error| error.to_string())?;
                let fee_policies = file.configured_fee_guards()?;
                if let (Some(council), Some(genesis)) = (&self.operator_council, &self.operator_genesis) {
                    config_guard::validate_guard_files(&file.config_guards, council, genesis)?;
                } else if !file.config_guards.is_empty() {
                    return Err("operator council was not configured at worker startup".into());
                }
                if PolicyIdentity::from(&file) != self.policy_identity {
                    return Err("worker identity fields changed; restart required".into());
                }
                if file.policy_revision <= self.policy_revision {
                    return Err(format!(
                        "policy revision {} must exceed active revision {}",
                        file.policy_revision, self.policy_revision
                    ));
                }
                Ok((
                    file.policy_revision,
                    parse_approvals(&file.approved_proposals)?,
                    fee_policies,
                    file.config_guards,
                ))
            })();
        match candidate {
            Ok((revision, approved, fee_policy, config_policy)) => {
                // Publish a new policy only after every adapter accepted it.
                // Readers hold this shared lock through their approval snapshot,
                // so a partial update cannot authorize an Ack on one adapter.
                let active_policy_raw = Arc::clone(&self.active_policy_raw);
                let mut active = match active_policy_raw.write() {
                    Ok(active) => active,
                    Err(_) => {
                        self.enter_policy_emergency("active policy lock is unavailable".into());
                        return;
                    }
                };
                for (handle, policy) in self.fee_guards.iter().zip(&fee_policy) {
                    if let Err(error) = handle.update(policy, &raw) {
                        drop(active);
                        self.enter_policy_emergency(error);
                        return;
                    }
                }
                for (handle, policy) in self.config_guards.iter().zip(&config_policy) {
                    if let Err(error) = handle.update(policy, &raw) {
                        drop(active);
                        self.enter_policy_emergency(error);
                        return;
                    }
                }
                self.approved = approved;
                // A policy revision must never inherit an earlier approval's
                // review window, even when it reuses the same proposal ID.
                self.review_started.clear();
                self.policy_revision = revision;
                self.policy_raw = raw.clone();
                *active = raw;
                drop(active);
                let cleared_emergency = self.policy_reload_error.take().is_some();
                if cleared_emergency {
                    println!("guardian policy emergency denial cleared");
                }
                println!(
                    "policy loaded revision={revision} approved={}",
                    self.approved.len()
                );
                println!(
                    "{}",
                    json!({"kind":"guardian_policy", "revision":revision, "approved":self.approved.len(),
                        "fee_approvals":self.fee_guards.iter().map(|guard| json!({"mint":guard.mint(),
                            "approved":guard.approval_count()})).collect::<Vec<_>>(),
                        "config_approvals":self.config_guards.iter().map(|guard| json!({"state":guard.state(),
                            "approved":guard.approval_count()})).collect::<Vec<_>>(),
                        "observed_unix_ns":unix_ns()})
                );
            }
            Err(error) => {
                self.enter_policy_emergency(error);
            }
        }
    }

    fn config_state_from_account(
        &self,
        config_account: &Account,
    ) -> Result<(Pubkey, u64, u64, u64), String> {
        let config_data = &config_account.data;
        if config_account.owner != self.program
            || config_data.len() != CONFIG_LEN
            || config_data[0] != CONFIG_TAG
        {
            return Err("configured timelock account is invalid".into());
        }
        if key(&config_data[35..67])? != self.guardian.pubkey() {
            return Err("keypair is not the configured guardian".into());
        }
        Ok((
            key(&config_data[67..99])?,
            u64_at(config_data, 211),
            u64_at(config_data, 227),
            u64_at(config_data, 235),
        ))
    }

    fn inspect(&mut self, proposal_key: Pubkey, feed: Option<FeedStamp>) -> Result<(), String> {
        if self.upgrade_released {
            return Ok(());
        }
        let inspect_started = Instant::now();
        let inspect_unix_ns = unix_ns();
        // A prior submission's confirmed effect is checked by the dedicated
        // poller. Never stall this event path on its status RPC.
        let snapshot = self
            .rpc
            .get_multiple_accounts_with_commitment(
                &[proposal_key, self.config],
                CommitmentConfig::confirmed(),
            )
            .map_err(|error| error.to_string())?;
        let response_slot = snapshot.context.slot;
        if let Some(stamp) = feed.as_ref().filter(|_| self.trace_confirm) {
            println!(
                "{}",
                json!({
                    "kind":"guardian_confirm_trace", "stage":"account_read",
                    "proposal":proposal_key.to_string(), "event_slot":stamp.slot,
                    "response_slot":response_slot,
                    "proposal_present":snapshot.value.first().is_some_and(Option::is_some),
                    "read_finished_unix_ns":unix_ns(),
                    "read_ms":elapsed_ms(inspect_started),
                })
            );
        }
        let mut accounts = snapshot.value.into_iter();
        let current = accounts
            .next()
            .flatten()
            .ok_or_else(|| format!("proposal_not_confirmed: {proposal_key}"))?;
        let config_account = accounts
            .next()
            .flatten()
            .ok_or_else(|| format!("config_not_confirmed: {}", self.config))?;
        if self.observe_released_upgrade(&config_account) {
            return Ok(());
        }
        let rpc_read_ms = elapsed_ms(inspect_started);
        if current.owner != self.program {
            return Err("proposal owner is not the timelock".into());
        }
        let Some(p) = decode_proposal(&current.data, &self.config)? else {
            return Ok(());
        };
        let (target, authority_epoch, min_executable_id, execution_epoch) =
            self.config_state_from_account(&config_account)?;
        // Neither a terminal proposal nor a proposal ahead of the confirmed
        // config epoch needs a fresh blockhash. Keep terminal Cancel alarm
        // cleanup identical to the normal no-action path.
        if p.status != STATUS_PENDING || p.expected_execution_epoch > execution_epoch {
            self.review_started.remove(&proposal_key);
            if clear_failed_cancel_if_cancelled(
                &mut self.failed_cancel_since,
                &proposal_key,
                p.status,
            ) {
                self.record_cancel_resolution(proposal_key);
            }
            return Ok(());
        }
        if self
            .evidence_attempts
            .get(&proposal_key)
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(2))
        {
            if self.evidence_attempts.len() > 4096 {
                self.evidence_attempts
                    .retain(|_, last| last.elapsed() < Duration::from_secs(2));
            }
            if let Some(capture) = &self.evidence_capture {
                let request = evidence::CaptureRequest {
                    program: self.program,
                    subject: target,
                    proposal: proposal_key,
                    buffer: p.buffer,
                    expected_hash: p.buffer_hash,
                };
                match capture.try_capture(request) {
                    Ok(()) => {
                        self.evidence_attempts.insert(proposal_key, Instant::now());
                    }
                    Err(reason) => println!("{}", evidence::unavailable_event(request, &reason)),
                }
            }
        }
        // The blockhash response carries a confirmed context slot. Use that
        // same response for the deadline check and transaction signing, while
        // rejecting RPC backends whose context regresses behind the account read.
        let latest: Response<RpcBlockhash> = self
            .rpc
            .send(
                RpcRequest::GetLatestBlockhash,
                json!([CommitmentConfig::confirmed()]),
            )
            .map_err(|error| error.to_string())?;
        let now_slot = non_regressing_slot(response_slot, latest.context.slot)?;
        let blockhash = latest
            .value
            .blockhash
            .parse::<Hash>()
            .map_err(|error| format!("invalid blockhash from RPC: {error}"))?;
        // Invalid policy must never authorize an Ack. It also must not
        // irreversibly close every harmless, never-Acked proposal. Only an
        // Ack that is still live needs an emergency Cancel.
        if self.policy_reload_error.is_some()
            && !(p.has_ack(authority_epoch) && now_slot <= p.ack_expiry_slot)
        {
            self.review_started.remove(&proposal_key);
            return Ok(());
        }
        let empty_approvals = HashMap::new();
        let approvals = if self.policy_reload_error.is_some() {
            &empty_approvals
        } else {
            &self.approved
        };
        let Some(action) = decide(
            &p,
            approvals,
            now_slot,
            authority_epoch,
            min_executable_id,
            execution_epoch,
        ) else {
            if clear_failed_cancel_if_cancelled(
                &mut self.failed_cancel_since,
                &proposal_key,
                p.status,
            ) {
                self.record_cancel_resolution(proposal_key);
            }
            return Ok(());
        };
        if action == Action::Ack
            && self
                .replay_actions
                .values()
                .any(|pending| pending.record.proposal == proposal_key)
        {
            // A signed pre-restart action may still land. Let the replay
            // confirmation path settle it before authorizing another Ack.
            return Ok(());
        }
        if action == Action::Ack {
            let approval = *self.approved.get(&p.id).expect("Ack requires approval");
            let review_started = self
                .review_started
                .get(&proposal_key)
                .is_none_or(|(previous, _)| *previous != approval);
            if !upgrade_review_ready(
                &mut self.review_started,
                proposal_key,
                approval,
                Instant::now(),
            ) {
                if review_started && approval.review_seconds > 0 {
                    println!(
                        "{}",
                        json!({
                            "kind": "guardian_review_pending",
                            "protocol": "loader_v3",
                            "proposal": proposal_key.to_string(),
                            "proposal_id": p.id,
                            "review_seconds": approval.review_seconds,
                            "expires_at_slot": approval.expires_at_slot,
                            "observed_unix_ns": unix_ns(),
                        })
                    );
                }
                return Ok(());
            }
            // Review starts as soon as the proposal is approved, but the
            // on-chain Ack is withheld until the short pre-execution window.
            if !ack_window_open(now_slot, p.eta_slot) {
                return Ok(());
            }
        } else {
            self.review_started.remove(&proposal_key);
        }
        let decision_ms = elapsed_ms(inspect_started);
        if self
            .submitted
            .get(&proposal_key)
            .is_some_and(|sub| sub.action == action && sub.at.elapsed() < RESUBMIT_AFTER)
        {
            return Ok(());
        }
        let _ack_policy_lock = if action == Action::Ack {
            Some(policy_lock::try_lock_policy(std::path::Path::new(
                &self.policy_path,
            ))?)
        } else {
            None
        };
        if action == Action::Ack {
            let current_policy = local_file::read_private(&self.policy_path)
                .map_err(|error| format!("cannot re-read policy before Ack: {error}"))?;
            if current_policy != self.policy_raw {
                return Err("policy changed before Ack submission; deferring".into());
            }
        }
        let instruction = match action {
            Action::Ack => ack_instruction(
                &self.program,
                &self.config,
                &self.guardian.pubkey(),
                &proposal_key,
                &p,
                self.approved
                    .get(&p.id)
                    .expect("Ack requires approval")
                    .expires_at_slot,
            ),
            Action::Cancel => cancel_instruction(
                &self.program,
                &self.config,
                &self.guardian.pubkey(),
                &proposal_key,
                &p,
                &target,
            ),
        };
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&self.guardian.pubkey()),
            &[&self.guardian],
            blockhash,
        );
        let signed_ms = elapsed_ms(inspect_started);
        let signature = transaction.signatures[0];
        let action_record = action_replay::Record {
            guard: self.upgrade_guard_id(),
            proposal: proposal_key,
            proposal_id: p.id,
            subject: target,
            action: match action {
                Action::Ack => action_replay::ActionKind::Ack,
                Action::Cancel => action_replay::ActionKind::Cancel,
            },
            signature,
            last_valid_block_height: None,
        };
        let action_intent_started = Instant::now();
        let action_intent_result = action_replay::intent(&action_record);
        let action_intent_ms = elapsed_ms(action_intent_started);
        if let Err(error) = action_intent_result {
            self.action_replay_error = Some(error.clone());
            if action == Action::Ack {
                return Err(format!("cannot journal Ack before submission: {error}"));
            }
        }
        let intent_started = Instant::now();
        let cancel_record_error = if action == Action::Cancel {
            cancel_replay::intent(self.upgrade_guard_id(), proposal_key).err()
        } else {
            None
        };
        let intent_ms = (action == Action::Cancel).then(|| elapsed_ms(intent_started));
        if let Some(error) = &cancel_record_error {
            self.cancel_replay_error = Some(error.clone());
        }
        #[cfg(feature = "test-hooks")]
        if action == Action::Ack
            && std::env::var("GUARDIAN_TEST_UPGRADE_ACK_HOLD_ID")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                == Some(p.id)
        {
            let hold_ms = std::env::var("GUARDIAN_TEST_UPGRADE_ACK_HOLD_MS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                .min(2_000);
            println!(
                "{}",
                json!({"kind":"guardian_test_ack_policy_lock_held",
                    "protocol":"loader_v3", "proposal_id":p.id, "hold_ms":hold_ms})
            );
            std::thread::sleep(Duration::from_millis(hold_ms));
        }
        let send_started = Instant::now();
        let send_result = self
            .rpc
            .send_transaction(&transaction)
            .map_err(|error| error.to_string());
        let send_rpc_ms = elapsed_ms(send_started);
        retain_cancel_age_before_ack(
            &mut self.failed_cancel_since,
            &self.submitted,
            proposal_key,
            action,
        );
        if action == Action::Cancel {
            if let Some(previous) = self
                .submitted
                .get(&proposal_key)
                .filter(|previous| previous.action == Action::Ack)
            {
                let witnessed = p.has_ack(authority_epoch).then(|| p.clone());
                self.superseded_acks.insert(
                    previous.signature,
                    SupersededAck {
                        key: proposal_key,
                        proposal_id: previous.proposal_id,
                        subject: previous.subject,
                        at: previous.at,
                        last_checked: previous.last_checked,
                        witnessed_slot: witnessed.as_ref().map(|_| response_slot),
                        witnessed,
                        check_error: previous.check_error.clone(),
                    },
                );
            }
        }
        if let Some(previous) = self.submitted.get(&proposal_key) {
            if previous.signature != signature
                && !(previous.action == Action::Ack && action == Action::Cancel)
            {
                let record = action_replay::Record {
                    guard: self.upgrade_guard_id(),
                    proposal: proposal_key,
                    proposal_id: previous.proposal_id,
                    subject: previous.subject,
                    action: match previous.action {
                        Action::Ack => action_replay::ActionKind::Ack,
                        Action::Cancel => action_replay::ActionKind::Cancel,
                    },
                    signature: previous.signature,
                    last_valid_block_height: None,
                };
                self.replay_actions.insert(
                    previous.signature,
                    ReplayPending {
                        record,
                        last_checked: previous.last_checked,
                        check_error: previous.check_error.clone(),
                    },
                );
            }
        }
        let send_error = record_submission(
            &mut self.submitted,
            proposal_key,
            action,
            p.id,
            target,
            signature,
            send_result,
        );
        apply_failed_cancel_age(
            &mut self.failed_cancel_since,
            &mut self.submitted,
            proposal_key,
            action,
        );
        let send_response_unix_ns = unix_ns();
        let submitted_ms = elapsed_ms(inspect_started);
        if let Some(error) = &send_error {
            let detail = format!(
                "{} send response uncertain proposal={proposal_key} tx={signature}: {error}",
                action.name()
            );
            eprintln!("{}", redact_urls(&detail));
            self.health
                .publish("degraded", "submission_uncertain", &detail, Duration::ZERO);
        } else {
            println!(
                "{} submitted proposal={proposal_key} id={} tx={signature} hash={}",
                action.name(),
                p.id,
                hex::encode(p.buffer_hash)
            );
        }
        println!(
            "{}",
            json!({
                "kind": "guardian_timing",
                "stage": if send_error.is_some() { "submission_uncertain" } else { "submitted" },
                "proposal": proposal_key.to_string(),
                "proposal_id": p.id,
                "action": action.name(),
                "signature": signature.to_string(),
                "origin": if feed.is_some() { "feed" } else { "reconcile" },
                "feed_event_slot": feed.as_ref().and_then(|stamp| stamp.slot),
                "callback_unix_ns": feed.as_ref().and_then(|stamp| stamp.callback_unix_ns.as_deref()),
                "receiver_unix_ns": feed.as_ref().and_then(|stamp| stamp.receiver_unix_ns.as_deref()),
                "worker_unix_ns": feed.as_ref().map(|stamp| stamp.worker_unix_ns.as_str()),
                "inspect_unix_ns": inspect_unix_ns,
                "submitted_unix_ns": if send_error.is_some() { None } else { Some(send_response_unix_ns.as_str()) },
                "send_response_unix_ns": send_response_unix_ns,
                "rpc_read_ms": rpc_read_ms,
                "decision_ms_from_inspect": decision_ms,
                "signed_ms_from_inspect": signed_ms,
                "intent_ms": intent_ms,
                "action_intent_ms": action_intent_ms,
                "send_rpc_ms": send_rpc_ms,
                "submitted_ms_from_inspect": submitted_ms,
            })
        );
        Ok(())
    }

    fn check_health(&mut self, config: &Account) -> Result<u64, String> {
        if config.owner != self.program
            || config.data.len() != CONFIG_LEN
            || config.data[0] != CONFIG_TAG
        {
            return Err("config_invalid: timelock config owner or layout is invalid".into());
        }
        let target = key(&config.data[67..99])?;
        let expected = Pubkey::find_program_address(&[b"config", target.as_ref()], &self.program).0;
        if expected != self.config {
            return Err("config_invalid: timelock config PDA does not match policy".into());
        }
        if key(&config.data[35..67])? != self.guardian.pubkey() {
            return Err("guardian_mismatch: guardian key does not match timelock config".into());
        }
        let balance = self
            .rpc
            .get_balance(&self.guardian.pubkey())
            .map_err(|error| format!("rpc_unavailable: cannot read guardian balance: {error}"))?;
        if self
            .rent_exempt_fetched_at
            .is_none_or(|at| at.elapsed() >= RENT_REFRESH)
        {
            self.rent_exempt_minimum = Some(
                self.rpc
                    .get_minimum_balance_for_rent_exemption(0)
                    .map_err(|error| {
                        format!("rpc_unavailable: cannot read fee payer rent minimum: {error}")
                    })?,
            );
            self.rent_exempt_fetched_at = Some(Instant::now());
        }
        let rent_minimum = self.rent_exempt_minimum.unwrap_or_default();
        let spendable = balance.saturating_sub(rent_minimum);
        if spendable < MIN_FEE_LAMPORTS {
            return Err(format!(
                "fees_exhausted: guardian balance {balance}, rent minimum {rent_minimum}; less than {MIN_FEE_LAMPORTS} spendable lamports"
            ));
        }
        if spendable < FEE_RESERVE_LAMPORTS {
            eprintln!("guardian worker: low spendable fee balance: {spendable} lamports");
        }
        Ok(spendable)
    }

    /// A live guardian never needs the lost-guardian recovery path. Submit a veto without
    /// waiting for confirmation, so proposal Ack/Cancel can continue in the same loop.
    fn veto_pending_recovery(&mut self, origin: &'static str) -> Result<(), String> {
        let account = self
            .rpc
            .get_account(&self.config)
            .map_err(|error| format!("rpc_unavailable: cannot read recovery config: {error}"))?;
        self.veto_pending_recovery_with_account(&account, origin)
    }

    fn veto_pending_recovery_with_account(
        &mut self,
        account: &Account,
        origin: &'static str,
    ) -> Result<(), String> {
        if account.owner != self.program {
            return Err("invalid timelock config owner during recovery check".into());
        }
        let view = recovery_view(&account.data)?;
        if !view.active {
            if let Some(submitted) = self.recovery_submitted.take() {
                if view.guardian == self.guardian.pubkey()
                    && view.cooldown_until > submitted.prior_cooldown_until
                {
                    println!(
                        "recovery veto confirmed nonce={} submitted_tx={}",
                        submitted.nonce, submitted.signature
                    );
                } else {
                    eprintln!(
                        "guardian worker recovery nonce={} no longer pending; veto tx={} effect not observed",
                        submitted.nonce, submitted.signature
                    );
                }
            }
            if view.guardian != self.guardian.pubkey() {
                return Err(
                    "CRITICAL guardian changed; recovery finalized or role rotation occurred; worker is no longer authorized"
                        .into(),
                );
            }
            return Ok(());
        }
        if view.guardian != self.guardian.pubkey() {
            return Err(
                "CRITICAL guardian changed; worker is no longer authorized to veto recovery".into(),
            );
        }
        let nonce = view.nonce;
        let ready = view.ready_slot;
        let first_at = self
            .recovery_submitted
            .as_ref()
            .filter(|submitted| submitted.nonce == nonce)
            .map_or_else(Instant::now, |submitted| submitted.first_at);
        if let Some(submitted) = &self.recovery_submitted {
            if submitted.nonce == nonce {
                // The confirmed config snapshot above is the effect oracle. A
                // signature-status query here could block the main event loop
                // for the full RPC timeout while new Ack/Cancel work arrives.
                // If the config remains active after the retry window, resend
                // the idempotent veto; a stale or false status cannot suppress
                // the safety action indefinitely.
                if submitted.at.elapsed() < RESUBMIT_AFTER {
                    return Ok(());
                }
                eprintln!(
                    "guardian worker recovery veto effect not observed nonce={nonce} tx={}; retrying",
                    submitted.signature
                );
            }
        }
        if self
            .recovery_submitted
            .as_ref()
            .is_some_and(|submitted| submitted.nonce != nonce)
        {
            self.recovery_submitted = None;
        }
        let now = self
            .rpc
            .get_slot_with_commitment(CommitmentConfig::processed())
            .map_err(|error| format!("rpc_unavailable: cannot read recovery slot: {error}"))?;
        if now >= ready {
            return Err(format!(
                "CRITICAL recovery nonce={nonce} reached ready slot before guardian veto"
            ));
        }
        if ready - now <= 10 {
            eprintln!("guardian worker recovery nonce={nonce} has <=10 slots to veto");
        }
        let instruction =
            veto_recovery_instruction(&self.program, &self.config, &self.guardian.pubkey(), nonce);
        let blockhash = self
            .rpc
            .get_latest_blockhash_with_commitment(CommitmentConfig::confirmed())
            .map_err(|error| format!("rpc_unavailable: cannot read recovery blockhash: {error}"))?
            .0;
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&self.guardian.pubkey()),
            &[&self.guardian],
            blockhash,
        );
        let signature = self
            .rpc
            .send_transaction(&tx)
            .map_err(|error| error.to_string())?;
        self.recovery_submitted = Some(SubmittedRecovery {
            nonce,
            signature,
            at: Instant::now(),
            first_at,
            prior_cooldown_until: view.cooldown_until,
        });
        println!("recovery veto submitted nonce={nonce} tx={signature}");
        println!(
            "{}",
            json!({
                "kind":"guardian_recovery_timing", "stage":"submitted",
                "nonce":nonce, "origin":origin, "signature":signature.to_string(),
                "submitted_unix_ns":unix_ns(),
            })
        );
        Ok(())
    }

    fn reconcile_inner(&mut self) -> (Option<u64>, Vec<HealthIssue>) {
        let started = Instant::now();
        let mut issues = Vec::new();
        let return_key =
            Pubkey::find_program_address(&[b"return", self.config.as_ref()], &self.program).0;
        let snapshot = self.rpc.get_multiple_accounts_with_commitment(
            &[self.config, return_key],
            CommitmentConfig::confirmed(),
        );
        let (config, return_account) = match snapshot {
            Ok(snapshot) => {
                let mut accounts = snapshot.value.into_iter();
                (
                    accounts
                        .next()
                        .flatten()
                        .ok_or_else(|| "rpc_unavailable: timelock config missing".to_owned()),
                    accounts.next().flatten(),
                )
            }
            Err(error) => (
                Err(format!(
                    "rpc_unavailable: cannot read timelock config: {error}"
                )),
                None,
            ),
        };
        if config.is_ok() {
            if let Err(error) = self.observe_return_plan(return_account.as_ref()) {
                issues.push(HealthIssue::new("return_plan_invalid", error));
            }
        }
        if let Ok(account) = &config {
            if self.observe_released_upgrade(account) {
                return (None, Vec::new());
            }
            if account.owner == self.program
                && account.data.len() == CONFIG_LEN
                && account.data[0] == RELEASED_CONFIG_TAG
            {
                return (
                    None,
                    vec![HealthIssue::new(
                        "release_finalizing",
                        "authority return is confirmed but not finalized; retrying before retiring worker",
                    )],
                );
            }
        }
        if self.upgrade_released {
            return (None, Vec::new());
        }
        // Recovery veto gets the first RPC opportunity. A failing balance/preflight
        // read must not prevent a valid guardian from submitting a veto.
        let recovery = match &config {
            Ok(account) => self.veto_pending_recovery_with_account(account, "reconcile"),
            Err(error) => Err(error.clone()),
        };
        if let Err(error) = recovery {
            eprintln!("guardian worker recovery: {}", redact_urls(&error));
            let reason = if error.contains("reached ready slot") {
                "recovery_window_expired"
            } else if error.contains("guardian changed") {
                "guardian_mismatch"
            } else if health_reason(&error) == "rpc_unavailable" {
                "rpc_unavailable"
            } else {
                "recovery_veto_failed"
            };
            issues.push(HealthIssue::new(reason, error));
        }
        if let (Ok(account), Some(submitted)) = (&config, &self.recovery_submitted) {
            if submitted.first_at.elapsed() >= RESUBMIT_AFTER
                && recovery_view(&account.data)
                    .is_ok_and(|view| view.active && view.nonce == submitted.nonce)
            {
                issues.push(HealthIssue::new(
                    "recovery_veto_unconfirmed",
                    format!(
                        "recovery nonce={} still active after veto tx={}",
                        submitted.nonce, submitted.signature
                    ),
                ));
            }
        }
        let recovery_ms = elapsed_ms(started);
        let health = match &config {
            Ok(account) => self.check_health(account),
            Err(error) => Err(error.clone()),
        };
        let fee_balance = match health {
            Ok(balance) => Some(balance),
            Err(error) => {
                issues.push(HealthIssue::new(health_reason(&error), error));
                None
            }
        };
        let health_ms = elapsed_ms(started) - recovery_ms;
        // An invalid guardian/config cannot authorize a transaction. For an
        // isolated RPC read failure, still try the proposal path once.
        let may_process = !issues.iter().any(|issue| {
            matches!(
                issue.reason,
                "guardian_mismatch" | "config_invalid" | "fees_exhausted"
            )
        });
        if may_process {
            if let Err(error) = self.scanner.request(
                self.feed_gap_recovery
                    .as_ref()
                    .map(|gap| (gap.epoch, !gap.tip_captured, gap.min_confirmed_slot)),
            ) {
                issues.push(HealthIssue::new("rpc_unavailable", error));
            }
        }
        if let Some(error) = &self.scan_error {
            issues.push(HealthIssue::new("rpc_unavailable", error.clone()));
        }
        if self.trace_confirm {
            println!(
                "{}",
                json!({
                    "kind":"guardian_reconcile_timing",
                    "recovery_ms":recovery_ms,
                    "health_ms":health_ms,
                    "inline_total_ms":elapsed_ms(started),
                })
            );
        }
        (fee_balance, issues)
    }

    fn reconcile(&mut self) -> Result<(), String> {
        for key in self.failed_cancel_since.keys() {
            self.scanner.enqueue(ScanWork::Inspect(*key));
        }
        let started = Instant::now();
        let (balance, mut issues) = self.reconcile_inner();
        let elapsed = started.elapsed();
        if self.feed_gap_recovery.as_ref().is_some_and(|gap| {
            gap.scan_verified
                && self.scanner.queue.is_empty()
                && self.pending_feed.is_empty()
                && self.submitted.is_empty()
                && self.replay_actions.is_empty()
                && self.scan_error.is_none()
                && self
                    .fee_guards
                    .iter()
                    .all(fee::FeeHandle::gap_recovery_complete)
        }) {
            let completed_epoch = self.feed_gap_recovery.take().map(|gap| gap.epoch);
            println!(
                "{}",
                json!({"kind":"guardian_feed_recovery", "stage":"complete", "gap_epoch":completed_epoch, "observed_unix_ns":unix_ns()})
            );
        }
        if let Some(gap) = &self.feed_gap_recovery {
            issues.push(HealthIssue::new(
                "feed_gap_reconciling",
                format!(
                    "waiting for confirmed proposal scan at slot {} and outstanding actions",
                    gap.min_confirmed_slot
                ),
            ));
        }
        if let Some(error) = &self.policy_reload_error {
            issues.push(HealthIssue::new("policy_reload_failed", error.clone()));
        }
        if let Some(error) = &self.cancel_replay_error {
            issues.push(HealthIssue::new("cancel_replay_incomplete", error.clone()));
        }
        if let Some(error) = &self.action_replay_error {
            issues.push(HealthIssue::new("action_replay_incomplete", error.clone()));
        }
        if !self.replay_actions.is_empty() {
            issues.push(HealthIssue::new(
                "action_replay_pending",
                format!(
                    "checking {} signed action(s) from before restart",
                    self.replay_actions.len()
                ),
            ));
        }
        let uncertain_submissions = self
            .submitted
            .values()
            .filter(|submission| submission.uncertain)
            .count();
        if uncertain_submissions > 0 {
            issues.push(HealthIssue::new(
                "submission_uncertain",
                format!(
                    "checking {uncertain_submissions} signed transaction(s) after RPC send errors"
                ),
            ));
        }
        issues.extend(submission_health_issues(
            &self.submitted,
            &self.failed_cancel_since,
            self.submission_poller_error.as_deref(),
        ));
        let superseded_check_errors = self
            .superseded_acks
            .values()
            .filter(|ack| ack.check_error.is_some())
            .count();
        if superseded_check_errors > 0 {
            issues.push(HealthIssue::new(
                "confirmation_unavailable",
                format!("{superseded_check_errors} superseded Ack confirmation check(s) failed"),
            ));
        }
        if let Some(error) = &self.submission_history_error {
            issues.push(HealthIssue::new(
                "confirmation_history_incomplete",
                error.clone(),
            ));
        }
        for fee_guard in &self.fee_guards {
            if let Some(error) = fee_guard.health_issue() {
                issues.push(HealthIssue::new(
                    "fee_guard_degraded",
                    format!("mint {}: {error}", fee_guard.mint()),
                ));
            }
        }
        for config_guard in &self.config_guards {
            if let Some(error) = config_guard.health_issue() {
                issues.push(HealthIssue::new(
                    "config_guard_degraded",
                    format!("state {}: {error}", config_guard.state()),
                ));
            }
        }
        if let Some(balance) = balance {
            if balance < FEE_RESERVE_LAMPORTS {
                issues.push(HealthIssue::new(
                    "fees_low",
                    format!("spendable guardian fee reserve is low: {balance} lamports"),
                ));
            }
        }
        if !self.feed_connected {
            issues.push(HealthIssue::new(
                "feed_disconnected",
                "Geyser input ended; RPC reconciliation is still running",
            ));
        } else if self.last_feed_event.elapsed() >= self.feed_stale_after {
            issues.push(HealthIssue::new(
                "feed_stale",
                "No Geyser slot/account event within the configured interval; RPC reconciliation is still running",
            ));
        }
        if elapsed >= RPC_SLOW_AFTER {
            issues.push(HealthIssue::new(
                "reconcile_slow",
                "The full reconciliation took at least one second",
            ));
        }
        let error = issues
            .iter()
            .find(|issue| {
                !matches!(
                    issue.reason,
                    "fees_low"
                        | "feed_disconnected"
                        | "feed_stale"
                        | "reconcile_slow"
                        | "feed_gap_reconciling"
                )
            })
            .map(|issue| issue.detail.clone());
        self.health
            .publish_issues(&issues, "RPC reconciliation succeeded", elapsed);
        error.map_or(Ok(()), Err)
    }

    fn poll_scan_result(&mut self) {
        let result = match self.scanner.poll() {
            Ok(Some(result)) => result,
            Ok(None) => return,
            Err(error) => {
                self.scan_error = Some(error.clone());
                self.health
                    .publish("degraded", "rpc_unavailable", &error, Duration::ZERO);
                return;
            }
        };
        let key_count = result.keys.as_ref().map_or(0, Vec::len);
        println!(
            "{}",
            json!({
                "kind":"guardian_scan_timing",
                "started_unix_ns":result.started_unix_ns,
                "finished_unix_ns":result.finished_unix_ns,
                "scan_ms":result.elapsed.as_secs_f64() * 1000.0,
                "confirmed_slot":result.confirmed_slot,
                "processed_tip":result.processed_tip,
                "gap_epoch":result.gap_epoch,
                "bounded_snapshot":result.bounded_snapshot,
                "pending_count":key_count,
                "ok":result.keys.is_ok(),
            })
        );
        match result.keys {
            Ok(keys) => {
                self.scan_error = None;
                let mut raised_minimum = None;
                if let Some(gap) = self
                    .feed_gap_recovery
                    .as_mut()
                    .filter(|gap| gap.accepts_scan_epoch(result.gap_epoch))
                {
                    if let Some(tip) = result.processed_tip {
                        gap.min_confirmed_slot = gap.min_confirmed_slot.max(tip);
                        gap.tip_captured = true;
                        raised_minimum = Some(gap.min_confirmed_slot);
                    }
                    if gap.tip_captured
                        && result.bounded_snapshot
                        && result
                            .confirmed_slot
                            .is_some_and(|slot| slot >= gap.min_confirmed_slot)
                    {
                        gap.scan_verified = true;
                        println!(
                            "{}",
                            json!({"kind":"guardian_feed_recovery", "stage":"scan_verified", "confirmed_slot":result.confirmed_slot, "min_confirmed_slot":gap.min_confirmed_slot, "gap_epoch":gap.epoch, "bounded_snapshot":result.bounded_snapshot, "pending_count":keys.len(), "observed_unix_ns":unix_ns()})
                        );
                    }
                }
                if let Some(minimum) = raised_minimum {
                    for fee_guard in &self.fee_guards {
                        if let Err(error) = fee_guard.request_gap_recovery(minimum) {
                            self.scan_error = Some(error);
                        }
                    }
                }
                let seen: HashSet<Pubkey> = keys.iter().copied().collect();
                for key in keys {
                    // A recent Geyser event already owns this proposal's retry.
                    if !self.pending_feed.contains_key(&key) {
                        self.scanner.enqueue(ScanWork::Inspect(key));
                    }
                }
                let finished: Vec<Pubkey> = self
                    .submitted
                    .keys()
                    .filter(|key| !seen.contains(key))
                    .copied()
                    .collect();
                for key in finished {
                    self.scanner.enqueue(ScanWork::TrackSubmission(key));
                }
            }
            Err(error) => {
                self.scan_error = Some(error.clone());
                self.health
                    .publish("degraded", "rpc_unavailable", &error, result.elapsed);
            }
        }
    }

    fn process_one_scan_item(&mut self) {
        let Some(work) = self.scanner.pop() else {
            return;
        };
        let (key, result) = match work {
            ScanWork::Inspect(key) => {
                if self.pending_feed.contains_key(&key) {
                    return;
                }
                (key, self.inspect(key, None))
            }
            ScanWork::TrackSubmission(key) => {
                if let Some(sub) = self.submitted.get_mut(&key) {
                    sub.last_checked = Instant::now() - SUBMISSION_CHECK_INTERVAL;
                }
                (key, Ok(()))
            }
        };
        if let Err(error) = result {
            if let Some(gap) = &mut self.feed_gap_recovery {
                gap.scan_verified = false;
            }
            eprintln!(
                "guardian worker scan proposal {key}: {}",
                redact_urls(&error)
            );
            self.health.publish(
                "degraded",
                "proposal_processing_failed",
                &format!("proposal {key}: {error}"),
                Duration::ZERO,
            );
        }
    }

    fn apply_submission_check(&mut self, result: SubmissionCheckResult) -> Result<(), String> {
        if self.replay_actions.contains_key(&result.check.signature) {
            return self.apply_replayed_action_check(result);
        }
        let key = result.check.key;
        let Some(sub) = self.submitted.get(&key) else {
            return self.apply_superseded_ack_check(result);
        };
        if sub.signature != result.check.signature {
            return self.apply_superseded_ack_check(result);
        }
        let (action, signature, proposal_id, subject, submitted_at, first_cancel_at, uncertain) = (
            sub.action,
            sub.signature,
            sub.proposal_id,
            sub.subject,
            sub.at,
            sub.first_cancel_at,
            sub.uncertain,
        );
        let evidence = match result.evidence {
            Ok(evidence) => {
                if let Some(sub) = self.submitted.get_mut(&key) {
                    sub.check_error = None;
                }
                evidence
            }
            Err(error) => {
                if let Some(sub) = self.submitted.get_mut(&key) {
                    if sub.check_error.as_deref() != Some(error.as_str()) {
                        eprintln!(
                            "guardian worker submission check proposal={key}: {}",
                            redact_urls(&error)
                        );
                    }
                    sub.check_error = Some(error.clone());
                }
                return Err(error);
            }
        };
        match evidence {
            SubmissionEvidence::Unconfirmed => {
                if submitted_at.elapsed() >= RESUBMIT_AFTER && !self.pending_feed.contains_key(&key)
                {
                    self.scanner.enqueue(ScanWork::Inspect(key));
                }
            }
            SubmissionEvidence::Failed(error) => {
                if action == Action::Cancel {
                    self.failed_cancel_since
                        .entry(key)
                        .or_insert(first_cancel_at.unwrap_or(submitted_at));
                }
                eprintln!(
                    "{} failed proposal={key} tx={signature} error={error}",
                    action.name()
                );
                self.submitted.remove(&key);
                if let Err(journal_error) =
                    action_replay::resolved(self.upgrade_guard_id(), signature)
                {
                    self.action_replay_error = Some(journal_error);
                }
                self.scanner.enqueue(ScanWork::Inspect(key));
            }
            SubmissionEvidence::Confirmed {
                signature_slot,
                transaction_proven: _,
                observed_slot,
                proposal,
                config,
            } => {
                if observed_slot < signature_slot {
                    let error = format!(
                        "confirmed account snapshot slot {observed_slot} precedes transaction slot {signature_slot}"
                    );
                    if let Some(sub) = self.submitted.get_mut(&key) {
                        sub.check_error = Some(error.clone());
                    }
                    return Err(error);
                }
                let view = proposal
                    .filter(|account| account.owner == self.program)
                    .map(|account| decode_proposal(&account.data, &self.config))
                    .transpose()?
                    .flatten();
                let authority_epoch = if action == Action::Ack {
                    let account =
                        config.ok_or("confirmed config missing during submission check")?;
                    self.config_state_from_account(&account)?.1
                } else {
                    0
                };
                if let Some(p) =
                    view.filter(|p| p.id == proposal_id && action.took_effect(p, authority_epoch))
                {
                    let extra = if action == Action::Ack {
                        format!(" ack_expiry_slot={}", p.ack_expiry_slot)
                    } else {
                        String::new()
                    };
                    println!(
                        "{} confirmed proposal={key} tx={signature}{extra}",
                        action.name()
                    );
                    println!(
                        "{}",
                        json!({
                            "kind": "guardian_timing", "stage": "confirmed_effect_observed",
                            "effect_source": "confirmation_poller",
                            "proposal": key.to_string(), "proposal_id": proposal_id,
                            "action": action.name(), "signature": signature.to_string(),
                            "observed_unix_ns": unix_ns(),
                            "submit_to_confirmed_observed_ms": if uncertain { None } else { Some(elapsed_ms(submitted_at)) },
                            "send_response_to_confirmed_observed_ms": elapsed_ms(submitted_at),
                        })
                    );
                    incident::emit(upgrade_case(
                        self.program,
                        self.config,
                        subject,
                        key,
                        &p,
                        observed_slot,
                        action,
                        signature,
                    ))?;
                    if let Err(error) = action_replay::resolved(self.upgrade_guard_id(), signature)
                    {
                        self.action_replay_error = Some(error);
                    }
                    if action == Action::Cancel || self.failed_cancel_since.contains_key(&key) {
                        self.record_cancel_resolution(key);
                    }
                    self.submitted.remove(&key);
                    self.failed_cancel_since.remove(&key);
                } else if submitted_at.elapsed() >= FEED_RETRY_FOR {
                    // A confirmed signature without a matching account effect may be
                    // an RPC snapshot mismatch. Re-inspect through the normal
                    // policy path even when the proposal-list scan is unavailable.
                    self.scanner.enqueue(ScanWork::Inspect(key));
                    return Err(format!(
                        "confirmed transaction effect not visible proposal={key} tx={signature}"
                    ));
                } else if submitted_at.elapsed() >= RESUBMIT_AFTER
                    && !self.pending_feed.contains_key(&key)
                {
                    self.scanner.enqueue(ScanWork::Inspect(key));
                }
            }
        }
        Ok(())
    }

    fn apply_replayed_action_check(&mut self, result: SubmissionCheckResult) -> Result<(), String> {
        let signature = result.check.signature;
        let record = self.replay_actions[&signature].record.clone();
        if result.check.key != record.proposal {
            return Err("replayed action proposal mismatch".into());
        }
        match result.evidence? {
            SubmissionEvidence::Unconfirmed => Ok(()),
            SubmissionEvidence::Failed(_) => {
                action_replay::resolved(record.guard, signature)?;
                self.replay_actions.remove(&signature);
                self.scanner.enqueue(ScanWork::Inspect(record.proposal));
                Ok(())
            }
            SubmissionEvidence::Confirmed {
                signature_slot,
                transaction_proven,
                observed_slot,
                proposal,
                config,
            } => {
                if !transaction_proven || observed_slot < signature_slot {
                    return Err("replayed action lacks ordered transaction proof".into());
                }
                let account = proposal.ok_or("replayed proposal account missing")?;
                if account.owner != self.program {
                    return Err("replayed proposal owner mismatch".into());
                }
                let view = decode_proposal(&account.data, &self.config)?
                    .ok_or("replayed proposal layout mismatch")?;
                let action = match record.action {
                    action_replay::ActionKind::Ack => Action::Ack,
                    action_replay::ActionKind::Cancel => Action::Cancel,
                };
                let authority_epoch = if action == Action::Ack {
                    let config = config.ok_or("replayed config account missing")?;
                    self.config_state_from_account(&config)?.1
                } else {
                    0
                };
                if view.id != record.proposal_id
                    || !replayed_action_took_effect(action, &view, authority_epoch)
                {
                    return Err("replayed action effect not visible".into());
                }
                incident::emit(upgrade_case(
                    self.program,
                    self.config,
                    record.subject,
                    record.proposal,
                    &view,
                    observed_slot,
                    action,
                    signature,
                ))?;
                action_replay::resolved(record.guard, signature)?;
                self.replay_actions.remove(&signature);
                if action == Action::Cancel {
                    self.failed_cancel_since.remove(&record.proposal);
                    self.record_cancel_resolution(record.proposal);
                }
                Ok(())
            }
        }
    }

    fn apply_superseded_ack_check(&mut self, result: SubmissionCheckResult) -> Result<(), String> {
        let signature = result.check.signature;
        let Some(ack_key) = self.superseded_acks.get(&signature).map(|ack| ack.key) else {
            return Ok(());
        };
        if ack_key != result.check.key {
            return Err("superseded Ack check proposal mismatch".into());
        }
        let confirmed_authority_epoch =
            if let Ok(SubmissionEvidence::Confirmed { config, .. }) = &result.evidence {
                let account = config
                    .as_ref()
                    .ok_or("confirmed config missing during superseded Ack check")?;
                Some(self.config_state_from_account(account)?.1)
            } else {
                None
            };
        let ack = self
            .superseded_acks
            .get_mut(&signature)
            .expect("checked Ack exists");
        match result.evidence {
            Err(error) => {
                ack.check_error = Some(error.clone());
                Err(error)
            }
            Ok(SubmissionEvidence::Unconfirmed) => {
                ack.check_error = None;
                Ok(())
            }
            Ok(SubmissionEvidence::Failed(error)) => {
                eprintln!(
                    "superseded ack failed proposal={} tx={signature} error={error}",
                    ack.key
                );
                self.superseded_acks.remove(&signature);
                if let Err(error) = action_replay::resolved(self.upgrade_guard_id(), signature) {
                    self.action_replay_error = Some(error);
                }
                Ok(())
            }
            Ok(SubmissionEvidence::Confirmed {
                signature_slot,
                transaction_proven,
                observed_slot,
                proposal,
                ..
            }) => {
                if !transaction_proven {
                    // This request was queued before Ack became historical.
                    // Recheck its transaction independently without treating
                    // the missing proof as an RPC failure.
                    ack.check_error = None;
                    ack.last_checked = Instant::now() - SUBMISSION_CHECK_INTERVAL;
                    return Ok(());
                }
                if observed_slot < signature_slot {
                    ack.check_error =
                        Some("superseded Ack lacks confirmed transaction proof".into());
                    return Err("superseded Ack lacks confirmed transaction proof".into());
                }
                let authority_epoch =
                    confirmed_authority_epoch.expect("confirmed config validated");
                let post_cancel = proposal
                    .filter(|account| account.owner == self.program)
                    .map(|account| decode_proposal(&account.data, &self.config))
                    .transpose()?
                    .flatten();
                let witness = superseded_ack_witness(
                    ack,
                    signature_slot,
                    observed_slot,
                    post_cancel,
                    authority_epoch,
                );
                let Some((witness, witness_slot, source)) = witness else {
                    ack.check_error = Some("confirmed Ack has no matching account effect".into());
                    return Err("confirmed Ack has no matching account effect".into());
                };
                let ack = self
                    .superseded_acks
                    .get(&signature)
                    .expect("checked Ack exists");
                println!(
                    "ack confirmed before cancel proposal={} tx={signature}",
                    ack.key
                );
                println!(
                    "{}",
                    json!({
                        "kind":"guardian_timing", "stage":"confirmed_effect_observed",
                        "effect_source":source,
                        "proposal":ack.key.to_string(), "proposal_id":ack.proposal_id,
                        "action":"ack", "signature":signature.to_string(),
                        "observed_unix_ns":unix_ns(),
                        "submit_to_confirmed_observed_ms":Value::Null,
                        "send_response_to_confirmed_observed_ms":Value::Null,
                        "historical_account_snapshot_slot":witness_slot,
                        "signature_slot":signature_slot,
                    })
                );
                incident::emit(upgrade_case(
                    self.program,
                    self.config,
                    ack.subject,
                    ack.key,
                    &witness,
                    witness_slot,
                    Action::Ack,
                    signature,
                ))?;
                self.superseded_acks.remove(&signature);
                if let Err(error) = action_replay::resolved(self.upgrade_guard_id(), signature) {
                    self.action_replay_error = Some(error);
                }
                Ok(())
            }
        }
    }

    fn poll_submissions(&mut self) {
        finish_submission_poller_recovery(
            self.last_submission_poller_restart,
            &mut self.submission_poller_error,
        );
        for _ in 0..MAX_FEED_RETRIES_PER_TICK {
            let result = match self.submission_poller.poll() {
                Ok(Some(result)) => result,
                Ok(None) => break,
                Err(error) => {
                    let changed = self.submission_poller_error.as_deref() != Some(error.as_str());
                    self.submission_poller_error = Some(error.clone());
                    if changed {
                        self.health.publish(
                            "degraded",
                            "confirmation_unavailable",
                            &error,
                            Duration::ZERO,
                        );
                    }
                    restart_disconnected_submission_poller(
                        &mut self.submission_poller,
                        &mut self.submitted,
                        &mut self.last_submission_poller_restart,
                        &mut self.submission_poller_error,
                    );
                    return;
                }
            };
            let checked_key = result.check.key;
            let checked_signature = result.check.signature;
            let previous_check_error = self
                .submitted
                .get(&checked_key)
                .filter(|submission| submission.signature == checked_signature)
                .and_then(|submission| submission.check_error.clone())
                .or_else(|| {
                    self.superseded_acks
                        .get(&checked_signature)
                        .and_then(|ack| ack.check_error.clone())
                })
                .or_else(|| {
                    self.replay_actions
                        .get(&checked_signature)
                        .and_then(|pending| pending.check_error.clone())
                });
            if let Err(error) = self.apply_submission_check(result) {
                if let Some(pending) = self.replay_actions.get_mut(&checked_signature) {
                    pending.check_error = Some(error.clone());
                }
                let stored_check_error = self
                    .submitted
                    .get(&checked_key)
                    .filter(|submission| submission.signature == checked_signature)
                    .and_then(|submission| submission.check_error.as_deref())
                    .or_else(|| {
                        self.superseded_acks
                            .get(&checked_signature)
                            .and_then(|ack| ack.check_error.as_deref())
                    })
                    .or_else(|| {
                        self.replay_actions
                            .get(&checked_signature)
                            .and_then(|pending| pending.check_error.as_deref())
                    })
                    == Some(error.as_str());
                if !stored_check_error {
                    eprintln!("guardian worker submission check: {}", redact_urls(&error));
                }
                if !stored_check_error || previous_check_error.as_deref() != Some(error.as_str()) {
                    self.health.publish(
                        "degraded",
                        if stored_check_error {
                            "confirmation_unavailable"
                        } else {
                            "rpc_unavailable"
                        },
                        &error,
                        Duration::ZERO,
                    );
                }
            }
        }
        let expired = self
            .superseded_acks
            .iter()
            .filter(|(_, ack)| ack.at.elapsed() >= SUPERSEDED_ACK_RETENTION)
            .map(|(signature, ack)| (*signature, ack.key, ack.check_error.clone()))
            .collect::<Vec<_>>();
        for (signature, key, check_error) in expired {
            self.superseded_acks.remove(&signature);
            if check_error.is_none() {
                println!(
                    "superseded ack remained unconfirmed for 120 seconds proposal={key} tx={signature}; no confirmed case emitted"
                );
                continue;
            }
            let detail = format!(
                "superseded Ack confirmation expired proposal={key} tx={signature}; historical action record incomplete: {}",
                check_error.expect("checked error exists")
            );
            eprintln!("guardian worker: {detail}");
            self.submission_history_error = Some(detail.clone());
            self.health.publish(
                "degraded",
                "confirmation_history_incomplete",
                &detail,
                Duration::ZERO,
            );
        }
        let current_candidate = self
            .submitted
            .iter()
            .filter(|(key, sub)| {
                sub.last_checked.elapsed() >= SUBMISSION_CHECK_INTERVAL
                    && !self.submission_poller.in_flight.contains(key)
            })
            .min_by_key(|(_, sub)| sub.last_checked)
            .map(|(key, sub)| (*key, sub.signature, sub.last_checked));
        let historical_candidate = self
            .superseded_acks
            .iter()
            .filter(|(_, ack)| {
                ack.last_checked.elapsed() >= SUBMISSION_CHECK_INTERVAL
                    && !self.submission_poller.in_flight.contains(&ack.key)
            })
            .min_by_key(|(_, ack)| ack.last_checked)
            .map(|(signature, ack)| (ack.key, *signature, ack.last_checked));
        let replay_candidate = self
            .replay_actions
            .iter()
            .filter(|(_, pending)| {
                pending.last_checked.elapsed() >= REPLAY_CHECK_INTERVAL
                    && !self
                        .submission_poller
                        .in_flight
                        .contains(&pending.record.proposal)
            })
            .min_by_key(|(_, pending)| pending.last_checked)
            .map(|(signature, pending)| {
                (pending.record.proposal, *signature, pending.last_checked)
            });
        let candidate = current_candidate
            .into_iter()
            .chain(historical_candidate)
            .chain(replay_candidate)
            .min_by_key(|(_, _, checked)| *checked)
            .map(|(key, signature, _)| (key, signature));
        if let Some((key, signature)) = candidate {
            match self.submission_poller.request(SubmissionCheck {
                key,
                signature,
                verify_transaction: self.superseded_acks.contains_key(&signature)
                    || self.replay_actions.contains_key(&signature),
            }) {
                Ok(true) => {
                    if let Some(sub) = self.submitted.get_mut(&key) {
                        if sub.signature == signature {
                            sub.last_checked = Instant::now();
                        }
                    }
                    if let Some(ack) = self.superseded_acks.get_mut(&signature) {
                        ack.last_checked = Instant::now();
                    }
                    if let Some(pending) = self.replay_actions.get_mut(&signature) {
                        pending.last_checked = Instant::now();
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    let changed = self.submission_poller_error.as_deref() != Some(error.as_str());
                    self.submission_poller_error = Some(error.clone());
                    if changed {
                        self.health.publish(
                            "degraded",
                            "confirmation_unavailable",
                            &error,
                            Duration::ZERO,
                        );
                    }
                    restart_disconnected_submission_poller(
                        &mut self.submission_poller,
                        &mut self.submitted,
                        &mut self.last_submission_poller_restart,
                        &mut self.submission_poller_error,
                    );
                }
            }
        }
    }

    fn enter_feed_gap(&mut self, signal: Option<&Value>, cause: &str) -> Result<(), String> {
        self.next_feed_gap_epoch = self
            .next_feed_gap_epoch
            .checked_add(1)
            .ok_or("feed gap epoch overflow")?;
        let sequence_gap = signal
            .and_then(|value| value["sequence_gap"].as_u64())
            .unwrap_or(0);
        let new_drops = signal
            .and_then(|value| value["feed_health"]["new_drops"].as_u64())
            .unwrap_or(0);
        // A rooted slot notification can reveal a gap in a newer account
        // stream; a malformed line has no trustworthy slot at all.
        let minimum = gap_min_confirmed_slot(self.max_feed_slot);
        let min_confirmed_slot = self
            .feed_gap_recovery
            .as_ref()
            .map_or(minimum, |gap| gap.min_confirmed_slot.max(minimum));
        self.feed_gap_recovery = Some(FeedGapRecovery {
            epoch: self.next_feed_gap_epoch,
            min_confirmed_slot,
            tip_captured: false,
            scan_verified: false,
        });
        for fee_guard in &self.fee_guards {
            fee_guard.request_gap_recovery(min_confirmed_slot)?;
        }
        println!(
            "{}",
            json!({
                "kind":"guardian_feed_gap",
                "source_kind":signal.and_then(|value| value["kind"].as_str()).unwrap_or(cause),
                "sequence":signal.map(|value| &value["sequence"]),
                "sequence_gap":sequence_gap,
                "new_drops":new_drops,
                "sequence_reset":signal.map(|value| &value["sequence_reset"]),
                "unanchored_start":signal.map(|value| &value["feed_health"]["unanchored_start"]),
                "slot":signal.map(|value| &value["slot"]),
                "gap_epoch":self.next_feed_gap_epoch,
                "observed_unix_ns":unix_ns(),
            })
        );
        Ok(())
    }

    fn on_event(&mut self, line: &str) -> Result<bool, String> {
        let value: Value = serde_json::from_str(line).map_err(|error| error.to_string())?;
        if value["kind"] == "receiver_ready" {
            if accepts_receiver_ready(self.feed_session.as_deref(), value["feed_session"].as_str())
            {
                if let Some(session) = value["receiver_session"].as_str() {
                    self.receiver_session = Some(session.to_owned());
                    self.feed_armed = true;
                }
            }
            return Ok(false);
        }
        if self.feed_session.is_some() {
            // Buffered frames from a previous receiver process are not proof
            // that the current feed is healthy, even if they were valid JSON.
            if value["receiver_session"].as_str() != self.receiver_session.as_deref() {
                return Ok(false);
            }
        }
        if self.trace_slots && value["kind"] == "slot" {
            println!(
                "{}",
                json!({
                    "kind":"guardian_slot_timing",
                    "slot":value["slot"],
                    "bank_id":value["bank_id"],
                    "status":value["status"],
                    "callback_unix_ns":value["created_unix_ns"],
                    "receiver_unix_ns":value["received_unix_ns"],
                    "worker_unix_ns":unix_ns(),
                    "sequence_gap":value["sequence_gap"],
                    "dropped_total":value["dropped_total"],
                })
            );
        }
        for fee_guard in &self.fee_guards {
            if let Err(error) = fee_guard.on_event(&value) {
                eprintln!("fee guard event queue: {}", redact_urls(&error));
                self.health
                    .publish("degraded", "fee_guard_degraded", &error, Duration::ZERO);
            }
        }
        for config_guard in &self.config_guards {
            config_guard.on_event(&value);
        }
        if matches!(
            value["kind"].as_str(),
            Some("account" | "slot" | "feed_heartbeat" | "program_log")
        ) {
            if self.feed_armed {
                self.feed_connected = true;
                self.last_feed_event = Instant::now();
            }
            if value["kind"] == "program_log" {
                // Logs identify a transaction but not the changed account.
                // They only wake a confirmed RPC enumeration; they never
                // authorize a decision by themselves.
                self.log_wakeup_pending = true;
            }
            if value["kind"] != "feed_heartbeat" {
                self.max_feed_slot = self.max_feed_slot.max(value["slot"].as_u64().unwrap_or(0));
            }
        } else if matches!(value["kind"].as_str(), Some("receiver_down" | "ws_gap")) {
            self.feed_connected = false;
            if value["kind"] == "receiver_down" {
                self.feed_armed = self.feed_session.is_none();
                self.receiver_session = None;
            }
        }
        let degraded = value["feed_health"]["status"] == "degraded";
        if degraded {
            self.enter_feed_gap(Some(&value), "feed_health")?;
        }
        if value["kind"] == "slot" && !self.pending_feed.is_empty() {
            let slot = value["slot"].as_u64().unwrap_or(0);
            let status = value["status"].as_u64().unwrap_or(0);
            if matches!(status, SLOT_CONFIRMED | SLOT_ROOTED) {
                // A slot signal only advances the retry clock. It does not prove
                // this account survived a fork; inspect still reads confirmed RPC.
                let eligible = if self.trace_confirm {
                    self.pending_feed
                        .values()
                        .filter(|pending| {
                            pending
                                .stamp
                                .slot
                                .is_some_and(|event_slot| slot >= event_slot)
                        })
                        .count()
                } else {
                    0
                };
                let woken = wake_pending_on_confirmed_slot(&mut self.pending_feed, slot);
                if eligible > 0 && self.trace_confirm {
                    println!(
                        "{}",
                        json!({
                            "kind":"guardian_confirm_trace", "stage":"slot_confirmed",
                            "slot":slot, "status":status, "eligible":eligible, "woken":woken,
                            "created_unix_ns":value["created_unix_ns"],
                            "worker_unix_ns":unix_ns(),
                        })
                    );
                }
            }
        }
        if value["kind"] != "account" {
            return Ok(degraded);
        }
        let pubkey_hex = value["pubkey_hex"]
            .as_str()
            .ok_or("account event missing pubkey")?;
        let data_hex = value["data_hex"]
            .as_str()
            .ok_or("account event missing data")?;
        let pubkey = key(&hex::decode(pubkey_hex).map_err(|error| error.to_string())?)?;
        let data = hex::decode(data_hex).map_err(|error| error.to_string())?;
        if pubkey == self.config {
            match recovery_view(&data) {
                Ok(view) if view.active => {
                    let retry_was_pending = self.pending_recovery_feed.is_some();
                    self.pending_recovery_feed
                        .get_or_insert(PendingRecoveryFeed {
                            due: Instant::now() + FEED_RETRY_AFTER,
                            first_seen: Instant::now(),
                        });
                    if let Err(error) = self.veto_pending_recovery("feed") {
                        eprintln!("guardian worker recovery event: {}", redact_urls(&error));
                        self.enter_feed_gap(Some(&value), "recovery_event_error")?;
                        return Ok(true);
                    }
                    if self.recovery_submitted.is_some() {
                        self.pending_recovery_feed = None;
                    } else if !retry_was_pending {
                        // The processed config update may not be visible to confirmed RPC yet.
                        // Keep checking briefly instead of waiting for the three-second scan.
                        println!(
                            "{}",
                            json!({
                                "kind":"guardian_feed_retry", "stage":"recovery_waiting_for_confirmed",
                                "slot":value["slot"]
                            })
                        );
                    }
                }
                Err(error) => {
                    eprintln!("guardian worker recovery event layout: {error}");
                    self.enter_feed_gap(Some(&value), "recovery_event_layout")?;
                    return Ok(true);
                }
                Ok(_) => {}
            }
            return Ok(degraded);
        }
        if data.first() == Some(&PROPOSAL_TAG) {
            let stamp = FeedStamp {
                callback_unix_ns: value["created_unix_ns"].as_str().map(str::to_owned),
                receiver_unix_ns: value["received_unix_ns"].as_str().map(str::to_owned),
                slot: value["slot"].as_u64(),
                worker_unix_ns: unix_ns(),
            };
            match self.inspect(pubkey, Some(stamp.clone())) {
                Ok(()) => {
                    self.pending_feed.remove(&pubkey);
                }
                Err(error)
                    if error.starts_with("proposal_not_confirmed:")
                        || error.starts_with("rpc_context_behind_snapshot:") =>
                {
                    // A processed event can precede the confirmed account, or
                    // different RPC backends can return a regressing context.
                    // Retry soon without deciding from inconsistent snapshots.
                    if self.pending_feed.len() >= MAX_PENDING_FEED
                        && !self.pending_feed.contains_key(&pubkey)
                    {
                        self.enter_feed_gap(Some(&value), "pending_feed_overflow")?;
                        return Ok(true); // Signal a gap; reconciliation remains the fallback.
                    }
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        self.pending_feed.entry(pubkey)
                    {
                        println!(
                            "{}",
                            json!({
                                "kind":"guardian_feed_retry", "stage":"proposal_waiting_for_confirmed",
                                "proposal":pubkey.to_string(), "slot":stamp.slot,
                            })
                        );
                        entry.insert(PendingFeed {
                            stamp,
                            due: Instant::now() + FEED_RETRY_AFTER,
                            first_seen: Instant::now(),
                        });
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(degraded)
    }

    fn retry_pending_feed(&mut self) {
        let now = Instant::now();
        let mut ready: Vec<(Pubkey, Instant)> = self
            .pending_feed
            .iter()
            .filter(|(_, pending)| pending.due <= now)
            .map(|(key, pending)| (*key, pending.due))
            .collect();
        ready.sort_unstable_by_key(|(_, due)| *due);
        for (key, _) in ready.into_iter().take(MAX_FEED_RETRIES_PER_TICK) {
            let Some(pending) = self.pending_feed.get(&key) else {
                continue;
            };
            let stamp = pending.stamp.clone();
            match self.inspect(key, Some(stamp)) {
                Ok(()) => {
                    self.pending_feed.remove(&key);
                }
                Err(error)
                    if error.starts_with("proposal_not_confirmed:")
                        || error.starts_with("rpc_context_behind_snapshot:") =>
                {
                    if let Some(pending) = self.pending_feed.get_mut(&key) {
                        if pending.first_seen.elapsed() >= FEED_RETRY_FOR {
                            self.pending_feed.remove(&key);
                            self.health.publish(
                                "degraded",
                                "feed_confirm_lag",
                                "Geyser proposal could not be verified against fresh confirmed RPC within five seconds; RPC reconciliation remains active",
                                Duration::ZERO,
                            );
                        } else {
                            pending.due = Instant::now() + FEED_RETRY_AFTER;
                        }
                    }
                }
                Err(error) => {
                    eprintln!("guardian worker feed retry {key}: {}", redact_urls(&error));
                    self.pending_feed.remove(&key);
                    self.health
                        .publish("degraded", "event_error", &error, Duration::ZERO);
                }
            }
        }
    }

    fn retry_pending_recovery_feed(&mut self) {
        let Some(pending) = &self.pending_recovery_feed else {
            return;
        };
        if pending.due > Instant::now() {
            return;
        }
        if pending.first_seen.elapsed() >= FEED_RETRY_FOR {
            self.pending_recovery_feed = None;
            eprintln!("guardian worker recovery feed event did not trigger a veto within five seconds; RPC reconciliation remains active");
            return;
        }
        match self.veto_pending_recovery("feed_retry") {
            Ok(()) if self.recovery_submitted.is_some() => {
                self.pending_recovery_feed = None;
            }
            Ok(()) => {
                if let Some(pending) = &mut self.pending_recovery_feed {
                    pending.due = Instant::now() + FEED_RETRY_AFTER;
                }
            }
            Err(error) => {
                eprintln!(
                    "guardian worker recovery feed retry: {}",
                    redact_urls(&error)
                );
                if error.contains("guardian changed") || error.contains("reached ready slot") {
                    self.pending_recovery_feed = None;
                } else if let Some(pending) = &mut self.pending_recovery_feed {
                    pending.due = Instant::now() + Duration::from_millis(500);
                }
                self.health
                    .publish("degraded", "recovery_veto_failed", &error, Duration::ZERO);
            }
        }
    }
}

fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: guardian-feed-worker POLICY_JSON < GUARDIAN_JSONL")?;
    let mut worker = Worker::new(&path)?;
    if let Ok(account) = worker.rpc.get_account(&worker.config) {
        worker.observe_released_upgrade(&account);
    }
    if worker.upgrade_released
        && worker.fee_guards.iter().all(fee::FeeHandle::is_released)
        && worker
            .config_guards
            .iter()
            .all(config_guard::Handle::is_released)
    {
        println!(
            "{}",
            json!({"kind":"guardian_worker_complete", "reason":"all_guarded_authorities_returned",
            "observed_unix_ns":unix_ns()})
        );
        return Ok(());
    }
    let heartbeat_path = std::env::var_os("GUARDIAN_HEARTBEAT_PATH");
    let mut last_heartbeat = Instant::now() - Duration::from_secs(1);
    write_heartbeat(heartbeat_path.as_ref())?;
    // A restarted worker cannot prove which frames its prior input buffer had
    // consumed. Keep health degraded until a fresh bounded RPC scan catches up.
    worker.enter_feed_gap(None, "worker_start")?;
    println!(
        "{}",
        json!({"kind":"guardian_cancel_replay", "adapter":"upgrade",
            "pending_count":worker.failed_cancel_since.len(),
            "source":if worker._cancel_journal_lock.is_some() {"cancel_journal"} else if std::env::var_os("GUARDIAN_REPLAY_LOG_PATH").is_some() {"unavailable"} else {"disabled"},
            "error":worker.cancel_replay_error.as_deref()})
    );
    println!(
        "policy loaded revision={} approved={}",
        worker.policy_revision,
        worker.approved.len()
    );
    println!(
        "{}",
        json!({"kind":"guardian_policy", "revision":worker.policy_revision, "approved":worker.approved.len(),
            "fee_approvals":worker.fee_guards.iter().map(|guard| json!({"mint":guard.mint(),
                "approved":guard.approval_count()})).collect::<Vec<_>>(),
            "config_approvals":worker.config_guards.iter().map(|guard| json!({"state":guard.state(),
                "approved":guard.approval_count()})).collect::<Vec<_>>(),
            "observed_unix_ns":unix_ns()})
    );
    if let Err(error) = worker.reconcile() {
        eprintln!("guardian worker startup reconcile: {}", redact_urls(&error));
    }
    let (sender, receiver) = mpsc::sync_channel(MAX_INPUT_EVENTS);
    let (priority_sender, priority_receiver) = mpsc::sync_channel(MAX_PRIORITY_INPUT_EVENTS);
    let input_overflow = Arc::new(AtomicBool::new(false));
    let input_depth = Arc::new(AtomicUsize::new(0));
    let input_peak = Arc::new(AtomicUsize::new(0));
    let reader_depth = Arc::clone(&input_depth);
    let reader_peak = Arc::clone(&input_peak);
    let reader_overflow = Arc::clone(&input_overflow);
    let config_hex = hex::encode(worker.config.to_bytes());
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if matches!(&line, Ok(text) if text.is_empty()) {
                // Supervisor markers begin with a newline so they cannot be
                // appended to a torn receiver frame.
                continue;
            }
            let priority = line
                .as_ref()
                .map_or(true, |text| priority_input_event(text, &config_hex));
            let depth = reader_depth.fetch_add(1, Ordering::Relaxed) + 1;
            let result = if priority {
                priority_sender.try_send(line)
            } else {
                sender.try_send(line)
            };
            match result {
                Ok(()) => {
                    if depth > reader_peak.fetch_max(depth, Ordering::Relaxed) {
                        println!(
                            "{}",
                            json!({"kind":"guardian_input_queue", "peak":depth,
                            "observed_unix_ns":unix_ns()})
                        );
                    }
                }
                Err(TrySendError::Full(_)) => {
                    reader_depth.fetch_sub(1, Ordering::Relaxed);
                    // Never buffer an unbounded burst. A confirmed RPC scan must
                    // recover every account transition omitted from this feed.
                    reader_overflow.store(true, Ordering::Release);
                }
                Err(TrySendError::Disconnected(_)) => {
                    reader_depth.fetch_sub(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    });
    let mut last_reconcile = Instant::now();
    let mut last_policy_check = Instant::now();
    let mut scanner_queue_peak = 0;
    loop {
        if worker.upgrade_released
            && worker.fee_guards.iter().all(fee::FeeHandle::is_released)
            && worker
                .config_guards
                .iter()
                .all(config_guard::Handle::is_released)
        {
            println!(
                "{}",
                json!({"kind":"guardian_worker_complete", "reason":"all_guarded_authorities_returned",
                "observed_unix_ns":unix_ns()})
            );
            return Ok(());
        }
        if input_overflow.swap(false, Ordering::AcqRel) {
            worker.enter_feed_gap(None, "input_queue_overflow")?;
            worker.health.publish(
                "degraded",
                "input_queue_overflow",
                "input queue overflowed; reconciling from confirmed RPC",
                Duration::ZERO,
            );
            if let Err(error) = worker.reconcile() {
                eprintln!(
                    "guardian worker input overflow reconcile: {}",
                    redact_urls(&error)
                );
            }
            last_reconcile = Instant::now();
        }
        if last_policy_check.elapsed() >= Duration::from_secs(1) {
            worker.maybe_reload_policy();
            last_policy_check = Instant::now();
        }
        let event_wait = if worker.scanner.queue.is_empty() {
            Duration::from_millis(25)
        } else {
            Duration::ZERO
        };
        let next_event = match priority_receiver.try_recv() {
            Ok(event) => Ok(event),
            Err(TryRecvError::Empty) => receiver.recv_timeout(event_wait),
            Err(TryRecvError::Disconnected) => receiver.recv_timeout(event_wait),
        };
        match next_event {
            Ok(Ok(line)) => {
                input_depth.fetch_sub(1, Ordering::Relaxed);
                let feed_was_stale = worker.last_feed_event.elapsed() >= worker.feed_stale_after;
                match worker.on_event(&line) {
                    Ok(true) => {
                        worker.health.publish(
                            "degraded",
                            "feed_gap",
                            "Geyser reported a gap or a config event needs reconciliation",
                            Duration::ZERO,
                        );
                        if last_reconcile.elapsed() >= Duration::from_secs(1) {
                            if let Err(error) = worker.reconcile() {
                                eprintln!("guardian worker gap reconcile: {}", redact_urls(&error));
                            }
                            last_reconcile = Instant::now();
                        }
                    }
                    Ok(false) => {
                        // A returning feed needs a fresh health check now. Otherwise
                        // the next periodic check can land exactly on the stale edge.
                        if feed_was_stale
                            && worker.last_feed_event.elapsed() < worker.feed_stale_after
                        {
                            if let Err(error) = worker.reconcile() {
                                eprintln!(
                                    "guardian worker resumed feed reconcile: {}",
                                    redact_urls(&error)
                                );
                            }
                            last_reconcile = Instant::now();
                        }
                    }
                    Err(error) => {
                        eprintln!("guardian worker event: {}", redact_urls(&error));
                        worker.feed_connected = false;
                        worker.enter_feed_gap(None, "event_error")?;
                        worker
                            .health
                            .publish("degraded", "event_error", &error, Duration::ZERO);
                    }
                }
            }
            Ok(Err(error)) => {
                input_depth.fetch_sub(1, Ordering::Relaxed);
                eprintln!("guardian worker stdin: {error}");
                worker.feed_connected = false;
                worker.enter_feed_gap(None, "stdin_error")?;
                worker.health.publish(
                    "degraded",
                    "event_error",
                    "Geyser input could not be decoded; checking confirmed RPC state",
                    Duration::ZERO,
                );
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if worker.feed_connected {
                    worker.feed_connected = false;
                    worker.health.publish(
                        "degraded",
                        "feed_disconnected",
                        "Geyser input ended; RPC reconciliation is still running",
                        Duration::ZERO,
                    );
                }
                // EOF must not make the fallback scan wait half a second on
                // every iteration. Never use a zero wait here: a disconnected
                // channel returns immediately and would spin at 100% CPU.
                std::thread::sleep(Duration::from_millis(25))
            }
        }
        if worker.scanner.queue.len() > scanner_queue_peak {
            scanner_queue_peak = worker.scanner.queue.len();
            println!(
                "{}",
                json!({"kind":"guardian_scan_queue", "peak":scanner_queue_peak,
                "observed_unix_ns":unix_ns()})
            );
        }
        worker.retry_pending_recovery_feed();
        worker.retry_pending_feed();
        worker.poll_scan_result();
        worker.process_one_scan_item();
        worker.poll_submissions();
        if worker.log_wakeup_pending && !worker.scanner.in_flight {
            worker.log_wakeup_pending = false;
            last_reconcile = Instant::now();
            if let Err(error) = worker.reconcile() {
                eprintln!(
                    "guardian worker log wakeup reconcile: {}",
                    redact_urls(&error)
                );
            }
        }
        if last_reconcile.elapsed() >= Duration::from_secs(3) {
            // Measure cadence from the start, not after health RPCs complete.
            // The scanner still runs only after reconcile's safety checks.
            let started = Instant::now();
            if let Err(error) = worker.reconcile() {
                eprintln!("guardian worker reconcile: {}", redact_urls(&error));
            }
            // A slow/failed RPC must not cause back-to-back retries forever.
            last_reconcile = if started.elapsed() >= Duration::from_secs(3) {
                Instant::now()
            } else {
                started
            };
        }
        if last_heartbeat.elapsed() >= Duration::from_secs(1) {
            write_heartbeat(heartbeat_path.as_ref())?;
            last_heartbeat = Instant::now();
        }
    }
}

fn write_heartbeat(path: Option<&std::ffi::OsString>) -> Result<(), String> {
    let Some(path) = path else { return Ok(()) };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("worker heartbeat cannot open: {error}"))?;
    writeln!(file, "{}", unix_ns())
        .map_err(|error| format!("worker heartbeat cannot write: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_bound_uses_highest_seen_slot_not_old_rooted_frame() {
        // A rooted notification at slot 40 may reveal a missing account
        // callback from the processed stream already at slot 72.
        assert_eq!(gap_min_confirmed_slot(72), 73);
        assert_eq!(gap_min_confirmed_slot(u64::MAX), u64::MAX);
    }

    #[test]
    fn only_current_worker_session_can_arm_supervised_feed() {
        assert!(accepts_receiver_ready(Some("new"), Some("new")));
        assert!(!accepts_receiver_ready(Some("new"), Some("old")));
        assert!(!accepts_receiver_ready(Some("new"), None));
        assert!(!accepts_receiver_ready(None, None));
    }

    #[test]
    fn input_priority_keeps_receiver_state_and_guard_config_ahead_of_proposals() {
        let config = Pubkey::new_unique();
        let config_hex = hex::encode(config.to_bytes());
        assert!(priority_input_event("not json", &config_hex));
        assert!(priority_input_event(
            r#"{"kind":"receiver_down"}"#,
            &config_hex
        ));
        assert!(priority_input_event(r#"{"kind":"ws_gap"}"#, &config_hex));
        assert!(priority_input_event(
            &json!({"kind":"account", "pubkey_hex":config_hex}).to_string(),
            &config_hex
        ));
        assert!(!priority_input_event(
            &json!({"kind":"account", "pubkey_hex":hex::encode(Pubkey::new_unique().to_bytes())})
                .to_string(),
            &config_hex
        ));
        assert!(priority_input_event(
            r#"{"kind":"account","data_hex":"e100"}"#,
            &config_hex
        ));
        assert!(priority_input_event(
            r#"{"kind":"account","data_hex":"c700"}"#,
            &config_hex
        ));
    }

    #[test]
    fn second_gap_rejects_scan_started_for_first_gap() {
        let second = FeedGapRecovery {
            epoch: 2,
            min_confirmed_slot: 100,
            tip_captured: false,
            scan_verified: false,
        };
        assert!(!second.accepts_scan_epoch(Some(1)));
        assert!(!second.accepts_scan_epoch(None));
        assert!(second.accepts_scan_epoch(Some(2)));
    }

    #[test]
    fn disconnected_upgrade_confirmation_poller_restarts_without_losing_pending_check() {
        let config = Pubkey::new_unique();
        let key = Pubkey::new_unique();
        let (request, requests) = mpsc::sync_channel(1);
        let (results, result) = mpsc::sync_channel(1);
        drop(requests);
        drop(results);
        let mut poller = SubmissionPoller {
            rpc_url: "http://127.0.0.1:1".into(),
            config,
            request,
            result,
            in_flight: HashSet::from([key]),
        };
        assert!(poller.poll().is_err());
        let mut submitted = HashMap::new();
        let signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            7,
            Pubkey::new_unique(),
            signature,
            Ok(signature),
        );
        let mut last_restart = None;
        let mut poller_error = Some("submission poller stopped".into());
        assert!(restart_disconnected_submission_poller(
            &mut poller,
            &mut submitted,
            &mut last_restart,
            &mut poller_error,
        ));
        assert!(poller.in_flight.is_empty());
        assert_eq!(poller_error.as_deref(), Some(SUBMISSION_POLLER_RECOVERING));
        assert_eq!(
            submitted[&key].check_error.as_deref(),
            Some(SUBMISSION_POLLER_RECOVERING)
        );
        assert!(submitted[&key].last_checked.elapsed() >= SUBMISSION_CHECK_INTERVAL);
        assert!(!restart_disconnected_submission_poller(
            &mut poller,
            &mut submitted,
            &mut last_restart,
            &mut poller_error,
        ));
        finish_submission_poller_recovery(last_restart, &mut poller_error);
        assert!(poller_error.is_some());
        finish_submission_poller_recovery(
            Some(Instant::now() - SUBMISSION_POLLER_RECOVERY_GRACE),
            &mut poller_error,
        );
        assert!(poller_error.is_none());
        assert_eq!(
            submission_health_issues(&submitted, &HashMap::new(), None).len(),
            1
        );
        submitted.get_mut(&key).unwrap().check_error = None;
        assert!(submission_health_issues(&submitted, &HashMap::new(), None).is_empty());
    }

    #[test]
    fn failed_send_response_keeps_signed_upgrade_transaction_for_confirmation() {
        let key = Pubkey::new_unique();
        let signature = Signature::default();
        let mut submitted = HashMap::new();
        let error = record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            7,
            Pubkey::new_unique(),
            signature,
            Err("RPC response lost".into()),
        );
        assert!(error.unwrap().contains("response lost"));
        let tracked = &submitted[&key];
        assert_eq!(tracked.signature, signature);
        assert_eq!(tracked.proposal_id, 7);
        assert!(tracked.uncertain);
        assert!(tracked.last_checked.elapsed() >= SUBMISSION_CHECK_INTERVAL);
    }

    #[test]
    fn confirmation_failure_survives_new_submission_until_rechecked() {
        let key = Pubkey::new_unique();
        let mut submitted = HashMap::new();
        let subject = Pubkey::new_unique();
        let first_signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Ack,
            7,
            subject,
            first_signature,
            Ok(first_signature),
        );
        submitted.get_mut(&key).unwrap().check_error = Some("status RPC failed".into());
        assert_eq!(
            submission_health_issues(&submitted, &HashMap::new(), None).len(),
            1
        );

        let cancel_signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            7,
            subject,
            cancel_signature,
            Ok(cancel_signature),
        );
        assert_eq!(
            submitted[&key].check_error.as_deref(),
            Some("status RPC failed")
        );
        assert_eq!(
            submission_health_issues(&submitted, &HashMap::new(), None)[0].reason,
            "confirmation_unavailable"
        );
        submitted.get_mut(&key).unwrap().check_error = None;
        assert!(submission_health_issues(&submitted, &HashMap::new(), None).is_empty());
        assert_eq!(
            submission_health_issues(
                &submitted,
                &HashMap::new(),
                Some("submission poller stopped")
            )[0]
            .reason,
            "confirmation_unavailable"
        );
    }

    #[test]
    fn upgrade_cancel_warning_survives_resends_and_failed_status() {
        let key = Pubkey::new_unique();
        let subject = Pubkey::new_unique();
        let old = Instant::now() - CANCEL_CONFIRMATION_WARN_AFTER - Duration::from_millis(1);
        let mut submitted = HashMap::new();
        let mut failed_cancel_since = HashMap::new();
        let first_signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            7,
            subject,
            first_signature,
            Ok(first_signature),
        );
        submitted.get_mut(&key).unwrap().first_cancel_at = Some(old);
        let retry_signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            7,
            subject,
            retry_signature,
            Ok(retry_signature),
        );
        assert_eq!(submitted[&key].first_cancel_at, Some(old));
        assert!(submitted[&key].at.elapsed() < RESUBMIT_AFTER);
        assert_eq!(
            submission_health_issues(&submitted, &failed_cancel_since, None)[0].reason,
            "cancel_unconfirmed"
        );

        failed_cancel_since.insert(
            key,
            submitted.remove(&key).unwrap().first_cancel_at.unwrap(),
        );
        assert_eq!(
            submission_health_issues(&submitted, &failed_cancel_since, None)[0].reason,
            "cancel_unconfirmed"
        );
        let recovery_signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            7,
            subject,
            recovery_signature,
            Ok(recovery_signature),
        );
        apply_failed_cancel_age(
            &mut failed_cancel_since,
            &mut submitted,
            key,
            Action::Cancel,
        );
        assert!(failed_cancel_since.is_empty());
        assert_eq!(submitted[&key].first_cancel_at, Some(old));
        assert_eq!(
            submission_health_issues(&submitted, &failed_cancel_since, None)[0].reason,
            "cancel_unconfirmed"
        );
        retain_cancel_age_before_ack(&mut failed_cancel_since, &submitted, key, Action::Ack);
        let ack_signature = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Ack,
            7,
            subject,
            ack_signature,
            Ok(ack_signature),
        );
        apply_failed_cancel_age(&mut failed_cancel_since, &mut submitted, key, Action::Ack);
        assert_eq!(failed_cancel_since.get(&key), Some(&old));
        assert_eq!(
            submission_health_issues(&submitted, &failed_cancel_since, None)[0].reason,
            "cancel_unconfirmed"
        );
        failed_cancel_since.remove(&key); // The Ack's confirmed account effect resolves the old alarm.
        submitted.clear();
        assert!(submission_health_issues(&submitted, &failed_cancel_since, None).is_empty());
    }

    #[test]
    fn failed_upgrade_cancel_alarm_survives_execution_and_epoch_skew() {
        let key = Pubkey::new_unique();
        let old = Instant::now() - CANCEL_CONFIRMATION_WARN_AFTER - Duration::from_millis(1);
        let mut failed = HashMap::from([(key, old)]);
        let executed = view(2, [7; 32], [0; 32], 0);
        assert_eq!(decide(&executed, &HashMap::new(), 31, 0, 0, 0), None);
        clear_failed_cancel_if_cancelled(&mut failed, &key, executed.status);
        assert_eq!(
            submission_health_issues(&HashMap::new(), &failed, None)[0].reason,
            "cancel_unconfirmed"
        );

        let mut ahead = view(STATUS_PENDING, [7; 32], [0; 32], 0);
        ahead.expected_execution_epoch = 1;
        assert_eq!(decide(&ahead, &HashMap::new(), 31, 0, 0, 0), None);
        clear_failed_cancel_if_cancelled(&mut failed, &key, ahead.status);
        assert_eq!(failed.get(&key), Some(&old));

        clear_failed_cancel_if_cancelled(&mut failed, &key, STATUS_CANCELLED);
        assert!(submission_health_issues(&HashMap::new(), &failed, None).is_empty());
    }

    #[test]
    fn blockhash_context_must_not_precede_account_snapshot() {
        assert_eq!(non_regressing_slot(100, 100).unwrap(), 100);
        assert_eq!(non_regressing_slot(100, 101).unwrap(), 101);
        assert!(non_regressing_slot(101, 100)
            .unwrap_err()
            .starts_with("rpc_context_behind_snapshot:"));
    }

    #[test]
    fn confirmed_slot_wakes_only_proposals_from_that_slot_or_earlier() {
        let mut pending = HashMap::new();
        let later = Pubkey::new_unique();
        let earlier = Pubkey::new_unique();
        for (key, slot) in [(earlier, 100), (later, 101)] {
            pending.insert(
                key,
                PendingFeed {
                    stamp: FeedStamp {
                        callback_unix_ns: None,
                        receiver_unix_ns: None,
                        slot: Some(slot),
                        worker_unix_ns: String::new(),
                    },
                    due: Instant::now() + Duration::from_secs(1),
                    first_seen: Instant::now(),
                },
            );
        }
        assert_eq!(wake_pending_on_confirmed_slot(&mut pending, 99), 0);
        assert_eq!(wake_pending_on_confirmed_slot(&mut pending, 100), 1);
        assert!(pending[&earlier].due <= Instant::now());
        assert!(pending[&later].due > Instant::now());
        assert_eq!(wake_pending_on_confirmed_slot(&mut pending, 100), 0);
    }

    #[test]
    fn health_states_classify_faults_and_record_recovery() {
        let error = "RPC failed for url (https://user:pass@rpc.example/v1?api-key=secret): retry";
        let safe = redact_urls(error);
        assert!(!safe.contains("secret"));
        assert!(!safe.contains("pass"));
        assert!(safe.contains("[redacted-url]"));
        assert_eq!(
            health_reason("guardian_mismatch: wrong guardian key"),
            "guardian_mismatch"
        );
        assert_eq!(
            health_reason("rpc_unavailable: connection refused"),
            "rpc_unavailable"
        );
        assert_eq!(health_reason("unclassified error"), "reconcile_failed");
        let mut reporter = HealthReporter::new(None);
        reporter.publish("degraded", "fees_exhausted", "zero balance", Duration::ZERO);
        assert_eq!(reporter.last_state.as_ref().unwrap().status, "degraded");
        assert!(reporter.last_ready_unix_ns.is_none());
        reporter.publish("ready", "ok", "funded", Duration::from_millis(5));
        assert_eq!(reporter.last_state.as_ref().unwrap().status, "ready");
        assert!(reporter.last_ready_unix_ns.is_some());
    }

    fn view(status: u8, hash: [u8; 32], ack_hash: [u8; 32], ack_expiry_slot: u64) -> ProposalView {
        ProposalView {
            status,
            id: 7,
            buffer: Pubkey::new_unique(),
            spill: Pubkey::new_unique(),
            eta_slot: 30,
            buffer_hash: hash,
            ack_hash,
            ack_expiry_slot,
            ack_epoch: 0,
            expected_execution_epoch: 0,
        }
    }

    #[test]
    fn superseded_ack_requires_a_signature_slot_before_a_matching_account_witness() {
        let pending = view(STATUS_PENDING, [7; 32], [7; 32], 99);
        let cancelled = view(STATUS_CANCELLED, [7; 32], [7; 32], 99);
        let mut ack = SupersededAck {
            key: Pubkey::new_unique(),
            proposal_id: 7,
            subject: Pubkey::new_unique(),
            at: Instant::now(),
            last_checked: Instant::now(),
            witnessed: Some(pending.clone()),
            witnessed_slot: Some(101),
            check_error: None,
        };
        assert_eq!(
            superseded_ack_witness(&ack, 100, 104, Some(cancelled.clone()), 0)
                .unwrap()
                .2,
            "confirmed_pre_cancel_snapshot"
        );
        assert_eq!(
            superseded_ack_witness(&ack, 102, 104, Some(cancelled.clone()), 0)
                .unwrap()
                .2,
            "confirmed_post_cancel_snapshot"
        );
        ack.witnessed = None;
        ack.witnessed_slot = None;
        assert_eq!(
            superseded_ack_witness(&ack, 102, 104, Some(cancelled.clone()), 0)
                .unwrap()
                .2,
            "confirmed_post_cancel_snapshot"
        );
        assert!(superseded_ack_witness(&ack, 105, 104, Some(cancelled.clone()), 0).is_none());
        assert!(superseded_ack_witness(&ack, 102, 104, Some(cancelled.clone()), 1).is_none());
        assert!(superseded_ack_witness(
            &ack,
            102,
            104,
            Some(view(STATUS_CANCELLED, [7; 32], [8; 32], 99)),
            0
        )
        .is_none());
        let mut wrong_id = cancelled;
        wrong_id.id = 8;
        assert!(superseded_ack_witness(&ack, 102, 104, Some(wrong_id), 0).is_none());
    }

    fn decide_test(
        p: &ProposalView,
        approved: &HashMap<u64, Approval>,
        now: u64,
        authority: u64,
        floor: u64,
    ) -> Option<Action> {
        super::decide(p, approved, now, authority, floor, 0)
    }

    #[test]
    fn policy_rejects_unknown_top_level_and_approval_fields() {
        let base = r#"{"rpc_url":"http://127.0.0.1:8899","timelock_program":"x","config_account":"x","guardian_keypair":"x","approved_proposals":[]}"#;
        assert!(serde_json::from_str::<PolicyFile>(base).is_ok());
        let typo = base.replace("\"approved_proposals\"", "\"aproved_proposals\"");
        assert!(serde_json::from_str::<PolicyFile>(&typo).is_err());
        let with_approval = base.replace(
            "[]",
            r#"[{"id":1,"buffer_hash":"00","expected_execution_epoch":0,"expires_at_slot":1,"reviw_seconds":0}]"#,
        );
        assert!(serde_json::from_str::<PolicyFile>(&with_approval).is_err());
    }

    #[test]
    fn policy_rejects_two_upgrade_approvals_in_one_epoch() {
        let entries = [
            PolicyApproval {
                id: 1,
                buffer_hash: "00".repeat(32),
                expected_execution_epoch: 7,
                expires_at_slot: 100,
                review_seconds: 0,
            },
            PolicyApproval {
                id: 2,
                buffer_hash: "11".repeat(32),
                expected_execution_epoch: 7,
                expires_at_slot: 100,
                review_seconds: 0,
            },
        ];
        assert!(super::parse_approvals(&entries)
            .unwrap_err()
            .contains("same execution epoch"));
    }

    fn encode(config: &Pubkey, p: &ProposalView) -> Vec<u8> {
        let mut data = vec![0; PROPOSAL_LEN];
        data[0] = PROPOSAL_TAG;
        data[2] = p.status;
        data[3..35].copy_from_slice(config.as_ref());
        data[35..43].copy_from_slice(&p.id.to_le_bytes());
        data[43..75].copy_from_slice(p.buffer.as_ref());
        data[75..107].copy_from_slice(p.spill.as_ref());
        data[107..115].copy_from_slice(&p.eta_slot.to_le_bytes());
        data[123..155].copy_from_slice(&p.buffer_hash);
        data[155..187].copy_from_slice(&p.ack_hash);
        data[187..195].copy_from_slice(&p.ack_expiry_slot.to_le_bytes());
        data[195..203].copy_from_slice(&p.ack_epoch.to_le_bytes());
        data[203..211].copy_from_slice(&p.expected_execution_epoch.to_le_bytes());
        data
    }

    #[test]
    fn decodes_proposals_for_config_only() {
        let config = Pubkey::new_unique();
        let p = view(STATUS_PENDING, [7; 32], [7; 32], 99);
        let mut data = encode(&config, &p);
        assert_eq!(decode_proposal(&data, &config).unwrap(), Some(p.clone()));
        data[2] = STATUS_CANCELLED;
        assert_eq!(
            decode_proposal(&data, &config).unwrap().unwrap().status,
            STATUS_CANCELLED
        );
        assert_eq!(decode_proposal(&data, &Pubkey::new_unique()).unwrap(), None);
        assert_eq!(
            decode_proposal(&data[..PROPOSAL_LEN - 1], &config).unwrap(),
            None
        );
        // Earlier layouts are not misread.
        assert_eq!(decode_proposal(&data[..155], &config).unwrap(), None);
        assert_eq!(decode_proposal(&data[..195], &config).unwrap(), None);
        data[0] = 0;
        assert_eq!(decode_proposal(&data, &config).unwrap(), None);
    }

    #[test]
    fn upgrade_review_waits_and_restarts_when_approval_changes() {
        let proposal = Pubkey::new_unique();
        let now = Instant::now();
        let mut seen = HashMap::new();
        let approval = Approval {
            buffer_hash: [1; 32],
            expected_execution_epoch: 0,
            expires_at_slot: 1000,
            review_seconds: 60,
        };
        assert!(!upgrade_review_ready(&mut seen, proposal, approval, now));
        assert!(!upgrade_review_ready(
            &mut seen,
            proposal,
            approval,
            now + Duration::from_secs(59)
        ));
        assert!(upgrade_review_ready(
            &mut seen,
            proposal,
            approval,
            now + Duration::from_secs(60)
        ));
        let changed = Approval {
            buffer_hash: [2; 32],
            ..approval
        };
        assert!(!upgrade_review_ready(
            &mut seen,
            proposal,
            changed,
            now + Duration::from_secs(60)
        ));
    }

    #[test]
    fn decision_acks_approved_and_cancels_unapproved() {
        let good = [1u8; 32];
        let bad = [2u8; 32];
        let approved = HashMap::from([(
            7,
            Approval {
                buffer_hash: good,
                expected_execution_epoch: 0,
                expires_at_slot: 1000,
                review_seconds: 0,
            },
        )]);
        // Unapproved pending: cancel, even if an Ack exists (policy revoked).
        assert_eq!(
            decide_test(&view(STATUS_PENDING, bad, [0; 32], 0), &approved, 0, 0, 0),
            Some(Action::Cancel)
        );
        assert_eq!(
            decide_test(&view(STATUS_PENDING, bad, bad, 500), &approved, 10, 0, 0),
            Some(Action::Cancel)
        );
        let too_early_expiry = HashMap::from([(
            7,
            Approval {
                expires_at_slot: 20,
                ..approved[&7]
            },
        )]);
        assert_eq!(
            decide_test(
                &view(STATUS_PENDING, good, [0; 32], 0),
                &too_early_expiry,
                10,
                0,
                0
            ),
            Some(Action::Cancel)
        );
        assert!(!super::ack_window_open(10, 100));
        assert!(super::ack_window_open(68, 100));
        // Approved, not yet acked: ack.
        assert_eq!(
            decide_test(&view(STATUS_PENDING, good, [0; 32], 0), &approved, 0, 0, 0),
            Some(Action::Ack)
        );
        // Approved with a valid Ack: nothing to do (also on the expiry slot itself).
        let acked = view(STATUS_PENDING, good, good, 500);
        assert_eq!(decide_test(&acked, &approved, 499, 0, 0), None);
        assert_eq!(decide_test(&acked, &approved, 500, 0, 0), None);
        // Expired Ack: re-ack.
        assert_eq!(decide_test(&acked, &approved, 501, 0, 0), Some(Action::Ack));
        // Rotation invalidates an Ack even before its expiry slot.
        assert_eq!(decide_test(&acked, &approved, 499, 1, 0), Some(Action::Ack));
        assert_eq!(
            decide_test(&acked, &approved, 1001, 0, 0),
            Some(Action::Cancel)
        );
        assert_eq!(
            decide_test(&acked, &approved, 499, 0, 8),
            Some(Action::Cancel)
        );
        let mut repost = view(STATUS_PENDING, good, [0; 32], 0);
        repost.id = 8;
        assert_eq!(
            decide_test(&repost, &approved, 499, 0, 0),
            Some(Action::Cancel)
        );
        let mut wrong_base = view(STATUS_PENDING, good, [0; 32], 0);
        wrong_base.expected_execution_epoch = 1;
        // A lagging config RPC must not cause an irreversible false cancellation.
        assert_eq!(decide_test(&wrong_base, &approved, 499, 0, 0), None);
        assert_eq!(
            super::decide(&wrong_base, &approved, 499, 0, 0, 2),
            Some(Action::Cancel)
        );
        // Ack recorded for another hash does not count.
        assert_eq!(
            decide_test(&view(STATUS_PENDING, good, bad, 500), &approved, 0, 0, 0),
            Some(Action::Ack)
        );
        // Terminal proposals: never act.
        for status in [STATUS_CANCELLED, 2] {
            assert_eq!(
                decide_test(&view(status, bad, [0; 32], 0), &approved, 0, 0, 0),
                None
            );
            assert_eq!(
                decide_test(&view(status, good, [0; 32], 0), &approved, 0, 0, 0),
                None
            );
        }
    }

    #[test]
    fn confirmation_requires_onchain_effect() {
        let h = [3u8; 32];
        assert!(!Action::Ack.took_effect(&view(STATUS_PENDING, h, [0; 32], 0), 0));
        assert!(Action::Ack.took_effect(&view(STATUS_PENDING, h, h, 10), 0));
        assert!(!Action::Ack.took_effect(&view(STATUS_PENDING, h, h, 10), 1));
        assert!(!Action::Ack.took_effect(&view(STATUS_CANCELLED, h, h, 10), 0));
        assert!(replayed_action_took_effect(
            Action::Ack,
            &view(STATUS_CANCELLED, h, h, 10),
            0
        ));
        assert!(Action::Ack.took_effect(&view(STATUS_EXECUTED, h, h, 10), 1));
        assert!(!Action::Ack.took_effect(&view(STATUS_EXECUTED, h, [0; 32], 10), 0));
        assert!(!Action::Ack.took_effect(&view(STATUS_EXECUTED, h, h, 0), 0));
        assert!(!Action::Cancel.took_effect(&view(STATUS_PENDING, h, h, 10), 0));
        assert!(Action::Cancel.took_effect(&view(STATUS_CANCELLED, h, [0; 32], 0), 0));
    }

    #[test]
    fn instructions_match_timelock_layout() {
        let (program, config, guardian, proposal, target) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let p = view(STATUS_PENDING, [9; 32], [0; 32], 0);
        let ack = ack_instruction(&program, &config, &guardian, &proposal, &p, 900);
        let mut data = vec![IX_ACK];
        data.extend_from_slice(&7u64.to_le_bytes());
        data.extend_from_slice(&[9; 32]);
        data.extend_from_slice(&900u64.to_le_bytes());
        assert_eq!(ack.data, data);
        assert_eq!(
            ack.accounts,
            vec![
                AccountMeta::new_readonly(guardian, true),
                AccountMeta::new(config, false),
                AccountMeta::new(proposal, false),
            ]
        );
        let cancel = cancel_instruction(&program, &config, &guardian, &proposal, &p, &target);
        assert_eq!(cancel.data, vec![IX_CANCEL]);
        assert_eq!(cancel.accounts.len(), 7);
        assert!(cancel.accounts[0].is_signer && cancel.accounts[0].pubkey == guardian);
        assert_eq!(cancel.accounts[3].pubkey, p.buffer);
        assert_eq!(cancel.accounts[4].pubkey, p.spill);
    }

    /// Guards against layout drift between the worker and the onchain program.
    #[test]
    fn layout_matches_program_crate() {
        assert_eq!(PROPOSAL_LEN, gf_timelock::PROPOSAL_LEN);
        assert_eq!(CONFIG_LEN, gf_timelock::CONFIG_LEN);
        assert_eq!(IX_VETO_RECOVERY, gf_timelock::IX_VETO_RECOVERY);
        let config = Pubkey::new_unique();
        let p = view(STATUS_PENDING, [5; 32], [6; 32], 1234);
        let onchain = gf_timelock::Proposal::unpack(&encode(&config, &p)).unwrap();
        assert_eq!(onchain.config, config);
        assert_eq!(onchain.id, p.id);
        assert_eq!(onchain.buffer, p.buffer);
        assert_eq!(onchain.spill, p.spill);
        assert_eq!(onchain.buffer_hash, p.buffer_hash);
        assert_eq!(onchain.ack_hash, p.ack_hash);
        assert_eq!(onchain.ack_expiry_slot, p.ack_expiry_slot);
        assert_eq!(onchain.ack_epoch, p.ack_epoch);
        assert_eq!(onchain.expected_execution_epoch, p.expected_execution_epoch);
    }

    #[test]
    fn recovery_layout_and_veto_instruction_match_onchain_program() {
        let guardian = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let program = Pubkey::new_unique();
        let target = Pubkey::new_unique();
        let pending_guardian = Pubkey::new_unique();
        let state = gf_timelock::Config {
            bump: 1,
            auth_bump: 2,
            proposer: Pubkey::new_unique(),
            guardian,
            target,
            delay_slots: 30,
            next_id: 0,
            recovery: [Pubkey::new_unique(); 3],
            authority_epoch: 0,
            last_rotation_slot: 0,
            min_executable_id: 0,
            execution_epoch: 0,
            recovery_delay_slots: 60,
            next_recovery_nonce: 8,
            pending_nonce: 7,
            pending_ready_slot: 1234,
            pending_epoch: 0,
            pending_proposer: Pubkey::new_unique(),
            pending_guardian,
            pending_recovery: [Pubkey::new_unique(); 3],
            pending_active: true,
            recovery_cooldown_until: 0,
        };
        let mut bytes = vec![0; CONFIG_LEN];
        state.pack(&mut bytes);
        assert_eq!(bytes[0], CONFIG_TAG);
        let recovery = recovery_view(&bytes).unwrap();
        assert!(recovery.active);
        assert_eq!(recovery.nonce, 7);
        assert_eq!(recovery.ready_slot, 1234);
        assert_eq!(recovery.guardian, guardian);
        let ix = veto_recovery_instruction(&program, &config, &guardian, 7);
        assert_eq!(ix.program_id, program);
        assert_eq!(
            ix.data,
            [
                vec![gf_timelock::IX_VETO_RECOVERY],
                7_u64.to_le_bytes().to_vec()
            ]
            .concat()
        );
        assert_eq!(ix.accounts.len(), 2);
        assert_eq!(ix.accounts[0], AccountMeta::new(config, false));
        assert_eq!(ix.accounts[1], AccountMeta::new_readonly(guardian, true));
    }
}
