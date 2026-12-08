//! Token-2022 transfer-fee change adapter for the same guardian process.
//! It owns its RPC loop so fee scans cannot block upgrade decisions.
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
use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc, Mutex, RwLock,
    },
    thread,
    time::{Duration, Instant},
};

const CONFIG_TAG: u8 = 0xE1;
const PROPOSAL_TAG: u8 = 0xE2;
const CONFIG_LEN: usize = 412;
const PROPOSAL_LEN: usize = 77;
const STATUS_PENDING: u8 = 0;
const STATUS_CANCELLED: u8 = 1;
const STATUS_EXECUTED: u8 = 2;
const RELEASED_CONFIG_TAG: u8 = 0xEF;
const RELEASED_CONFIG_ERROR: &str =
    "fee authority was returned; remove or replace this policy adapter";
const SCAN_INTERVAL: Duration = Duration::from_secs(3);
const CHECK_INTERVAL: Duration = Duration::from_millis(250);
const REPLAY_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const CONFIRMATION_RPC_ERROR_RETRY: Duration = Duration::from_secs(1);
const CONFIRMATION_WORKERS: usize = 4;
const RETRY_AFTER: Duration = Duration::from_secs(3);
const CANCEL_CONFIRMATION_WARN_AFTER: Duration = crate::cancel_replay::WARN_AFTER;
const INSPECT_BATCH_SIZE: usize = 32;
const EVENT_COALESCE_WAIT: Duration = Duration::from_millis(3);
#[cfg(feature = "test-hooks")]
static FEE_POLLER_TEST_EXITED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FeeGuardFile {
    pub program: String,
    pub config_account: String,
    pub mint: String,
    #[serde(default)]
    pub guardian_keypair: Option<String>,
    #[serde(default)]
    pub approved_changes: Vec<FeeApproval>,
    #[serde(default)]
    pub approved_recoveries: Vec<FeeRecoveryApproval>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FeeRecoveryApproval {
    pub kind: String,
    pub nonce: u64,
    pub replacement: String,
    pub expires_at_slot: u64,
    #[serde(default)]
    pub council: Option<[String; 3]>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FeeApproval {
    pub id: u64,
    pub basis_points: u16,
    pub maximum_fee: u64,
    pub expires_at_slot: u64,
    #[serde(default)]
    pub review_seconds: u64,
}

fn fee_review_ready(
    seen: &mut HashMap<Pubkey, (FeeApproval, String, Instant)>,
    proposal: Pubkey,
    approval: &FeeApproval,
    policy_raw: &str,
    now: Instant,
) -> bool {
    if seen.len() > 4096 {
        seen.retain(|_, (_, _, started)| {
            now.saturating_duration_since(*started) < Duration::from_secs(86_400)
        });
        if seen.len() > 4096 {
            seen.clear();
        }
    }
    let review = seen
        .entry(proposal)
        .or_insert_with(|| (approval.clone(), policy_raw.to_owned(), now));
    if review.0 != *approval || review.1 != policy_raw {
        *review = (approval.clone(), policy_raw.to_owned(), now);
    }
    now.saturating_duration_since(review.2) >= Duration::from_secs(approval.review_seconds)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeIdentity {
    pub program: String,
    pub config_account: String,
    pub mint: String,
    pub guardian_keypair: Option<String>,
}

impl From<&FeeGuardFile> for FeeIdentity {
    fn from(value: &FeeGuardFile) -> Self {
        Self {
            program: value.program.clone(),
            config_account: value.config_account.clone(),
            mint: value.mint.clone(),
            guardian_keypair: value.guardian_keypair.clone(),
        }
    }
}

fn approvals(entries: &[FeeApproval]) -> Result<HashMap<u64, FeeApproval>, String> {
    let mut out = HashMap::new();
    for entry in entries {
        if entry.basis_points > 10_000
            || entry.expires_at_slot == 0
            || entry.review_seconds > 86_400
        {
            return Err(format!(
                "fee approval {} has invalid rate or expiry",
                entry.id
            ));
        }
        if out.insert(entry.id, entry.clone()).is_some() {
            return Err(format!("duplicate fee approval {}", entry.id));
        }
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct RecoveryApproval {
    replacement: Pubkey,
    expires_at_slot: u64,
    council: Option<[Pubkey; 3]>,
}

type RecoveryApprovalMap = HashMap<(bool, u64), RecoveryApproval>;

fn recovery_is_approved(
    approvals: &RecoveryApprovalMap,
    admin_recovery: bool,
    nonce: u64,
    replacement: Pubkey,
    council: [Pubkey; 3],
    ready_slot: u64,
) -> bool {
    approvals
        .get(&(admin_recovery, nonce))
        .is_some_and(|approved| {
            approved.replacement == replacement
                && approved.expires_at_slot >= ready_slot
                && (admin_recovery || approved.council == Some(council))
        })
}

fn recovery_approvals(entries: &[FeeRecoveryApproval]) -> Result<RecoveryApprovalMap, String> {
    let mut out = HashMap::new();
    for entry in entries {
        let admin = match entry.kind.as_str() {
            "admin" => true,
            "guardian" => false,
            _ => return Err("fee recovery approval kind must be admin or guardian".into()),
        };
        let replacement = Pubkey::from_str(&entry.replacement).map_err(|e| e.to_string())?;
        if replacement == Pubkey::default() || entry.expires_at_slot == 0 {
            return Err("fee recovery approval has invalid replacement or expiry".into());
        }
        let council = match (&entry.kind[..], &entry.council) {
            ("admin", None) => None,
            ("guardian", Some(keys)) => {
                let parsed = [
                    Pubkey::from_str(&keys[0]).map_err(|e| e.to_string())?,
                    Pubkey::from_str(&keys[1]).map_err(|e| e.to_string())?,
                    Pubkey::from_str(&keys[2]).map_err(|e| e.to_string())?,
                ];
                if parsed
                    .iter()
                    .any(|key| *key == Pubkey::default() || *key == replacement)
                    || parsed[0] == parsed[1]
                    || parsed[0] == parsed[2]
                    || parsed[1] == parsed[2]
                {
                    return Err(
                        "fee recovery approval council keys must be distinct and nonzero".into(),
                    );
                }
                Some(parsed)
            }
            _ => {
                return Err(
                    "guardian recovery requires exact council; admin recovery must omit it".into(),
                )
            }
        };
        if out
            .insert(
                (admin, entry.nonce),
                RecoveryApproval {
                    replacement,
                    expires_at_slot: entry.expires_at_slot,
                    council,
                },
            )
            .is_some()
        {
            return Err("duplicate fee recovery approval".into());
        }
    }
    Ok(out)
}

pub fn validate_guard_files(files: &[FeeGuardFile]) -> Result<(), String> {
    let mut mints = HashSet::new();
    let mut configs = HashSet::new();
    for file in files {
        let program = Pubkey::from_str(&file.program).map_err(|e| e.to_string())?;
        let config = Pubkey::from_str(&file.config_account).map_err(|e| e.to_string())?;
        let mint = Pubkey::from_str(&file.mint).map_err(|e| e.to_string())?;
        if Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0 != config {
            return Err(format!("fee config PDA mismatch for mint {mint}"));
        }
        if !mints.insert(mint) || !configs.insert((program, config)) {
            return Err(format!("duplicate fee guard for mint {mint}"));
        }
        approvals(&file.approved_changes)?;
        recovery_approvals(&file.approved_recoveries)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Ack,
    Cancel,
}
impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Cancel => "cancel",
        }
    }
}

fn action_took_effect(action: Action, proposal: Proposal) -> bool {
    match action {
        Action::Ack => {
            (proposal.status == STATUS_PENDING || proposal.status == STATUS_EXECUTED)
                && proposal.ack_expiry > 0
        }
        Action::Cancel => proposal.status == STATUS_CANCELLED,
    }
}

fn replayed_action_took_effect(action: Action, proposal: Proposal) -> bool {
    (action == Action::Ack && proposal.status == STATUS_CANCELLED && proposal.ack_expiry > 0)
        || action_took_effect(action, proposal)
}

#[derive(Clone, Copy)]
struct Config {
    guardian: Pubkey,
    mint: Pubkey,
    min_id: u64,
    epoch: u64,
    pending_recovery: Option<(u64, u64)>,
    pending_admin_recovery: bool,
    pending_replacement: Pubkey,
    pending_council: [Pubkey; 3],
}

#[derive(Clone, Copy)]
struct Proposal {
    status: u8,
    id: u64,
    bps: u16,
    max: u64,
    eta: u64,
    ack_expiry: u64,
    epoch: u64,
}

#[derive(Clone, Copy)]
struct InspectTiming<'a> {
    snapshot_slot: u64,
    rpc_read_ms: f64,
    started: Instant,
    unix_ns: &'a str,
    origin: &'static str,
}

fn recovery_veto_instruction(
    program: Pubkey,
    config: Pubkey,
    guardian: Pubkey,
    nonce: u64,
    admin_recovery: bool,
) -> Instruction {
    Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta::new(config, false),
            AccountMeta::new_readonly(guardian, true),
        ],
        data: [
            &[if admin_recovery { 10 } else { 7 }][..],
            &nonce.to_le_bytes(),
        ]
        .concat(),
    }
}

fn fee_case(
    program: Pubkey,
    config: Pubkey,
    mint: Pubkey,
    proposal_key: Pubkey,
    proposal: Proposal,
    observed_slot: u64,
    action: Action,
    signature: Signature,
) -> crate::incident::CaseRecord {
    crate::incident::CaseRecord::confirmed(crate::incident::CaseInput {
        protocol: "token_2022",
        program,
        config,
        subject: mint,
        risk_type: "transfer_fee_change",
        proposal: proposal_key,
        proposal_id: proposal.id,
        observed_slot,
        action: action.label(),
        signature,
        proposal_eta_slot: proposal.eta,
        executed_after_ack: action == Action::Ack && proposal.status == STATUS_EXECUTED,
        details: json!({
            "proposal_status": proposal.status,
            "basis_points": proposal.bps,
            "maximum_fee": proposal.max,
            "authority_epoch": proposal.epoch,
            "ack_expiry_slot": proposal.ack_expiry,
        }),
    })
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn pubkey_from_pending_replacement(data: &[u8]) -> Result<Pubkey, String> {
    if data[243] == 0 {
        return Ok(Pubkey::default());
    }
    let offset = if data[260..292] == data[35..67] {
        292
    } else {
        260
    };
    Pubkey::try_from(&data[offset..offset + 32]).map_err(|e| e.to_string())
}

fn parse_config(
    account: &Account,
    program: Pubkey,
    key: Pubkey,
    mint: Pubkey,
) -> Result<Config, String> {
    let data = &account.data;
    if account.owner == program && data.len() == CONFIG_LEN && data[0] == RELEASED_CONFIG_TAG {
        return Err(RELEASED_CONFIG_ERROR.into());
    }
    if account.owner != program || data.len() != CONFIG_LEN || data[0] != CONFIG_TAG {
        return Err("fee config owner or layout invalid".into());
    }
    if Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0 != key {
        return Err("fee config PDA mismatch".into());
    }
    let config = Config {
        guardian: Pubkey::try_from(&data[35..67]).map_err(|e| e.to_string())?,
        mint: Pubkey::try_from(&data[67..99]).map_err(|e| e.to_string())?,
        min_id: u64_at(data, 115),
        epoch: u64_at(data, 123),
        pending_recovery: (data[243] != 0).then(|| (u64_at(data, 244), u64_at(data, 252))),
        pending_admin_recovery: data[243] != 0 && data[260..292] == data[35..67],
        pending_replacement: pubkey_from_pending_replacement(data)?,
        pending_council: [
            Pubkey::try_from(&data[292..324]).map_err(|e| e.to_string())?,
            Pubkey::try_from(&data[324..356]).map_err(|e| e.to_string())?,
            Pubkey::try_from(&data[356..388]).map_err(|e| e.to_string())?,
        ],
    };
    if config.mint != mint {
        return Err("fee config mint mismatch".into());
    }
    Ok(config)
}

fn parse_proposal(
    account: &Account,
    program: Pubkey,
    config: Pubkey,
    key: Pubkey,
) -> Result<Proposal, String> {
    let data = &account.data;
    if account.owner != program
        || data.len() != PROPOSAL_LEN
        || data[0] != PROPOSAL_TAG
        || &data[3..35] != config.as_ref()
    {
        return Err("fee proposal owner or layout invalid".into());
    }
    let id = u64_at(data, 35);
    if Pubkey::find_program_address(
        &[b"fee-proposal", config.as_ref(), &id.to_le_bytes()],
        &program,
    )
    .0 != key
    {
        return Err("fee proposal PDA mismatch".into());
    }
    Ok(Proposal {
        status: data[2],
        id,
        bps: u16::from_le_bytes(data[43..45].try_into().unwrap()),
        max: u64_at(data, 45),
        eta: u64_at(data, 53),
        ack_expiry: u64_at(data, 61),
        epoch: u64_at(data, 69),
    })
}

fn decide(
    p: Proposal,
    c: Config,
    approved: &HashMap<u64, FeeApproval>,
    slot: u64,
) -> Option<Action> {
    if p.status != STATUS_PENDING || p.epoch > c.epoch {
        return None;
    }
    let allowed = approved.get(&p.id).is_some_and(|a| {
        a.basis_points == p.bps && a.maximum_fee == p.max && slot.max(p.eta) <= a.expires_at_slot
    });
    if p.id < c.min_id || p.epoch < c.epoch || !allowed {
        return Some(Action::Cancel);
    }
    if p.ack_expiry >= slot && p.ack_expiry != 0 {
        return None;
    }
    Some(Action::Ack)
}

fn decide_with_validated_policy(
    path: &str,
    policy: &RwLock<ValidatedFeePolicy>,
    active_policy_raw: &RwLock<String>,
    proposal: Proposal,
    config: Config,
    slot: u64,
) -> Result<(Option<Action>, u64), InspectError> {
    let approved = current_approved_policy(path, policy, active_policy_raw)
        .map_err(InspectError::Retryable)?;
    Ok((
        decide(proposal, config, &approved.approvals, slot),
        approved
            .approvals
            .get(&proposal.id)
            .map_or(0, |a| a.expires_at_slot),
    ))
}

fn instruction(
    program: Pubkey,
    config: Pubkey,
    guardian: Pubkey,
    key: Pubkey,
    p: Proposal,
    action: Action,
    deadline: u64,
) -> Instruction {
    let mut data = vec![match action {
        Action::Ack => 2,
        Action::Cancel => 3,
    }];
    if action == Action::Ack {
        data.extend_from_slice(&p.id.to_le_bytes());
        data.extend_from_slice(&p.bps.to_le_bytes());
        data.extend_from_slice(&p.max.to_le_bytes());
        data.extend_from_slice(&deadline.to_le_bytes());
    }
    Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta::new_readonly(guardian, true),
            AccountMeta::new(config, false),
            AccountMeta::new(key, false),
        ],
        data,
    }
}

enum Message {
    Account(Pubkey),
    Config,
}

fn collect_account_batch(
    receiver: &mpsc::Receiver<Message>,
    first: Pubkey,
    queued_events: &AtomicUsize,
) -> (Vec<Pubkey>, bool) {
    queued_events.fetch_sub(1, Ordering::AcqRel);
    let mut keys = vec![first];
    let mut seen = HashSet::from([first]);
    let mut dequeued = 1;
    let collect_until = Instant::now() + EVENT_COALESCE_WAIT;
    while dequeued < INSPECT_BATCH_SIZE {
        let next = match receiver.try_recv() {
            Ok(message) => Some(message),
            Err(mpsc::TryRecvError::Empty) => receiver
                .recv_timeout(collect_until.saturating_duration_since(Instant::now()))
                .ok(),
            Err(_) => None,
        };
        match next {
            Some(Message::Account(key)) => {
                dequeued += 1;
                queued_events.fetch_sub(1, Ordering::AcqRel);
                if seen.insert(key) {
                    keys.push(key);
                }
            }
            Some(Message::Config) => {
                queued_events.fetch_sub(1, Ordering::AcqRel);
                return (keys, true);
            }
            None => break,
        }
    }
    (keys, false)
}

pub struct FeeHandle {
    sender: SyncSender<Message>,
    queued_events: Arc<AtomicUsize>,
    peak_queued_events: Arc<AtomicUsize>,
    owner_hex: String,
    config_hex: String,
    mint: String,
    health: Arc<Mutex<FeeHealth>>,
    policy: Arc<RwLock<ValidatedFeePolicy>>,
    rescan_requested: Arc<AtomicBool>,
    gap_recovery: Arc<Mutex<Option<FeeGapRecovery>>>,
    next_gap_epoch: AtomicU64,
    started: Instant,
}

#[derive(Clone, Default)]
struct ValidatedFeePolicy {
    raw: String,
    approvals: HashMap<u64, FeeApproval>,
    recovery_approvals: RecoveryApprovalMap,
}

fn current_approved_policy(
    path: &str,
    policy: &RwLock<ValidatedFeePolicy>,
    active_policy_raw: &RwLock<String>,
) -> Result<ValidatedFeePolicy, String> {
    let active = active_policy_raw
        .read()
        .map_err(|_| "active policy lock is unavailable".to_string())?;
    let accepted = policy
        .read()
        .map_err(|_| "fee policy lock is unavailable".to_string())?;
    if active.is_empty() {
        // The main worker rejected the on-disk policy. The configured guard
        // identity remains valid, but no approval may survive this condition.
        return Ok(ValidatedFeePolicy {
            raw: String::new(),
            approvals: HashMap::new(),
            recovery_approvals: HashMap::new(),
        });
    }
    let raw = crate::local_file::read_private(path)
        .map_err(|e| format!("cannot read fee policy: {e}"))?;
    if raw != accepted.raw || accepted.raw != *active {
        return Err("fee policy changed before main worker validated its revision".into());
    }
    Ok(accepted.clone())
}

struct FeeGapRecovery {
    epoch: u64,
    min_confirmed_slot: u64,
    scan_verified: bool,
}

impl FeeGapRecovery {
    fn accepts_scan_epoch(&self, epoch: Option<u64>) -> bool {
        epoch == Some(self.epoch)
    }
}

#[derive(Default)]
struct FeeHealth {
    released: bool,
    last_ok: Option<Instant>,
    last_progress: Option<Instant>,
    last_error: Option<String>,
    uncertain_submissions: usize,
    confirmation_rpc_errors: usize,
    confirmation_poller_disconnected: bool,
    confirmation_poller_exited: Arc<AtomicBool>,
    confirmation_poller_restarted_at: Option<Instant>,
    overdue_cancel_submissions: usize,
    cancel_replay_error: Option<String>,
    action_replay_error: Option<String>,
    replay_action_count: usize,
}

impl FeeHandle {
    pub fn start(
        rpc_url: String,
        policy_path: String,
        policy_raw: String,
        active_policy_raw: Arc<RwLock<String>>,
        guardian_path: &str,
        file: &FeeGuardFile,
        restored_cancels: HashMap<Pubkey, Instant>,
        restored_actions: Vec<crate::action_replay::Record>,
    ) -> Result<Self, String> {
        let program = Pubkey::from_str(&file.program).map_err(|e| e.to_string())?;
        let config = Pubkey::from_str(&file.config_account).map_err(|e| e.to_string())?;
        let mint = Pubkey::from_str(&file.mint).map_err(|e| e.to_string())?;
        if Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0 != config {
            return Err("fee config PDA mismatch".into());
        }
        let guardian = crate::local_file::read_keypair(guardian_path)?;
        let policy = Arc::new(RwLock::new(ValidatedFeePolicy {
            raw: policy_raw,
            approvals: approvals(&file.approved_changes)?,
            recovery_approvals: recovery_approvals(&file.approved_recoveries)?,
        }));
        let restored_action_count = restored_actions.len();
        let (sender, receiver) = mpsc::sync_channel(1024);
        let queued_events = Arc::new(AtomicUsize::new(0));
        let peak_queued_events = Arc::new(AtomicUsize::new(0));
        let worker_queued_events = Arc::clone(&queued_events);
        let (scan_sender, scan_receiver) = mpsc::sync_channel::<Option<(u64, u64)>>(1);
        // Keep scan results separate so the scan thread cannot keep the event
        // receiver alive after the FeeHandle is dropped.
        let (scan_result_sender, scan_result_receiver) = mpsc::sync_channel(1);
        let scan_rpc_url = rpc_url.clone();
        let scan_guardian = guardian.pubkey();
        thread::spawn(move || {
            let rpc = RpcClient::new_with_timeout_and_commitment(
                scan_rpc_url,
                Duration::from_secs(5),
                CommitmentConfig::confirmed(),
            );
            while let Ok(gap_request) = scan_receiver.recv() {
                let started = Instant::now();
                let confirmed_slot = gap_request.and_then(|_| {
                    rpc.get_slot_with_commitment(CommitmentConfig::confirmed())
                        .ok()
                });
                // A lagging RPC must not prevent acting on proposals it already
                // knows. Fall back to an unbounded scan for actions, but never
                // treat that snapshot as proof that the missing feed recovered.
                let result = read_pending_keys(
                    &rpc,
                    program,
                    config,
                    mint,
                    scan_guardian,
                    gap_request.map(|(_, minimum)| minimum),
                );
                let bounded_snapshot = result.as_ref().is_ok_and(|(_, _, bounded)| *bounded);
                let result = result.map(|(keys, recovery, _)| (keys, recovery));
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                if scan_result_sender
                    .send((
                        result,
                        elapsed_ms,
                        confirmed_slot,
                        bounded_snapshot,
                        gap_request.map(|(epoch, _)| epoch),
                    ))
                    .is_err()
                {
                    break;
                }
            }
        });
        let owner_hex = hex::encode(program.to_bytes());
        let config_hex = hex::encode(config.to_bytes());
        let mint_label = mint.to_string();
        let mut confirmation_poller = FeeConfirmationPoller::start(rpc_url.clone());
        let health = Arc::new(Mutex::new(FeeHealth {
            overdue_cancel_submissions: overdue_failed_cancel_count(&restored_cancels),
            replay_action_count: restored_action_count,
            confirmation_poller_exited: Arc::clone(&confirmation_poller.exited),
            ..FeeHealth::default()
        }));
        let thread_health = Arc::clone(&health);
        let gap_recovery = Arc::new(Mutex::new(None::<FeeGapRecovery>));
        let thread_gap_recovery = Arc::clone(&gap_recovery);
        let thread_policy = Arc::clone(&policy);
        let thread_active_policy_raw = Arc::clone(&active_policy_raw);
        let rescan_requested = Arc::new(AtomicBool::new(false));
        let thread_rescan_requested = Arc::clone(&rescan_requested);
        let confirmation_rpc_url = rpc_url.clone();
        thread::spawn(move || {
            let mut worker = FeeWorker {
                rpc: RpcClient::new_with_timeout_and_commitment(
                    rpc_url,
                    Duration::from_secs(5),
                    CommitmentConfig::confirmed(),
                ),
                program,
                config,
                mint,
                guardian,
                policy_path,
                policy: thread_policy,
                active_policy_raw: thread_active_policy_raw,
                submitted: HashMap::new(),
                review_started: HashMap::new(),
                replay_actions: restored_actions
                    .into_iter()
                    .map(|record| {
                        (
                            record.signature,
                            FeeReplayPending {
                                record,
                                checked: Instant::now() - REPLAY_CHECK_INTERVAL,
                                error: None,
                            },
                        )
                    })
                    .collect(),
                failed_cancel_since: restored_cancels,
                cancel_replay_error: None,
                action_replay_error: None,
                retry: HashMap::new(),
                recovery_veto: None,
            };
            println!(
                "{}",
                json!({"kind":"fee_guard_started", "config":config.to_string(), "mint":mint.to_string(), "started_unix_ns":crate::unix_ns(), "replayed_cancel_alarms":worker.failed_cancel_since.len()})
            );
            let mut last_scan = Instant::now() - SCAN_INTERVAL;
            let mut scan_inflight = false;
            let mut last_confirmation_restart = None;
            loop {
                match receiver.recv_timeout(Duration::from_millis(50)) {
                    Ok(Message::Account(key)) => {
                        let (keys, config_after_batch) =
                            collect_account_batch(&receiver, key, &worker_queued_events);
                        let inspect_keys: Vec<_> = keys
                            .into_iter()
                            .filter(|key| !confirming_cancel(worker.submitted.get(key)))
                            .collect();
                        for (key, result) in worker.inspect_batch(&inspect_keys, "event") {
                            if let Err(e) = result {
                                schedule_inspect_retry(&mut worker.retry, key, Instant::now(), &e);
                                eprintln!(
                                    "fee guard event {key}: {}",
                                    crate::redact_urls(&e.to_string())
                                );
                            }
                        }
                        if config_after_batch {
                            if let Err(error) = worker.inspect_recovery() {
                                eprintln!(
                                    "fee guard recovery event: {}",
                                    crate::redact_urls(&error)
                                );
                                if let Ok(mut health) = thread_health.lock() {
                                    health.last_error = Some(error);
                                }
                            }
                        }
                    }
                    Ok(Message::Config) => {
                        worker_queued_events.fetch_sub(1, Ordering::AcqRel);
                        if let Err(error) = worker.inspect_recovery() {
                            eprintln!("fee guard recovery event: {}", crate::redact_urls(&error));
                            if let Ok(mut health) = thread_health.lock() {
                                health.last_error = Some(error);
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                if let Ok((result, read_ms, confirmed_slot, bounded_snapshot, scan_epoch)) =
                    scan_result_receiver.try_recv()
                {
                    scan_inflight = false;
                    last_scan = Instant::now();
                    println!(
                        "{}",
                        json!({"kind":"fee_guard_scan_timing", "read_ms":read_ms, "ok":result.is_ok(), "pending_count":result.as_ref().map_or(0, |(keys, _)| keys.len())})
                    );
                    let success = run_scan_result(&mut worker, &thread_health, result);
                    if success {
                        if let Ok(mut gap) = thread_gap_recovery.lock() {
                            if let Some(state) = gap
                                .as_mut()
                                .filter(|state| state.accepts_scan_epoch(scan_epoch))
                            {
                                if confirmed_slot
                                    .is_some_and(|slot| slot >= state.min_confirmed_slot)
                                    && bounded_snapshot
                                {
                                    state.scan_verified = true;
                                    println!(
                                        "{}",
                                        json!({"kind":"fee_guard_feed_recovery", "stage":"scan_verified", "confirmed_slot":confirmed_slot, "min_confirmed_slot":state.min_confirmed_slot, "gap_epoch":state.epoch, "bounded_snapshot":bounded_snapshot, "observed_unix_ns":crate::unix_ns()})
                                    );
                                }
                            }
                        }
                    }
                }
                worker.check_submitted(&mut confirmation_poller);
                restart_confirmation_poller(
                    &mut confirmation_poller,
                    &confirmation_rpc_url,
                    &mut last_confirmation_restart,
                    &mut worker.submitted,
                );
                let ready: Vec<_> = worker
                    .retry
                    .iter()
                    .filter(|(_, (due, _))| due.elapsed() >= Duration::from_millis(100))
                    .map(|(key, _)| *key)
                    .collect();
                let mut retry_keys = Vec::new();
                let mut first_seen_by_key = HashMap::new();
                for key in ready.into_iter().take(4) {
                    let Some((_, first_seen)) = worker.retry.remove(&key) else {
                        continue;
                    };
                    retry_keys.push(key);
                    first_seen_by_key.insert(key, first_seen);
                }
                for (key, result) in worker.inspect_batch(&retry_keys, "retry") {
                    if let Err(e) = result {
                        let first_seen = first_seen_by_key[&key];
                        schedule_inspect_retry(&mut worker.retry, key, first_seen, &e);
                        eprintln!(
                            "fee guard retry {key}: {}",
                            crate::redact_urls(&e.to_string())
                        );
                    }
                }
                let requested = thread_rescan_requested.swap(false, Ordering::AcqRel);
                if requested && scan_inflight {
                    thread_rescan_requested.store(true, Ordering::Release);
                }
                if !scan_inflight && (requested || last_scan.elapsed() >= SCAN_INTERVAL) {
                    let min_slot = thread_gap_recovery.lock().ok().and_then(|gap| {
                        gap.as_ref()
                            .map(|state| (state.epoch, state.min_confirmed_slot))
                    });
                    match scan_sender.try_send(min_slot) {
                        Ok(()) => scan_inflight = true,
                        Err(error) => {
                            last_scan = Instant::now();
                            run_scan_result(
                                &mut worker,
                                &thread_health,
                                Err(format!("fee scan request unavailable: {error}")),
                            );
                        }
                    }
                }
                if let Ok(mut health) = thread_health.lock() {
                    refresh_fee_health(
                        &mut health,
                        &worker,
                        &confirmation_poller,
                        last_confirmation_restart,
                    );
                }
                if let Ok(mut gap) = thread_gap_recovery.lock() {
                    if gap.as_ref().is_some_and(|state| state.scan_verified)
                        && worker.submitted.is_empty()
                        && worker.replay_actions.is_empty()
                        && worker.retry.is_empty()
                        && worker.failed_cancel_since.is_empty()
                        && worker_queued_events.load(Ordering::Acquire) == 0
                    {
                        let completed_epoch = gap.take().map(|state| state.epoch);
                        println!(
                            "{}",
                            json!({"kind":"fee_guard_feed_recovery", "stage":"complete", "gap_epoch":completed_epoch, "observed_unix_ns":crate::unix_ns()})
                        );
                    }
                }
            }
        });
        Ok(Self {
            sender,
            queued_events,
            peak_queued_events,
            owner_hex,
            config_hex,
            mint: mint_label,
            health,
            policy,
            rescan_requested,
            gap_recovery,
            next_gap_epoch: AtomicU64::new(0),
            started: Instant::now(),
        })
    }

    pub fn on_event(&self, value: &Value) -> Result<(), String> {
        if self.is_released() {
            return Ok(());
        }
        if value["kind"] != "account" {
            return Ok(());
        }
        if value["owner_hex"].as_str() != Some(self.owner_hex.as_str()) {
            return Ok(());
        }
        let Some(data) = value["data_hex"].as_str() else {
            return Ok(());
        };
        if data.len() >= 488
            && (data.starts_with("e1") || data.starts_with("ef"))
            && value["pubkey_hex"].as_str() == Some(self.config_hex.as_str())
            && (data.starts_with("ef") || &data[486..488] == "01")
        {
            self.rescan_requested.store(true, Ordering::Release);
            let queued = self.queued_events.fetch_add(1, Ordering::AcqRel) + 1;
            if let Err(error) = self.sender.try_send(Message::Config) {
                self.queued_events.fetch_sub(1, Ordering::AcqRel);
                return Err(format!("fee recovery event queue unavailable: {error}"));
            }
            self.peak_queued_events.fetch_max(queued, Ordering::AcqRel);
            return Ok(());
        }
        if data.len() < 70 || !data.starts_with("e2") || data[6..70] != self.config_hex {
            return Ok(());
        }
        let key_bytes = hex::decode(
            value["pubkey_hex"]
                .as_str()
                .ok_or("fee event missing pubkey")?,
        )
        .map_err(|e| e.to_string())?;
        let key = Pubkey::try_from(key_bytes.as_slice()).map_err(|e| e.to_string())?;
        let worker_unix_ns = crate::unix_ns();
        let queued = self.queued_events.fetch_add(1, Ordering::AcqRel) + 1;
        if let Err(error) = self.sender.try_send(Message::Account(key)) {
            self.queued_events.fetch_sub(1, Ordering::AcqRel);
            return Err(format!("fee event queue unavailable: {error}"));
        }
        self.peak_queued_events.fetch_max(queued, Ordering::AcqRel);
        println!(
            "{}",
            json!({
                "kind":"fee_guard_event", "proposal":key.to_string(), "mint":self.mint,
                "callback_unix_ns":value["created_unix_ns"],
                "receiver_unix_ns":value["received_unix_ns"],
                "worker_unix_ns":worker_unix_ns,
                "event_slot":value["slot"],
                "queue_depth_after_enqueue":queued,
                "queue_peak":self.peak_queued_events.load(Ordering::Acquire),
            })
        );
        Ok(())
    }

    pub fn update(&self, file: &FeeGuardFile, raw: &str) -> Result<(), String> {
        let next = approvals(&file.approved_changes)?;
        let next_recoveries = recovery_approvals(&file.approved_recoveries)?;
        *self
            .policy
            .write()
            .map_err(|_| "fee policy lock is unavailable".to_string())? = ValidatedFeePolicy {
            raw: raw.to_owned(),
            approvals: next,
            recovery_approvals: next_recoveries,
        };
        self.rescan_requested.store(true, Ordering::Release);
        Ok(())
    }

    pub fn request_scan(&self) {
        self.rescan_requested.store(true, Ordering::Release);
    }

    pub fn request_gap_recovery(&self, min_confirmed_slot: u64) -> Result<(), String> {
        let epoch = self
            .next_gap_epoch
            .try_update(Ordering::AcqRel, Ordering::Acquire, |previous| {
                previous.checked_add(1)
            })
            .map_err(|_| "fee gap epoch overflow".to_string())?
            + 1;
        let mut gap = self
            .gap_recovery
            .lock()
            .map_err(|_| "fee gap recovery state is unavailable".to_string())?;
        let minimum = gap.as_ref().map_or(min_confirmed_slot, |state| {
            state.min_confirmed_slot.max(min_confirmed_slot)
        });
        *gap = Some(FeeGapRecovery {
            epoch,
            min_confirmed_slot: minimum,
            scan_verified: false,
        });
        self.rescan_requested.store(true, Ordering::Release);
        Ok(())
    }

    pub fn gap_recovery_complete(&self) -> bool {
        if self.is_released() {
            return true;
        }
        self.gap_recovery.lock().is_ok_and(|gap| gap.is_none())
    }

    pub fn is_released(&self) -> bool {
        self.health.lock().is_ok_and(|health| health.released)
    }

    pub fn health_issue(&self) -> Option<String> {
        let health = match self.health.lock() {
            Ok(health) => health,
            Err(_) => return Some("fee guard health state is unavailable".into()),
        };
        if health.released {
            return None;
        }
        if let Some(error) = &health.cancel_replay_error {
            return Some(error.clone());
        }
        if let Some(error) = &health.action_replay_error {
            return Some(error.clone());
        }
        if health.replay_action_count > 0 {
            return Some(format!(
                "fee guard is reconciling {} signed action(s) from before restart",
                health.replay_action_count
            ));
        }
        if let Some(error) = &health.last_error {
            return Some(error.clone());
        }
        if health.confirmation_poller_exited.load(Ordering::Acquire) {
            return Some("fee guard confirmation poller worker exited".into());
        }
        if health.confirmation_poller_disconnected {
            return Some("fee guard confirmation poller is disconnected".into());
        }
        if health
            .confirmation_poller_restarted_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
        {
            return Some("fee guard confirmation poller is recovering after restart".into());
        }
        if health.uncertain_submissions > 0 {
            return Some(format!(
                "fee guard is checking {} uncertain submission(s)",
                health.uncertain_submissions
            ));
        }
        if health.confirmation_rpc_errors > 0 {
            return Some(format!(
                "fee guard confirmation RPC failed for {} pending submission(s)",
                health.confirmation_rpc_errors
            ));
        }
        if health.overdue_cancel_submissions > 0 {
            return Some(format!(
                "fee guard has {} Cancel submission(s) without confirmed effect for at least {} seconds",
                health.overdue_cancel_submissions,
                CANCEL_CONFIRMATION_WARN_AFTER.as_secs()
            ));
        }
        if health
            .last_progress
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(5))
        {
            return Some("fee guard worker has not made progress for five seconds".into());
        }
        match self.gap_recovery.lock() {
            Ok(gap) => {
                if let Some(state) = gap.as_ref() {
                    return Some(format!(
                        "fee guard recovering missing feed events at confirmed slot {}",
                        state.min_confirmed_slot
                    ));
                }
            }
            Err(_) => return Some("fee gap recovery state is unavailable".into()),
        }
        match health.last_ok {
            Some(at) if at.elapsed() < Duration::from_secs(10) => None,
            Some(_) => Some("fee guard scan has not succeeded for ten seconds".into()),
            None if self.started.elapsed() < Duration::from_secs(3) => None,
            None => Some("fee guard is waiting for its first successful scan".into()),
        }
    }

    pub fn mint(&self) -> &str {
        &self.mint
    }

    pub fn approval_count(&self) -> Option<usize> {
        self.policy.read().ok().map(|policy| policy.approvals.len())
    }
}

struct Submitted {
    action: Action,
    signature: Signature,
    at: Instant,
    first_cancel_at: Option<Instant>,
    checked: Instant,
    uncertain: bool,
    confirmation_rpc_error: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ConfirmationCheck {
    key: Pubkey,
    signature: Signature,
    history: bool,
}

enum ConfirmationEvidence {
    Unconfirmed,
    Failed(String),
    Confirmed {
        signature_slot: u64,
        observed_slot: u64,
        account: Option<Account>,
    },
}

struct ConfirmationResult {
    check: ConfirmationCheck,
    evidence: Result<ConfirmationEvidence, ConfirmationRpcError>,
}

enum ConfirmationRpcError {
    Status(String),
    Account(String),
}

fn catch_confirmation_rpc<F>(operation: F) -> Result<ConfirmationEvidence, ConfirmationRpcError>
where
    F: FnOnce() -> Result<ConfirmationEvidence, ConfirmationRpcError>,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        Err(ConfirmationRpcError::Status(
            "confirmation worker panicked during RPC".into(),
        ))
    })
}

struct FeeConfirmationPoller {
    request: SyncSender<ConfirmationCheck>,
    result: Receiver<ConfirmationResult>,
    in_flight: HashSet<ConfirmationCheck>,
    disconnected_reported: bool,
    exited: Arc<AtomicBool>,
}

struct PollerExitSignal(Arc<AtomicBool>);

impl Drop for PollerExitSignal {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl FeeConfirmationPoller {
    fn start(rpc_url: String) -> Self {
        let (request, requests) = mpsc::sync_channel::<ConfirmationCheck>(32);
        let (results, result) = mpsc::sync_channel::<ConfirmationResult>(32);
        let requests = Arc::new(Mutex::new(requests));
        let exited = Arc::new(AtomicBool::new(false));
        for _ in 0..CONFIRMATION_WORKERS {
            let requests = Arc::clone(&requests);
            let results = results.clone();
            let rpc_url = rpc_url.clone();
            let thread_exited = Arc::clone(&exited);
            thread::spawn(move || {
                let _exit_signal = PollerExitSignal(Arc::clone(&thread_exited));
                let rpc = RpcClient::new_with_timeout_and_commitment(
                    rpc_url,
                    Duration::from_secs(5),
                    CommitmentConfig::confirmed(),
                );
                loop {
                    let check = match requests.lock() {
                        Ok(receiver) => {
                            let check = receiver.recv();
                            #[cfg(feature = "test-hooks")]
                            if check.is_ok()
                                && std::env::var("GUARDIAN_TEST_FEE_POLLER_EXIT_ONCE")
                                    .ok()
                                    .as_deref()
                                    == Some("1")
                                && !FEE_POLLER_TEST_EXITED.swap(true, Ordering::SeqCst)
                            {
                                // Panic while holding the shared receiver lock so all four
                                // test workers exit on poisoning and the result channel closes.
                                thread_exited.store(true, Ordering::Release);
                                panic!("test: fee confirmation poller exited after request");
                            }
                            check
                        }
                        Err(_) => break,
                    };
                    let Ok(check) = check else { break };
                    #[cfg(feature = "test-hooks")]
                    if std::env::var("GUARDIAN_TEST_FEE_POLLER_EXIT_ONCE")
                        .ok()
                        .as_deref()
                        == Some("partial")
                        && !FEE_POLLER_TEST_EXITED.swap(true, Ordering::SeqCst)
                    {
                        eprintln!("test: fee confirmation poller partially exited after request");
                        return;
                    }
                    let started = Instant::now();
                    #[cfg(feature = "test-hooks")]
                    crate::incident::pause_before_confirmation_once();
                    println!(
                        "{}",
                        json!({"kind":"fee_guard_confirmation_timing", "stage":"rpc_started",
                            "proposal":check.key.to_string(), "signature":check.signature.to_string(),
                            "observed_unix_ns":crate::unix_ns()})
                    );
                    let evidence = catch_confirmation_rpc(|| {
                        let status = (if check.history {
                            rpc.get_signature_statuses_with_history(&[check.signature])
                        } else {
                            rpc.get_signature_statuses(&[check.signature])
                        })
                        .map_err(|error| ConfirmationRpcError::Status(error.to_string()))?
                        .value
                        .into_iter()
                        .next()
                        .flatten()
                        .filter(|status| {
                            status.satisfies_commitment(CommitmentConfig::confirmed())
                        });
                        match status {
                            None => Ok(ConfirmationEvidence::Unconfirmed),
                            Some(status) if status.err.is_some() || status.status.is_err() => {
                                Ok(ConfirmationEvidence::Failed(format!(
                                    "{:?}",
                                    status.status.err().or(status.err)
                                )))
                            }
                            Some(status) => {
                                let response = rpc
                                    .get_account_with_commitment(
                                        &check.key,
                                        CommitmentConfig::confirmed(),
                                    )
                                    .map_err(|error| {
                                        ConfirmationRpcError::Account(error.to_string())
                                    })?;
                                Ok(ConfirmationEvidence::Confirmed {
                                    signature_slot: status.slot,
                                    observed_slot: response.context.slot,
                                    account: response.value,
                                })
                            }
                        }
                    });
                    let outcome = match &evidence {
                        Ok(ConfirmationEvidence::Unconfirmed) => "unconfirmed",
                        Ok(ConfirmationEvidence::Failed(_)) => "failed",
                        Ok(ConfirmationEvidence::Confirmed { .. }) => "confirmed_status",
                        Err(_) => "rpc_error",
                    };
                    println!(
                        "{}",
                        json!({"kind":"fee_guard_confirmation_timing", "stage":"rpc_finished",
                            "proposal":check.key.to_string(), "signature":check.signature.to_string(),
                            "outcome":outcome, "rpc_ms":started.elapsed().as_secs_f64()*1000.0,
                            "observed_unix_ns":crate::unix_ns()})
                    );
                    if results
                        .send(ConfirmationResult { check, evidence })
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        drop(results);
        Self {
            request,
            result,
            in_flight: HashSet::new(),
            disconnected_reported: false,
            exited,
        }
    }
}

fn restart_confirmation_poller(
    poller: &mut FeeConfirmationPoller,
    rpc_url: &str,
    last_restart: &mut Option<Instant>,
    submitted: &mut HashMap<Pubkey, Submitted>,
) -> bool {
    if !(poller.disconnected_reported || poller.exited.load(Ordering::Acquire))
        || last_restart.is_some_and(|at| at.elapsed() < Duration::from_secs(1))
    {
        return false;
    }
    let reason = if poller.disconnected_reported {
        "disconnect"
    } else {
        "worker exit"
    };
    for submission in submitted.values_mut() {
        submission.confirmation_rpc_error = true;
        submission.checked = Instant::now() - CONFIRMATION_RPC_ERROR_RETRY;
    }
    // The health snapshot retains the old generation's exit alarm until
    // refresh_fee_health atomically installs the new alarm and restart grace.
    *poller = FeeConfirmationPoller::start(rpc_url.to_owned());
    *last_restart = Some(Instant::now());
    eprintln!("fee guard confirmation poller restarted after {reason}");
    true
}

#[derive(Clone, Debug)]
enum InspectError {
    Retryable(String),
    Other(String),
}

impl From<String> for InspectError {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl From<&str> for InspectError {
    fn from(error: &str) -> Self {
        Self::Other(error.into())
    }
}

impl fmt::Display for InspectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retryable(error) | Self::Other(error) => error.fmt(formatter),
        }
    }
}

fn schedule_inspect_retry(
    retry: &mut HashMap<Pubkey, (Instant, Instant)>,
    key: Pubkey,
    first_seen: Instant,
    error: &InspectError,
) {
    if matches!(error, InspectError::Retryable(_)) && first_seen.elapsed() < Duration::from_secs(5)
    {
        retry.insert(key, (Instant::now(), first_seen));
    }
}

fn defer_for_submission(submitted: Option<&Submitted>, next: Action) -> bool {
    submitted.is_some_and(|previous| {
        previous.at.elapsed() < RETRY_AFTER
            && (previous.action == next || previous.action == Action::Cancel)
    })
}

fn confirming_cancel(submitted: Option<&Submitted>) -> bool {
    submitted.is_some_and(|previous| {
        previous.action == Action::Cancel && previous.at.elapsed() < RETRY_AFTER
    })
}

fn confirmation_check_due(submitted: &Submitted) -> bool {
    let interval = if submitted.confirmation_rpc_error {
        CONFIRMATION_RPC_ERROR_RETRY
    } else {
        CHECK_INTERVAL
    };
    submitted.checked.elapsed() >= interval
}

fn overdue_cancel_count(submitted: &HashMap<Pubkey, Submitted>) -> usize {
    submitted
        .values()
        .filter(|item| {
            item.action == Action::Cancel
                && item
                    .first_cancel_at
                    .is_some_and(|first| first.elapsed() >= CANCEL_CONFIRMATION_WARN_AFTER)
        })
        .count()
}

fn overdue_failed_cancel_count(failed_cancel_since: &HashMap<Pubkey, Instant>) -> usize {
    failed_cancel_since
        .values()
        .filter(|first| first.elapsed() >= CANCEL_CONFIRMATION_WARN_AFTER)
        .count()
}

fn record_submission(
    submitted: &mut HashMap<Pubkey, Submitted>,
    key: Pubkey,
    action: Action,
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
    let prior_confirmation_rpc_error = submitted
        .get(&key)
        .is_some_and(|previous| previous.confirmation_rpc_error);
    submitted.insert(
        key,
        Submitted {
            action,
            signature: signed_signature,
            at,
            first_cancel_at,
            checked: if prior_confirmation_rpc_error {
                at - CONFIRMATION_RPC_ERROR_RETRY
            } else if error.is_some() {
                at - CHECK_INTERVAL
            } else {
                at
            },
            uncertain: error.is_some(),
            confirmation_rpc_error: prior_confirmation_rpc_error,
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

struct FeeWorker {
    rpc: RpcClient,
    program: Pubkey,
    config: Pubkey,
    mint: Pubkey,
    guardian: Keypair,
    policy_path: String,
    policy: Arc<RwLock<ValidatedFeePolicy>>,
    active_policy_raw: Arc<RwLock<String>>,
    submitted: HashMap<Pubkey, Submitted>,
    review_started: HashMap<Pubkey, (FeeApproval, String, Instant)>,
    replay_actions: HashMap<Signature, FeeReplayPending>,
    failed_cancel_since: HashMap<Pubkey, Instant>,
    cancel_replay_error: Option<String>,
    action_replay_error: Option<String>,
    retry: HashMap<Pubkey, (Instant, Instant)>,
    recovery_veto: Option<(u64, Signature, Instant)>,
}

struct FeeReplayPending {
    record: crate::action_replay::Record,
    checked: Instant,
    error: Option<String>,
}

fn refresh_fee_health(
    health: &mut FeeHealth,
    worker: &FeeWorker,
    poller: &FeeConfirmationPoller,
    last_restart: Option<Instant>,
) {
    health.last_progress = Some(Instant::now());
    health.uncertain_submissions = worker
        .submitted
        .values()
        .filter(|submission| submission.uncertain)
        .count();
    health.confirmation_rpc_errors = worker
        .submitted
        .values()
        .filter(|submission| submission.confirmation_rpc_error)
        .count();
    health.confirmation_poller_disconnected = poller.disconnected_reported;
    health.confirmation_poller_exited = Arc::clone(&poller.exited);
    health.confirmation_poller_restarted_at = last_restart;
    health.overdue_cancel_submissions = overdue_cancel_count(&worker.submitted)
        + overdue_failed_cancel_count(&worker.failed_cancel_since);
    health.cancel_replay_error = worker.cancel_replay_error.clone();
    health.action_replay_error = worker.action_replay_error.clone();
    health.replay_action_count = worker.replay_actions.len();
}

fn run_scan_result(
    worker: &mut FeeWorker,
    health: &Mutex<FeeHealth>,
    keys: Result<(Vec<Pubkey>, Option<(u64, u64, bool, Pubkey, [Pubkey; 3])>), String>,
) -> bool {
    if keys
        .as_ref()
        .is_err_and(|error| error == RELEASED_CONFIG_ERROR)
    {
        match fee_release_finalized(worker) {
            Ok(true) => {
                if let Ok(mut state) = health.lock() {
                    if !state.released {
                        println!(
                            "{}",
                            json!({"kind":"fee_guard_released", "config":worker.config.to_string(), "mint":worker.mint.to_string(), "observed_unix_ns":crate::unix_ns()})
                        );
                    }
                    state.released = true;
                    state.last_error = None;
                    state.last_ok = Some(Instant::now());
                }
                return true;
            }
            Ok(false) => {
                if let Ok(mut state) = health.lock() {
                    state.last_error = Some("fee release observed but not finalized".into());
                }
                return false;
            }
            Err(error) => {
                if let Ok(mut state) = health.lock() {
                    state.last_error = Some(error.clone());
                }
                eprintln!("fee release finality check: {}", crate::redact_urls(&error));
                return false;
            }
        }
    }
    let result = keys.and_then(|(keys, recovery)| {
        let recovery_result = match recovery {
            Some((nonce, ready_slot, admin_recovery, replacement, council)) => {
                worker.veto_recovery(nonce, ready_slot, admin_recovery, replacement, council)
            }
            None => {
                worker.recovery_cleared();
                Ok(())
            }
        };
        let mut inspect_keys: Vec<_> = keys
            .into_iter()
            .filter(|key| !confirming_cancel(worker.submitted.get(key)))
            .collect();
        inspect_keys.extend(worker.failed_cancel_since.keys().copied());
        let mut seen = HashSet::new();
        inspect_keys.retain(|key| seen.insert(*key));
        let mut inspections: HashMap<_, _> = worker
            .inspect_batch(&inspect_keys, "scan")
            .into_iter()
            .collect();
        let proposals_result = inspect_proposals(inspect_keys, |key| {
            inspections
                .remove(&key)
                .expect("every scanned proposal has an inspection result")
                .map_err(|error| error.to_string())
        });
        recovery_result.and(proposals_result)
    });
    if let Ok(mut health) = health.lock() {
        match &result {
            Ok(()) => {
                health.last_ok = Some(Instant::now());
                health.last_error = None;
            }
            Err(error) => health.last_error = Some(error.clone()),
        }
    }
    let success = result.is_ok();
    if let Err(error) = result {
        eprintln!("fee guard scan: {}", crate::redact_urls(&error));
    }
    success
}

fn fee_release_finalized(worker: &FeeWorker) -> Result<bool, String> {
    let confirmed = worker
        .rpc
        .get_account_with_commitment(&worker.config, CommitmentConfig::confirmed())
        .map_err(|e| e.to_string())?
        .value
        .ok_or("released fee config missing at confirmed commitment")?;
    let finalized = worker
        .rpc
        .get_account_with_commitment(&worker.config, CommitmentConfig::finalized())
        .map_err(|e| e.to_string())?
        .value
        .ok_or("released fee config missing at finalized commitment")?;
    Ok(confirmed.owner == worker.program
        && finalized.owner == worker.program
        && confirmed.data == finalized.data
        && finalized.data.len() == CONFIG_LEN
        && finalized.data[0] == RELEASED_CONFIG_TAG
        && finalized.data[67..99] == worker.mint.to_bytes())
}

fn read_pending_keys(
    rpc: &RpcClient,
    program: Pubkey,
    config_key: Pubkey,
    mint: Pubkey,
    guardian: Pubkey,
    min_context_slot: Option<u64>,
) -> Result<
    (
        Vec<Pubkey>,
        Option<(u64, u64, bool, Pubkey, [Pubkey; 3])>,
        bool,
    ),
    String,
> {
    let account = rpc.get_account(&config_key).map_err(|e| e.to_string())?;
    let config = parse_config(&account, program, config_key, mint)?;
    if config.guardian != guardian {
        return Err("fee guardian key mismatch".into());
    }
    let filters = vec![
        RpcFilterType::DataSize(PROPOSAL_LEN as u64),
        RpcFilterType::Memcmp(Memcmp::new_raw_bytes(0, vec![PROPOSAL_TAG])),
        RpcFilterType::Memcmp(Memcmp::new_raw_bytes(2, vec![STATUS_PENDING])),
        RpcFilterType::Memcmp(Memcmp::new_raw_bytes(3, config_key.to_bytes().to_vec())),
    ];
    let scan = |min_context_slot| {
        rpc.get_program_accounts_with_config(
            &program,
            RpcProgramAccountsConfig {
                filters: Some(filters.clone()),
                account_config: RpcAccountInfoConfig {
                    encoding: Some(UiAccountEncoding::Base64),
                    commitment: Some(CommitmentConfig::confirmed()),
                    min_context_slot,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .map_err(|error| error.to_string())
    };
    let (accounts, bounded_snapshot) = match min_context_slot {
        Some(minimum) => match scan(Some(minimum)) {
            Ok(accounts) => (accounts, true),
            Err(_) => (scan(None)?, false),
        },
        None => (scan(None)?, false),
    };
    Ok((
        accounts.into_iter().map(|(key, _)| key).collect(),
        config.pending_recovery.map(|(nonce, ready)| {
            (
                nonce,
                ready,
                config.pending_admin_recovery,
                config.pending_replacement,
                config.pending_council,
            )
        }),
        bounded_snapshot,
    ))
}

fn inspect_proposals(
    keys: impl IntoIterator<Item = Pubkey>,
    mut inspect: impl FnMut(Pubkey) -> Result<(), String>,
) -> Result<(), String> {
    let mut first_error = None;
    let mut failures = 0;
    for key in keys {
        if let Err(error) = inspect(key) {
            eprintln!(
                "fee guard scan proposal {key}: {}",
                crate::redact_urls(&error)
            );
            failures += 1;
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(format!(
            "{failures} fee proposals failed inspection; first: {error}"
        )),
        None => Ok(()),
    }
}

impl FeeWorker {
    fn apply_replayed_action_check(&mut self, result: ConfirmationResult) {
        let signature = result.check.signature;
        let record = self.replay_actions[&signature].record.clone();
        if record.proposal != result.check.key {
            self.replay_actions.get_mut(&signature).unwrap().error =
                Some("replayed fee proposal mismatch".into());
            return;
        }
        let resolution = match result.evidence {
            Err(error) => {
                let detail = match error {
                    ConfirmationRpcError::Status(value) | ConfirmationRpcError::Account(value) => {
                        value
                    }
                };
                self.replay_actions.get_mut(&signature).unwrap().error = Some(detail);
                return;
            }
            Ok(ConfirmationEvidence::Unconfirmed) => return,
            Ok(ConfirmationEvidence::Failed(_)) => true,
            Ok(ConfirmationEvidence::Confirmed {
                signature_slot,
                observed_slot,
                account,
            }) => {
                if observed_slot < signature_slot {
                    self.replay_actions.get_mut(&signature).unwrap().error =
                        Some("replayed fee snapshot predates signature".into());
                    return;
                }
                let proposal = account.as_ref().and_then(|account| {
                    parse_proposal(account, self.program, self.config, record.proposal).ok()
                });
                let Some(proposal) = proposal else {
                    self.replay_actions.get_mut(&signature).unwrap().error =
                        Some("replayed fee proposal unavailable".into());
                    return;
                };
                let action = match record.action {
                    crate::action_replay::ActionKind::Ack => Action::Ack,
                    crate::action_replay::ActionKind::Cancel => Action::Cancel,
                };
                if proposal.id != record.proposal_id
                    || !replayed_action_took_effect(action, proposal)
                {
                    self.replay_actions.get_mut(&signature).unwrap().error =
                        Some("replayed fee action effect not visible".into());
                    return;
                }
                if let Err(error) = crate::incident::emit(fee_case(
                    self.program,
                    self.config,
                    self.mint,
                    record.proposal,
                    proposal,
                    observed_slot,
                    action,
                    signature,
                )) {
                    self.replay_actions.get_mut(&signature).unwrap().error = Some(error);
                    return;
                }
                if action == Action::Cancel {
                    self.failed_cancel_since.remove(&record.proposal);
                    self.record_cancel_resolution(record.proposal);
                }
                true
            }
        };
        if resolution {
            if let Err(error) = crate::action_replay::resolved(record.guard, signature) {
                self.action_replay_error = Some(error);
            } else {
                self.replay_actions.remove(&signature);
            }
        }
    }

    fn guard_id(&self) -> crate::cancel_replay::GuardId {
        crate::cancel_replay::GuardId {
            adapter: "fee",
            program: self.program,
            config: self.config,
            mint: Some(self.mint),
        }
    }

    fn record_cancel_resolution(&mut self, key: Pubkey) {
        if let Err(error) = crate::cancel_replay::resolved(self.guard_id(), key) {
            self.cancel_replay_error = Some(error);
        }
    }

    fn inspect_recovery(&mut self) -> Result<(), String> {
        let snapshot = self
            .rpc
            .get_account_with_commitment(&self.config, CommitmentConfig::confirmed())
            .map_err(|e| e.to_string())?;
        let account = snapshot.value.ok_or("fee config not yet confirmed")?;
        let current = parse_config(&account, self.program, self.config, self.mint)?;
        if current.guardian != self.guardian.pubkey() {
            return Err("fee guardian key mismatch".into());
        }
        match current.pending_recovery {
            Some((nonce, ready_slot)) => self.veto_recovery(
                nonce,
                ready_slot,
                current.pending_admin_recovery,
                current.pending_replacement,
                current.pending_council,
            ),
            None => {
                self.recovery_cleared();
                Ok(())
            }
        }
    }

    fn recovery_cleared(&mut self) {
        if let Some((nonce, signature, _)) = self.recovery_veto.take() {
            println!(
                "{}",
                json!({"kind":"fee_recovery_veto_confirmed",
                "confirmation":"confirmed_account_effect",
                "mint":self.mint.to_string(), "nonce":nonce, "signature":signature.to_string()})
            );
        }
    }

    fn veto_recovery(
        &mut self,
        nonce: u64,
        ready_slot: u64,
        admin_recovery: bool,
        replacement: Pubkey,
        council: [Pubkey; 3],
    ) -> Result<(), String> {
        // Never let the worker silently cancel an explicitly approved role
        // recovery. Approval is bound to kind, nonce, replacement, expiry and
        // the exact validated policy bytes. Any mismatch fails closed to veto.
        if current_approved_policy(&self.policy_path, &self.policy, &self.active_policy_raw)
            .ok()
            .is_some_and(|policy| {
                recovery_is_approved(
                    &policy.recovery_approvals,
                    admin_recovery,
                    nonce,
                    replacement,
                    council,
                    ready_slot,
                )
            })
        {
            self.recovery_veto = None;
            return Ok(());
        }
        if self
            .recovery_veto
            .as_ref()
            .is_some_and(|(sent_nonce, _, at)| *sent_nonce == nonce && at.elapsed() < RETRY_AFTER)
        {
            return Ok(());
        }
        let latest: Response<RpcBlockhash> = self
            .rpc
            .send(
                RpcRequest::GetLatestBlockhash,
                json!([CommitmentConfig::confirmed()]),
            )
            .map_err(|e| e.to_string())?;
        if latest.context.slot >= ready_slot {
            return Err(format!("fee recovery veto window elapsed nonce={nonce}"));
        }
        let blockhash = latest
            .value
            .blockhash
            .parse::<Hash>()
            .map_err(|e| format!("invalid fee veto blockhash: {e}"))?;
        let ix = recovery_veto_instruction(
            self.program,
            self.config,
            self.guardian.pubkey(),
            nonce,
            admin_recovery,
        );
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&self.guardian.pubkey()),
            &[&self.guardian],
            blockhash,
        );
        let signature = self.rpc.send_transaction(&tx).map_err(|e| e.to_string())?;
        self.recovery_veto = Some((nonce, signature, Instant::now()));
        println!(
            "{}",
            json!({"kind":"fee_recovery_veto_submitted", "mint":self.mint.to_string(), "nonce":nonce, "signature":signature.to_string(), "recovery_kind": if admin_recovery { "admin" } else { "guardian" }})
        );
        Ok(())
    }

    fn inspect_batch(
        &mut self,
        keys: &[Pubkey],
        origin: &'static str,
    ) -> Vec<(Pubkey, Result<(), InspectError>)> {
        let mut results = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(INSPECT_BATCH_SIZE) {
            let inspect_started = Instant::now();
            let inspect_unix_ns = crate::unix_ns();
            let mut addresses = Vec::with_capacity(chunk.len() + 1);
            addresses.push(self.config);
            addresses.extend_from_slice(chunk);
            let snapshot = match self
                .rpc
                .get_multiple_accounts_with_commitment(&addresses, CommitmentConfig::confirmed())
            {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    println!(
                        "{}",
                        json!({"kind":"fee_guard_batch_timing", "origin":origin, "proposal_count":chunk.len(), "ok":false, "rpc_read_ms":inspect_started.elapsed().as_secs_f64()*1000.0})
                    );
                    let error = InspectError::Retryable(error.to_string());
                    results.extend(chunk.iter().map(|key| (*key, Err(error.clone()))));
                    continue;
                }
            };
            let rpc_read_ms = inspect_started.elapsed().as_secs_f64() * 1000.0;
            let timing = InspectTiming {
                snapshot_slot: snapshot.context.slot,
                rpc_read_ms,
                started: inspect_started,
                unix_ns: &inspect_unix_ns,
                origin,
            };
            println!(
                "{}",
                json!({"kind":"fee_guard_batch_timing", "origin":origin, "proposal_count":chunk.len(), "ok":true, "rpc_read_ms":rpc_read_ms, "snapshot_slot":snapshot.context.slot})
            );
            let config = snapshot
                .value
                .first()
                .and_then(Option::as_ref)
                .ok_or_else(|| InspectError::Retryable("fee config not yet confirmed".into()))
                .and_then(|account| {
                    parse_config(account, self.program, self.config, self.mint)
                        .map_err(InspectError::Other)
                })
                .and_then(|config| {
                    if config.guardian == self.guardian.pubkey() {
                        Ok(config)
                    } else {
                        Err(InspectError::Other("fee guardian key mismatch".into()))
                    }
                });
            for (offset, key) in chunk.iter().enumerate() {
                let result = (|| {
                    let config = config.clone()?;
                    let account = snapshot
                        .value
                        .get(offset + 1)
                        .and_then(Option::as_ref)
                        .ok_or_else(|| {
                            InspectError::Retryable("fee proposal not yet confirmed".into())
                        })?;
                    let proposal = parse_proposal(account, self.program, self.config, *key)
                        .map_err(InspectError::Other)?;
                    self.inspect_decoded(*key, config, proposal, timing)
                })();
                results.push((*key, result));
            }
        }
        results
    }

    fn inspect_decoded(
        &mut self,
        key: Pubkey,
        config: Config,
        proposal: Proposal,
        timing: InspectTiming<'_>,
    ) -> Result<(), InspectError> {
        let InspectTiming {
            snapshot_slot,
            rpc_read_ms,
            started: inspect_started,
            unix_ns: inspect_unix_ns,
            origin,
        } = timing;
        let (initial_action, _) = decide_with_validated_policy(
            &self.policy_path,
            &self.policy,
            &self.active_policy_raw,
            proposal,
            config,
            snapshot_slot,
        )?;
        let Some(initial_action) = initial_action else {
            self.review_started.remove(&key);
            if clear_failed_cancel_if_cancelled(
                &mut self.failed_cancel_since,
                &key,
                proposal.status,
            ) {
                self.record_cancel_resolution(key);
            }
            return Ok(());
        };
        if initial_action == Action::Ack
            && self
                .replay_actions
                .values()
                .any(|pending| pending.record.proposal == key)
        {
            return Ok(());
        }
        // A pending Ack must never delay a newly required Cancel. A pending
        // Cancel takes precedence over a later approval until it is resolved.
        if defer_for_submission(self.submitted.get(&key), initial_action) {
            return Ok(());
        }
        if initial_action == Action::Ack {
            let accepted =
                current_approved_policy(&self.policy_path, &self.policy, &self.active_policy_raw)
                    .map_err(InspectError::Retryable)?;
            let approval = accepted.approvals.get(&proposal.id).ok_or_else(|| {
                InspectError::Retryable("fee approval changed during review".into())
            })?;
            let review_started_now = self
                .review_started
                .get(&key)
                .is_none_or(|(previous, raw, _)| previous != approval || raw != &accepted.raw);
            if !fee_review_ready(
                &mut self.review_started,
                key,
                approval,
                &accepted.raw,
                Instant::now(),
            ) {
                if review_started_now && approval.review_seconds > 0 {
                    println!(
                        "{}",
                        json!({"kind":"guardian_review_pending", "protocol":"token_2022_fee",
                            "proposal":key.to_string(), "proposal_id":proposal.id,
                            "review_seconds":approval.review_seconds,
                            "expires_at_slot":approval.expires_at_slot,
                            "observed_unix_ns":crate::unix_ns()})
                    );
                }
                return Ok(());
            }
            if !crate::ack_window_open(snapshot_slot, proposal.eta) {
                return Ok(());
            }
        } else {
            self.review_started.remove(&key);
        }
        let latest: Response<RpcBlockhash> = self
            .rpc
            .send(
                RpcRequest::GetLatestBlockhash,
                json!([CommitmentConfig::confirmed()]),
            )
            .map_err(|e| InspectError::Retryable(e.to_string()))?;
        if latest.context.slot < snapshot_slot {
            return Err(InspectError::Retryable(
                "fee blockhash RPC context is behind the account snapshot".into(),
            ));
        }
        let hash = latest
            .value
            .blockhash
            .parse::<Hash>()
            .map_err(|e| format!("invalid fee blockhash: {e}"))?;
        // Re-read policy after the RPC round trip so a recent revocation is
        // considered immediately before signing.
        // A policy revision that the main worker has not validated yet is
        // unknown, not a revocation. Retry rather than irreversibly vetoing
        // an already-approved proposal from an empty fallback policy.
        let (action, deadline) = decide_with_validated_policy(
            &self.policy_path,
            &self.policy,
            &self.active_policy_raw,
            proposal,
            config,
            latest.context.slot,
        )?;
        let Some(action) = action else {
            self.review_started.remove(&key);
            if clear_failed_cancel_if_cancelled(
                &mut self.failed_cancel_since,
                &key,
                proposal.status,
            ) {
                self.record_cancel_resolution(key);
            }
            return Ok(());
        };
        if defer_for_submission(self.submitted.get(&key), action) {
            return Ok(());
        }
        if action == Action::Cancel {
            self.review_started.remove(&key);
        }
        let decision_ms = inspect_started.elapsed().as_secs_f64() * 1000.0;
        let ix = instruction(
            self.program,
            self.config,
            self.guardian.pubkey(),
            key,
            proposal,
            action,
            deadline,
        );
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&self.guardian.pubkey()),
            &[&self.guardian],
            hash,
        );
        let _ack_policy_lock = if action == Action::Ack {
            Some(
                crate::policy_lock::try_lock_policy(std::path::Path::new(&self.policy_path))
                    .map_err(InspectError::Retryable)?,
            )
        } else {
            None
        };
        if action == Action::Ack {
            let accepted =
                current_approved_policy(&self.policy_path, &self.policy, &self.active_policy_raw)
                    .map_err(InspectError::Other)?;
            let still_reviewed =
                self.review_started
                    .get(&key)
                    .is_some_and(|(approval, raw, at)| {
                        accepted.approvals.get(&proposal.id) == Some(approval)
                            && accepted.raw == *raw
                            && at.elapsed() >= Duration::from_secs(approval.review_seconds)
                    });
            if !still_reviewed {
                return Ok(());
            }
        }
        let signed_ms = inspect_started.elapsed().as_secs_f64() * 1000.0;
        let signature = tx.signatures[0];
        let action_record = crate::action_replay::Record {
            guard: self.guard_id(),
            proposal: key,
            proposal_id: proposal.id,
            subject: self.mint,
            action: match action {
                Action::Ack => crate::action_replay::ActionKind::Ack,
                Action::Cancel => crate::action_replay::ActionKind::Cancel,
            },
            signature,
            last_valid_block_height: None,
        };
        if let Err(error) = crate::action_replay::intent(&action_record) {
            self.action_replay_error = Some(error.clone());
            if action == Action::Ack {
                return Err(InspectError::Other(format!(
                    "cannot journal fee Ack before submission: {error}"
                )));
            }
        }
        let intent_started = Instant::now();
        if action == Action::Cancel {
            if let Err(error) = crate::cancel_replay::intent(self.guard_id(), key) {
                self.cancel_replay_error = Some(error);
            }
        }
        let intent_ms =
            (action == Action::Cancel).then(|| intent_started.elapsed().as_secs_f64() * 1000.0);
        #[cfg(feature = "test-hooks")]
        if action == Action::Ack
            && std::env::var("GUARDIAN_TEST_FEE_ACK_HOLD_ID")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                == Some(proposal.id)
        {
            let hold_ms = std::env::var("GUARDIAN_TEST_FEE_ACK_HOLD_MS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                .min(2_000);
            println!(
                "{}",
                json!({"kind":"guardian_test_ack_policy_lock_held",
                    "protocol":"token_2022_fee", "proposal_id":proposal.id,
                    "hold_ms":hold_ms})
            );
            std::thread::sleep(Duration::from_millis(hold_ms));
        }
        let send_started = Instant::now();
        let send_result = self.rpc.send_transaction(&tx).map_err(|e| e.to_string());
        retain_cancel_age_before_ack(&mut self.failed_cancel_since, &self.submitted, key, action);
        if let Some(previous) = self.submitted.get(&key) {
            if previous.signature != signature {
                let record = crate::action_replay::Record {
                    guard: self.guard_id(),
                    proposal: key,
                    proposal_id: proposal.id,
                    subject: self.mint,
                    action: match previous.action {
                        Action::Ack => crate::action_replay::ActionKind::Ack,
                        Action::Cancel => crate::action_replay::ActionKind::Cancel,
                    },
                    signature: previous.signature,
                    last_valid_block_height: None,
                };
                self.replay_actions.insert(
                    previous.signature,
                    FeeReplayPending {
                        record,
                        checked: previous.checked,
                        error: None,
                    },
                );
            }
        }
        let send_error =
            record_submission(&mut self.submitted, key, action, signature, send_result);
        apply_failed_cancel_age(
            &mut self.failed_cancel_since,
            &mut self.submitted,
            key,
            action,
        );
        let send_response_unix_ns = crate::unix_ns();
        if let Some(error) = &send_error {
            eprintln!(
                "fee guard send result uncertain proposal={key} tx={signature}: {}",
                crate::redact_urls(error)
            );
        }
        println!(
            "{}",
            json!({"kind":"fee_guard_timing", "stage":if send_error.is_some() {"submission_uncertain"} else {"submitted"}, "action":action.label(), "origin":origin, "proposal":key.to_string(), "id":proposal.id, "signature":signature.to_string(), "inspect_unix_ns":inspect_unix_ns, "send_response_unix_ns":send_response_unix_ns, "rpc_read_ms":rpc_read_ms, "decision_ms_from_inspect":decision_ms, "signed_ms_from_inspect":signed_ms, "intent_ms":intent_ms, "send_response_ms_from_inspect":inspect_started.elapsed().as_secs_f64()*1000.0, "send_rpc_ms":send_started.elapsed().as_secs_f64()*1000.0})
        );
        Ok(())
    }

    fn check_submitted(&mut self, poller: &mut FeeConfirmationPoller) {
        loop {
            let result = match poller.result.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    for sub in self.submitted.values_mut() {
                        sub.confirmation_rpc_error = true;
                    }
                    if !poller.disconnected_reported {
                        eprintln!("fee guard confirmation poller disconnected");
                        poller.disconnected_reported = true;
                    }
                    return;
                }
            };
            poller.in_flight.remove(&result.check);
            let key = result.check.key;
            let sig = result.check.signature;
            if self.replay_actions.contains_key(&sig) {
                self.apply_replayed_action_check(result);
                continue;
            }
            let Some(sub) = self.submitted.get_mut(&key) else {
                println!(
                    "{}",
                    json!({"kind":"fee_guard_confirmation_timing", "stage":"stale_result_dropped",
                        "proposal":key.to_string(), "signature":sig.to_string(), "reason":"no_active_submission",
                        "observed_unix_ns":crate::unix_ns()})
                );
                continue;
            };
            // Ignore the old signature's result after a newer action replaces it.
            if sub.signature != sig {
                println!(
                    "{}",
                    json!({"kind":"fee_guard_confirmation_timing", "stage":"stale_result_dropped",
                        "proposal":key.to_string(), "signature":sig.to_string(),
                        "active_signature":sub.signature.to_string(), "reason":"replaced",
                        "observed_unix_ns":crate::unix_ns()})
                );
                continue;
            }
            let action = sub.action;
            let elapsed = sub.at.elapsed();
            match result.evidence {
                Ok(ConfirmationEvidence::Failed(error)) => {
                    if action == Action::Cancel {
                        self.failed_cancel_since
                            .entry(key)
                            .or_insert(sub.first_cancel_at.unwrap_or(sub.at));
                    }
                    eprintln!(
                        "fee guard tx failed proposal={key} tx={sig}: {}",
                        crate::redact_urls(&error)
                    );
                    self.submitted.remove(&key);
                    if let Err(journal_error) = crate::action_replay::resolved(self.guard_id(), sig)
                    {
                        self.action_replay_error = Some(journal_error);
                    }
                    self.retry.insert(key, (Instant::now(), Instant::now()));
                }
                Ok(ConfirmationEvidence::Confirmed {
                    signature_slot,
                    observed_slot,
                    account,
                }) => {
                    sub.confirmation_rpc_error = false;
                    if observed_slot < signature_slot {
                        sub.confirmation_rpc_error = true;
                        continue;
                    }
                    let confirmed = account
                        .as_ref()
                        .and_then(|a| parse_proposal(a, self.program, self.config, key).ok())
                        .filter(|p| action_took_effect(action, *p));
                    if let Some(proposal) = confirmed {
                        println!(
                            "{}",
                            json!({"kind":"fee_guard_timing", "stage":"confirmed_effect_observed", "action":action.label(), "proposal":key.to_string(), "signature":sig.to_string(), "observed_unix_ns":crate::unix_ns(), "send_response_to_confirmed_observed_ms":sub.at.elapsed().as_secs_f64()*1000.0})
                        );
                        if let Err(error) = crate::incident::emit(fee_case(
                            self.program,
                            self.config,
                            self.mint,
                            key,
                            proposal,
                            observed_slot,
                            action,
                            sig,
                        )) {
                            self.action_replay_error =
                                Some(format!("cannot emit confirmed fee case: {error}"));
                            continue;
                        }
                        if let Err(error) = crate::action_replay::resolved(self.guard_id(), sig) {
                            self.action_replay_error = Some(error);
                        }
                        if action == Action::Cancel || self.failed_cancel_since.contains_key(&key) {
                            self.record_cancel_resolution(key);
                        }
                        self.submitted.remove(&key);
                        self.failed_cancel_since.remove(&key);
                    } else if elapsed >= RETRY_AFTER {
                        eprintln!("fee guard confirmed tx effect not visible proposal={key}");
                        self.retry.insert(key, (Instant::now(), Instant::now()));
                    }
                }
                Ok(ConfirmationEvidence::Unconfirmed) => {
                    sub.confirmation_rpc_error = false;
                    if elapsed >= RETRY_AFTER {
                        self.retry.insert(key, (Instant::now(), Instant::now()));
                    }
                }
                Err(error) => {
                    let first_error = !sub.confirmation_rpc_error;
                    sub.confirmation_rpc_error = true;
                    if first_error {
                        match error {
                            ConfirmationRpcError::Status(error) => {
                                eprintln!("fee guard status RPC: {}", crate::redact_urls(&error))
                            }
                            ConfirmationRpcError::Account(error) => eprintln!(
                                "fee guard confirmation RPC: {}",
                                crate::redact_urls(&error)
                            ),
                        }
                    }
                }
            }
        }
        let checks: Vec<_> = self
            .submitted
            .iter()
            .filter_map(|(key, sub)| {
                let check = ConfirmationCheck {
                    key: *key,
                    signature: sub.signature,
                    history: false,
                };
                (confirmation_check_due(sub) && !poller.in_flight.contains(&check)).then_some(check)
            })
            .take(4)
            .collect();
        let replay_checks = self
            .replay_actions
            .values()
            .filter(|pending| pending.checked.elapsed() >= REPLAY_CHECK_INTERVAL)
            .map(|pending| ConfirmationCheck {
                key: pending.record.proposal,
                signature: pending.record.signature,
                history: true,
            })
            .filter(|check| !poller.in_flight.contains(check))
            .take(4)
            .collect::<Vec<_>>();
        for check in checks.into_iter().chain(replay_checks) {
            match poller.request.try_send(check) {
                Ok(()) => {
                    poller.in_flight.insert(check);
                    if let Some(sub) = self.submitted.get_mut(&check.key) {
                        sub.checked = Instant::now();
                    }
                    if let Some(pending) = self.replay_actions.get_mut(&check.signature) {
                        pending.checked = Instant::now();
                    }
                }
                Err(mpsc::TrySendError::Full(_)) => break,
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    poller.disconnected_reported = true;
                    if let Some(sub) = self.submitted.get_mut(&check.key) {
                        let first_error = !sub.confirmation_rpc_error;
                        sub.confirmation_rpc_error = true;
                        if first_error {
                            eprintln!("fee guard confirmation poller disconnected");
                        }
                    }
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn emergency_policy_denies_old_fee_approval_even_without_disk_file() {
        let old = ValidatedFeePolicy {
            raw: "old valid policy".to_owned(),
            recovery_approvals: HashMap::new(),
            approvals: HashMap::from([(
                1,
                FeeApproval {
                    id: 1,
                    basis_points: 10,
                    maximum_fee: 5,
                    expires_at_slot: 100,
                    review_seconds: 0,
                },
            )]),
        };
        let active = RwLock::new(String::new());
        let missing = std::env::temp_dir().join(format!(
            "gf-fee-missing-policy-{}-{}",
            std::process::id(),
            crate::unix_ns()
        ));
        assert!(
            current_approved_policy(missing.to_str().unwrap(), &RwLock::new(old), &active)
                .unwrap()
                .approvals
                .is_empty()
        );
    }

    #[test]
    fn fee_review_waits_and_restarts_on_policy_or_approval_change() {
        let key = Pubkey::new_unique();
        let mut seen = HashMap::new();
        let start = Instant::now();
        let approval = FeeApproval {
            id: 7,
            basis_points: 25,
            maximum_fee: 5,
            expires_at_slot: 100,
            review_seconds: 60,
        };
        assert!(!fee_review_ready(
            &mut seen,
            key,
            &approval,
            "revision 1",
            start
        ));
        assert!(!fee_review_ready(
            &mut seen,
            key,
            &approval,
            "revision 1",
            start + Duration::from_secs(59)
        ));
        assert!(fee_review_ready(
            &mut seen,
            key,
            &approval,
            "revision 1",
            start + Duration::from_secs(60)
        ));
        assert!(!fee_review_ready(
            &mut seen,
            key,
            &approval,
            "revision 2",
            start + Duration::from_secs(61)
        ));
        let revised = FeeApproval {
            maximum_fee: 6,
            ..approval
        };
        assert!(!fee_review_ready(
            &mut seen,
            key,
            &revised,
            "revision 2",
            start + Duration::from_secs(122)
        ));
    }

    #[test]
    fn fee_review_rejects_oversized_wait() {
        let file = FeeGuardFile {
            program: String::new(),
            config_account: String::new(),
            mint: String::new(),
            guardian_keypair: None,
            approved_recoveries: vec![],
            approved_changes: vec![FeeApproval {
                id: 1,
                basis_points: 25,
                maximum_fee: 5,
                expires_at_slot: 100,
                review_seconds: 86_401,
            }],
        };
        assert!(approvals(&file.approved_changes).is_err());
    }

    #[test]
    fn fee_recovery_policy_requires_exact_unique_role_nonce_and_replacement() {
        let replacement = Pubkey::new_unique();
        let entry = FeeRecoveryApproval {
            kind: "admin".into(),
            nonce: 4,
            replacement: replacement.to_string(),
            expires_at_slot: 5000,
            council: None,
        };
        let map = recovery_approvals(std::slice::from_ref(&entry)).unwrap();
        let approved = map.get(&(true, 4)).unwrap();
        assert_eq!(approved.replacement, replacement);
        assert_eq!(approved.expires_at_slot, 5000);
        assert!(approved.council.is_none());
        assert!(!map.contains_key(&(false, 4)));
        assert!(recovery_approvals(&[entry.clone(), entry.clone()]).is_err());
        let mut wrong = entry.clone();
        wrong.kind = "other".into();
        assert!(recovery_approvals(&[wrong]).is_err());
        let mut expired = entry;
        expired.expires_at_slot = 0;
        assert!(recovery_approvals(&[expired]).is_err());
        let council = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let guardian = FeeRecoveryApproval {
            kind: "guardian".into(),
            nonce: 5,
            replacement: replacement.to_string(),
            expires_at_slot: 5000,
            council: Some(council.map(|key| key.to_string())),
        };
        let approved = recovery_approvals(&[guardian.clone()]).unwrap();
        assert_eq!(approved.get(&(false, 5)).unwrap().council, Some(council));
        assert!(recovery_is_approved(
            &approved,
            false,
            5,
            replacement,
            council,
            5000
        ));
        let mut different = council;
        different[2] = Pubkey::new_unique();
        assert!(!recovery_is_approved(
            &approved,
            false,
            5,
            replacement,
            different,
            5000
        ));
        assert!(!recovery_is_approved(
            &approved,
            false,
            5,
            replacement,
            council,
            5001
        ));
        assert!(!recovery_is_approved(
            &approved,
            true,
            5,
            replacement,
            council,
            5000
        ));
        let mut missing = guardian.clone();
        missing.council = None;
        assert!(recovery_approvals(&[missing]).is_err());
        let mut duplicate = guardian;
        duplicate.council.as_mut().unwrap()[1] = council[0].to_string();
        assert!(recovery_approvals(&[duplicate]).is_err());
    }

    #[test]
    fn confirmed_ack_remains_observable_after_execute() {
        let proposal = Proposal {
            status: STATUS_EXECUTED,
            id: 1,
            bps: 100,
            max: 5,
            eta: 10,
            ack_expiry: 20,
            epoch: 0,
        };
        assert!(action_took_effect(Action::Ack, proposal));
        assert!(!action_took_effect(Action::Cancel, proposal));
        assert!(!action_took_effect(
            Action::Ack,
            Proposal {
                ack_expiry: 0,
                ..proposal
            }
        ));
        assert!(replayed_action_took_effect(
            Action::Ack,
            Proposal {
                status: STATUS_CANCELLED,
                ..proposal
            }
        ));
    }

    #[test]
    fn later_fee_gap_rejects_earlier_scan_result() {
        let later = FeeGapRecovery {
            epoch: 2,
            min_confirmed_slot: 100,
            scan_verified: false,
        };
        assert!(!later.accepts_scan_epoch(Some(1)));
        assert!(!later.accepts_scan_epoch(None));
        assert!(later.accepts_scan_epoch(Some(2)));
    }

    #[test]
    fn confirmation_rpc_panic_becomes_retryable_error() {
        let result = catch_confirmation_rpc(|| panic!("injected confirmation failure"));
        assert!(matches!(result, Err(ConfirmationRpcError::Status(_))));
    }

    #[test]
    fn poller_exit_signal_is_visible_before_health_snapshot_refresh() {
        let exited = Arc::new(AtomicBool::new(false));
        let health = FeeHealth {
            confirmation_poller_exited: Arc::clone(&exited),
            ..FeeHealth::default()
        };
        {
            let _exit_signal = PollerExitSignal(Arc::clone(&exited));
        }
        assert!(health.confirmation_poller_exited.load(Ordering::Acquire));
    }

    #[test]
    fn disconnected_confirmation_poller_is_reported_without_pending_submissions() {
        let (request, _requests) = mpsc::sync_channel(1);
        let (results, result) = mpsc::sync_channel(1);
        drop(results);
        let mut poller = FeeConfirmationPoller {
            request,
            result,
            in_flight: HashSet::new(),
            disconnected_reported: false,
            exited: Arc::new(AtomicBool::new(false)),
        };
        let mut worker = FeeWorker {
            rpc: RpcClient::new("http://127.0.0.1:1"),
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            guardian: Keypair::new(),
            policy_path: String::new(),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            active_policy_raw: Arc::new(RwLock::new(String::new())),
            submitted: HashMap::new(),
            review_started: HashMap::new(),
            replay_actions: HashMap::new(),
            failed_cancel_since: HashMap::new(),
            cancel_replay_error: None,
            action_replay_error: None,
            retry: HashMap::new(),
            recovery_veto: None,
        };
        worker.check_submitted(&mut poller);
        assert!(poller.disconnected_reported);
        let mut health = FeeHealth::default();
        refresh_fee_health(&mut health, &worker, &poller, None);
        assert!(health.confirmation_poller_disconnected);
        assert_eq!(health.confirmation_rpc_errors, 0);
    }

    #[test]
    fn disconnected_confirmation_poller_restarts_and_rechecks_pending_submission() {
        let (request, _requests) = mpsc::sync_channel(1);
        let (results, result) = mpsc::sync_channel(1);
        drop(results);
        let mut poller = FeeConfirmationPoller {
            request,
            result,
            in_flight: HashSet::new(),
            disconnected_reported: true,
            exited: Arc::new(AtomicBool::new(false)),
        };
        let key = Pubkey::new_unique();
        let mut submitted = HashMap::from([(
            key,
            Submitted {
                action: Action::Ack,
                signature: Signature::new_unique(),
                at: Instant::now(),
                first_cancel_at: None,
                checked: Instant::now(),
                uncertain: false,
                confirmation_rpc_error: false,
            },
        )]);
        let mut last_restart = None;
        assert!(restart_confirmation_poller(
            &mut poller,
            "http://127.0.0.1:1",
            &mut last_restart,
            &mut submitted,
        ));
        assert!(!poller.disconnected_reported);
        assert!(submitted[&key].confirmation_rpc_error);
        assert!(confirmation_check_due(&submitted[&key]));
        poller.disconnected_reported = true;
        assert!(!restart_confirmation_poller(
            &mut poller,
            "http://127.0.0.1:1",
            &mut last_restart,
            &mut submitted,
        ));
        last_restart = None;
        poller.disconnected_reported = false;
        let exited_generation = Arc::clone(&poller.exited);
        exited_generation.store(true, Ordering::Release);
        assert!(restart_confirmation_poller(
            &mut poller,
            "http://127.0.0.1:1",
            &mut last_restart,
            &mut submitted,
        ));
        assert!(!Arc::ptr_eq(&exited_generation, &poller.exited));
        assert!(submitted[&key].confirmation_rpc_error);
        assert!(confirmation_check_due(&submitted[&key]));
        let mut health = FeeHealth::default();
        health.confirmation_poller_restarted_at = last_restart;
        assert!(health.confirmation_poller_restarted_at.is_some());
    }

    #[test]
    fn stale_ack_confirmation_cannot_erase_replacement_cancel() {
        let key = Pubkey::new_unique();
        let old_signature = Signature::new_unique();
        let cancel_signature = Signature::new_unique();
        let (request, requests) = mpsc::sync_channel(1);
        let (results, result) = mpsc::sync_channel(1);
        let mut poller = FeeConfirmationPoller {
            request,
            result,
            in_flight: HashSet::from([ConfirmationCheck {
                key,
                signature: old_signature,
                history: false,
            }]),
            disconnected_reported: false,
            exited: Arc::new(AtomicBool::new(false)),
        };
        let mut worker = FeeWorker {
            rpc: RpcClient::new("http://127.0.0.1:1"),
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            guardian: Keypair::new(),
            policy_path: String::new(),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            active_policy_raw: Arc::new(RwLock::new(String::new())),
            submitted: HashMap::from([(
                key,
                Submitted {
                    action: Action::Cancel,
                    signature: cancel_signature,
                    at: Instant::now(),
                    first_cancel_at: Some(Instant::now()),
                    checked: Instant::now() - CHECK_INTERVAL,
                    uncertain: false,
                    confirmation_rpc_error: false,
                },
            )]),
            review_started: HashMap::new(),
            replay_actions: HashMap::new(),
            failed_cancel_since: HashMap::new(),
            cancel_replay_error: None,
            action_replay_error: None,
            retry: HashMap::new(),
            recovery_veto: None,
        };
        results
            .send(ConfirmationResult {
                check: ConfirmationCheck {
                    key,
                    signature: old_signature,
                    history: false,
                },
                evidence: Ok(ConfirmationEvidence::Failed("old ack failed".into())),
            })
            .unwrap();
        worker.check_submitted(&mut poller);
        assert_eq!(
            worker.submitted.get(&key).unwrap().signature,
            cancel_signature
        );
        assert!(worker.retry.is_empty());
        assert_eq!(requests.try_recv().unwrap().signature, cancel_signature);
        drop(results);
        worker.check_submitted(&mut poller);
        assert!(worker.submitted.get(&key).unwrap().confirmation_rpc_error);
    }

    #[test]
    fn event_batch_caps_consumed_messages_even_when_keys_repeat() {
        let key = Pubkey::new_unique();
        let (sender, receiver) = mpsc::sync_channel(INSPECT_BATCH_SIZE + 4);
        let queued = AtomicUsize::new(INSPECT_BATCH_SIZE + 3);
        for _ in 0..INSPECT_BATCH_SIZE + 3 {
            sender.send(Message::Account(key)).unwrap();
        }
        let Message::Account(first) = receiver.try_recv().unwrap() else {
            panic!("expected account event");
        };
        let (keys, config_seen) = collect_account_batch(&receiver, first, &queued);
        assert_eq!(keys, vec![key]);
        assert!(!config_seen);
        assert_eq!(queued.load(Ordering::Acquire), 3);
        assert!(matches!(receiver.try_recv(), Ok(Message::Account(next)) if next == key));
    }

    #[test]
    fn event_batch_preserves_config_event_order() {
        let first = Pubkey::new_unique();
        let second = Pubkey::new_unique();
        let after_config = Pubkey::new_unique();
        let (sender, receiver) = mpsc::sync_channel(4);
        let queued = AtomicUsize::new(4);
        sender.send(Message::Account(first)).unwrap();
        sender.send(Message::Account(second)).unwrap();
        sender.send(Message::Config).unwrap();
        sender.send(Message::Account(after_config)).unwrap();
        let Message::Account(first) = receiver.try_recv().unwrap() else {
            panic!("expected account event");
        };
        let (keys, config_seen) = collect_account_batch(&receiver, first, &queued);
        assert_eq!(keys, vec![first, second]);
        assert!(config_seen);
        assert_eq!(queued.load(Ordering::Acquire), 1);
        assert!(matches!(receiver.try_recv(), Ok(Message::Account(next)) if next == after_config));
    }

    #[test]
    fn only_recent_cancel_can_skip_duplicate_inspection() {
        let now = Instant::now();
        let mut submission = Submitted {
            action: Action::Cancel,
            signature: Signature::default(),
            at: now,
            first_cancel_at: Some(now),
            checked: now,
            uncertain: false,
            confirmation_rpc_error: false,
        };
        assert!(confirming_cancel(Some(&submission)));
        submission.action = Action::Ack;
        assert!(!confirming_cancel(Some(&submission)));
        submission.action = Action::Cancel;
        submission.at = now - RETRY_AFTER;
        assert!(!confirming_cancel(Some(&submission)));
    }
    #[test]
    fn replacing_submission_keeps_unresolved_confirmation_rpc_failure() {
        let key = Pubkey::new_unique();
        let signature = Signature::default();
        let mut submitted = HashMap::new();
        assert!(
            record_submission(&mut submitted, key, Action::Ack, signature, Ok(signature)).is_none()
        );
        submitted.get_mut(&key).unwrap().confirmation_rpc_error = true;
        assert!(record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            signature,
            Ok(signature)
        )
        .is_none());
        assert!(submitted[&key].confirmation_rpc_error);
        assert!(confirmation_check_due(&submitted[&key]));
    }

    #[test]
    fn confirmation_rpc_failure_backs_off_without_slowing_normal_checks() {
        let now = Instant::now();
        let mut submission = Submitted {
            action: Action::Cancel,
            signature: Signature::default(),
            at: now,
            first_cancel_at: Some(now),
            checked: now - CHECK_INTERVAL,
            uncertain: false,
            confirmation_rpc_error: false,
        };
        assert!(confirmation_check_due(&submission));
        submission.confirmation_rpc_error = true;
        assert!(!confirmation_check_due(&submission));
        submission.checked = now - CONFIRMATION_RPC_ERROR_RETRY;
        assert!(confirmation_check_due(&submission));
    }

    #[test]
    fn long_unconfirmed_cancel_degrades_health_but_old_ack_does_not() {
        let now = Instant::now();
        let old = now - CANCEL_CONFIRMATION_WARN_AFTER - Duration::from_millis(1);
        let mut submitted = HashMap::new();
        submitted.insert(
            Pubkey::new_unique(),
            Submitted {
                action: Action::Ack,
                signature: Signature::new_unique(),
                at: old,
                first_cancel_at: None,
                checked: old,
                uncertain: false,
                confirmation_rpc_error: false,
            },
        );
        assert_eq!(overdue_cancel_count(&submitted), 0);
        submitted.insert(
            Pubkey::new_unique(),
            Submitted {
                action: Action::Cancel,
                signature: Signature::new_unique(),
                at: old,
                first_cancel_at: Some(old),
                checked: old,
                uncertain: false,
                confirmation_rpc_error: false,
            },
        );
        assert_eq!(overdue_cancel_count(&submitted), 1);
        let (sender, _receiver) = mpsc::sync_channel(1);
        let handle = FeeHandle {
            sender,
            queued_events: Arc::new(AtomicUsize::new(0)),
            peak_queued_events: Arc::new(AtomicUsize::new(0)),
            owner_hex: String::new(),
            config_hex: String::new(),
            mint: String::new(),
            health: Arc::new(Mutex::new(FeeHealth {
                last_ok: Some(now),
                last_progress: Some(now),
                overdue_cancel_submissions: overdue_cancel_count(&submitted),
                ..FeeHealth::default()
            })),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            rescan_requested: Arc::new(AtomicBool::new(false)),
            gap_recovery: Arc::new(Mutex::new(None)),
            next_gap_epoch: AtomicU64::new(0),
            started: now,
        };
        assert!(handle.health_issue().unwrap().contains("Cancel submission"));
        handle.health.lock().unwrap().overdue_cancel_submissions = 0;
        assert!(handle.health_issue().is_none());
    }

    #[test]
    fn resending_cancel_keeps_original_warning_age() {
        let key = Pubkey::new_unique();
        let mut submitted = HashMap::new();
        let first_sig = Signature::new_unique();
        assert!(record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            first_sig,
            Ok(first_sig)
        )
        .is_none());
        let first_cancel_at = Instant::now() - CANCEL_CONFIRMATION_WARN_AFTER;
        submitted.get_mut(&key).unwrap().first_cancel_at = Some(first_cancel_at);
        let retry_sig = Signature::new_unique();
        assert!(record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            retry_sig,
            Ok(retry_sig)
        )
        .is_none());
        assert_eq!(submitted[&key].first_cancel_at, Some(first_cancel_at));
        assert!(submitted[&key].at.elapsed() < RETRY_AFTER);
        assert_eq!(overdue_cancel_count(&submitted), 1);

        let ack_sig = Signature::new_unique();
        record_submission(&mut submitted, key, Action::Ack, ack_sig, Ok(ack_sig));
        assert_eq!(submitted[&key].first_cancel_at, None);
        assert_eq!(overdue_cancel_count(&submitted), 0);
        let new_cancel_sig = Signature::new_unique();
        record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            new_cancel_sig,
            Ok(new_cancel_sig),
        );
        assert!(submitted[&key].first_cancel_at.unwrap() > first_cancel_at);
        assert_eq!(overdue_cancel_count(&submitted), 0);
    }

    #[test]
    fn failed_cancel_keeps_warning_age_until_next_submission() {
        let key = Pubkey::new_unique();
        let signature = Signature::new_unique();
        let old = Instant::now() - CANCEL_CONFIRMATION_WARN_AFTER - Duration::from_millis(1);
        let (request, _requests) = mpsc::sync_channel(1);
        let (results, result) = mpsc::sync_channel(1);
        let mut poller = FeeConfirmationPoller {
            request,
            result,
            in_flight: HashSet::from([ConfirmationCheck {
                key,
                signature,
                history: false,
            }]),
            disconnected_reported: false,
            exited: Arc::new(AtomicBool::new(false)),
        };
        let mut worker = FeeWorker {
            rpc: RpcClient::new("http://127.0.0.1:1"),
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            guardian: Keypair::new(),
            policy_path: String::new(),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            active_policy_raw: Arc::new(RwLock::new(String::new())),
            submitted: HashMap::from([(
                key,
                Submitted {
                    action: Action::Cancel,
                    signature,
                    at: old,
                    first_cancel_at: Some(old),
                    checked: old,
                    uncertain: false,
                    confirmation_rpc_error: false,
                },
            )]),
            review_started: HashMap::new(),
            replay_actions: HashMap::new(),
            failed_cancel_since: HashMap::new(),
            cancel_replay_error: None,
            action_replay_error: None,
            retry: HashMap::new(),
            recovery_veto: None,
        };
        results
            .send(ConfirmationResult {
                check: ConfirmationCheck {
                    key,
                    signature,
                    history: false,
                },
                evidence: Ok(ConfirmationEvidence::Failed("on-chain failure".into())),
            })
            .unwrap();
        worker.check_submitted(&mut poller);
        assert!(!worker.submitted.contains_key(&key));
        assert_eq!(worker.failed_cancel_since[&key], old);
        assert_eq!(overdue_failed_cancel_count(&worker.failed_cancel_since), 1);

        let retry_signature = Signature::new_unique();
        record_submission(
            &mut worker.submitted,
            key,
            Action::Cancel,
            retry_signature,
            Ok(retry_signature),
        );
        apply_failed_cancel_age(
            &mut worker.failed_cancel_since,
            &mut worker.submitted,
            key,
            Action::Cancel,
        );
        assert!(worker.failed_cancel_since.is_empty());
        assert_eq!(worker.submitted[&key].first_cancel_at, Some(old));
        assert_eq!(overdue_cancel_count(&worker.submitted), 1);
        retain_cancel_age_before_ack(
            &mut worker.failed_cancel_since,
            &worker.submitted,
            key,
            Action::Ack,
        );
        let ack_signature = Signature::new_unique();
        record_submission(
            &mut worker.submitted,
            key,
            Action::Ack,
            ack_signature,
            Ok(ack_signature),
        );
        apply_failed_cancel_age(
            &mut worker.failed_cancel_since,
            &mut worker.submitted,
            key,
            Action::Ack,
        );
        assert_eq!(worker.failed_cancel_since.get(&key), Some(&old));
        assert_eq!(overdue_failed_cancel_count(&worker.failed_cancel_since), 1);
    }

    #[test]
    fn failed_fee_cancel_alarm_survives_execution_and_epoch_skew() {
        let key = Pubkey::new_unique();
        let old = Instant::now() - CANCEL_CONFIRMATION_WARN_AFTER - Duration::from_millis(1);
        let mut failed = HashMap::from([(key, old)]);
        let config = Config {
            guardian: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            min_id: 0,
            epoch: 0,
            pending_recovery: None,
            pending_admin_recovery: false,
            pending_replacement: Pubkey::default(),
            pending_council: [Pubkey::default(); 3],
        };
        let pending = Proposal {
            status: STATUS_PENDING,
            id: 7,
            bps: 10,
            max: 5,
            eta: 30,
            ack_expiry: 0,
            epoch: 1,
        };
        let executed = Proposal {
            status: 2,
            ..pending
        };
        for proposal in [executed, pending] {
            assert_eq!(decide(proposal, config, &HashMap::new(), 31), None);
            clear_failed_cancel_if_cancelled(&mut failed, &key, proposal.status);
            assert_eq!(failed.get(&key), Some(&old));
            assert_eq!(overdue_failed_cancel_count(&failed), 1);
        }
        clear_failed_cancel_if_cancelled(&mut failed, &key, STATUS_CANCELLED);
        assert!(failed.is_empty());
    }

    #[test]
    fn guard_files_reject_duplicate_mints_and_wrong_config() {
        let program = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let config = Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0;
        let file = FeeGuardFile {
            program: program.to_string(),
            config_account: config.to_string(),
            mint: mint.to_string(),
            guardian_keypair: None,
            approved_changes: vec![],
            approved_recoveries: vec![],
        };
        assert!(validate_guard_files(std::slice::from_ref(&file)).is_ok());
        assert!(validate_guard_files(&[file.clone(), file.clone()])
            .unwrap_err()
            .contains("duplicate"));
        let mut wrong = file;
        wrong.config_account = Pubkey::new_unique().to_string();
        assert!(validate_guard_files(&[wrong])
            .unwrap_err()
            .contains("PDA mismatch"));
    }

    #[test]
    fn fee_policy_rejects_unknown_fields_and_zero_expiry() {
        let valid = r#"{"id":1,"basis_points":25,"maximum_fee":100,"expires_at_slot":50}"#;
        assert!(serde_json::from_str::<FeeApproval>(valid).is_ok());
        assert!(serde_json::from_str::<FeeApproval>(
            r#"{"id":1,"basis_points":25,"maximum_fee":100,"expires_at_slot":50,"expres_at_slot":51}"#
        )
        .is_err());
        let mut approval: FeeApproval = serde_json::from_str(valid).unwrap();
        approval.expires_at_slot = 0;
        assert!(approvals(&[approval]).is_err());
    }
    #[test]
    fn config_parser_reads_pending_recovery() {
        let program = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let guardian = Pubkey::new_unique();
        let config = Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0;
        let mut data = vec![0; CONFIG_LEN];
        data[0] = CONFIG_TAG;
        data[35..67].copy_from_slice(guardian.as_ref());
        data[67..99].copy_from_slice(mint.as_ref());
        data[243] = 1;
        data[244..252].copy_from_slice(&7u64.to_le_bytes());
        data[252..260].copy_from_slice(&123u64.to_le_bytes());
        let account = Account {
            owner: program,
            data,
            ..Account::default()
        };
        let parsed = parse_config(&account, program, config, mint).unwrap();
        assert_eq!(parsed.guardian, guardian);
        assert_eq!(parsed.pending_recovery, Some((7, 123)));
    }
    #[test]
    fn failed_send_response_still_tracks_the_signed_transaction() {
        let key = Pubkey::new_unique();
        let signed = Signature::default();
        let mut submitted = HashMap::new();
        let error = record_submission(
            &mut submitted,
            key,
            Action::Cancel,
            signed,
            Err("HTTP 503 after forwarding".into()),
        );
        assert!(error.unwrap().contains("HTTP 503"));
        let tracked = &submitted[&key];
        assert_eq!(tracked.signature, signed);
        assert!(tracked.uncertain);
        assert!(tracked.checked.elapsed() >= CHECK_INTERVAL);
    }
    #[test]
    fn transient_inspect_error_retries_but_layout_error_does_not() {
        let key = Pubkey::new_unique();
        let mut retry = HashMap::new();
        schedule_inspect_retry(
            &mut retry,
            key,
            Instant::now(),
            &InspectError::Retryable("RPC timeout".into()),
        );
        assert!(retry.contains_key(&key));
        retry.clear();
        schedule_inspect_retry(
            &mut retry,
            key,
            Instant::now(),
            &InspectError::Other("invalid proposal layout".into()),
        );
        assert!(!retry.contains_key(&key));
        schedule_inspect_retry(
            &mut retry,
            key,
            Instant::now() - Duration::from_secs(6),
            &InspectError::Retryable("RPC timeout".into()),
        );
        assert!(!retry.contains_key(&key));
    }
    #[test]
    fn fee_proposal_parser_reads_execution_slot() {
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let id = 9_u64;
        let key = Pubkey::find_program_address(
            &[b"fee-proposal", config.as_ref(), &id.to_le_bytes()],
            &program,
        )
        .0;
        let mut data = vec![0; PROPOSAL_LEN];
        data[0] = PROPOSAL_TAG;
        data[3..35].copy_from_slice(config.as_ref());
        data[35..43].copy_from_slice(&id.to_le_bytes());
        data[53..61].copy_from_slice(&123_u64.to_le_bytes());
        let account = Account {
            data,
            owner: program,
            ..Account::default()
        };
        assert_eq!(
            parse_proposal(&account, program, config, key).unwrap().eta,
            123
        );
    }
    #[test]
    fn scan_keeps_inspecting_after_one_proposal_fails() {
        let keys = [Pubkey::new_unique(), Pubkey::new_unique()];
        let mut seen = Vec::new();
        let result = inspect_proposals(keys, |key| {
            seen.push(key);
            if key == keys[0] {
                Err("first proposal unavailable".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(seen, keys);
        assert!(result.unwrap_err().contains("1 fee proposals failed"));
    }
    #[test]
    fn submitted_ack_does_not_delay_revocation_cancel() {
        let now = Instant::now();
        let ack = Submitted {
            action: Action::Ack,
            signature: Signature::default(),
            at: now,
            first_cancel_at: None,
            checked: now,
            uncertain: false,
            confirmation_rpc_error: false,
        };
        let cancel = Submitted {
            action: Action::Cancel,
            signature: Signature::default(),
            at: now,
            first_cancel_at: Some(now),
            checked: now,
            uncertain: false,
            confirmation_rpc_error: false,
        };
        assert!(!defer_for_submission(Some(&ack), Action::Cancel));
        assert!(defer_for_submission(Some(&ack), Action::Ack));
        assert!(defer_for_submission(Some(&cancel), Action::Ack));
        assert!(defer_for_submission(Some(&cancel), Action::Cancel));
    }
    #[test]
    fn fee_health_waits_for_first_scan_then_reports_stale() {
        let (sender, _receiver) = mpsc::sync_channel(1);
        let health = Arc::new(Mutex::new(FeeHealth::default()));
        let handle = FeeHandle {
            sender,
            queued_events: Arc::new(AtomicUsize::new(0)),
            peak_queued_events: Arc::new(AtomicUsize::new(0)),
            owner_hex: String::new(),
            config_hex: String::new(),
            mint: String::new(),
            health: Arc::clone(&health),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            rescan_requested: Arc::new(AtomicBool::new(false)),
            gap_recovery: Arc::new(Mutex::new(None)),
            next_gap_epoch: AtomicU64::new(0),
            started: Instant::now(),
        };
        assert_eq!(handle.health_issue(), None);
        handle.request_gap_recovery(77).unwrap();
        handle.request_gap_recovery(72).unwrap();
        assert!(!handle.gap_recovery_complete());
        assert!(handle.health_issue().unwrap().contains("slot 77"));
        assert!(handle.rescan_requested.load(Ordering::Acquire));
        *handle.gap_recovery.lock().unwrap() = None;
        assert!(handle.gap_recovery_complete());
        assert_eq!(handle.health_issue(), None);
        health.lock().unwrap().last_ok = Some(Instant::now() - Duration::from_secs(11));
        assert!(handle.health_issue().unwrap().contains("ten seconds"));
        health.lock().unwrap().last_error = Some("RPC unavailable".into());
        assert_eq!(handle.health_issue().as_deref(), Some("RPC unavailable"));
        health.lock().unwrap().last_error = None;
        let exited = Arc::clone(&health.lock().unwrap().confirmation_poller_exited);
        exited.store(true, Ordering::Release);
        assert!(handle
            .health_issue()
            .unwrap()
            .contains("confirmation poller worker exited"));
        exited.store(false, Ordering::Release);
        health.lock().unwrap().uncertain_submissions = 1;
        assert!(handle
            .health_issue()
            .unwrap()
            .contains("uncertain submission"));
        health.lock().unwrap().uncertain_submissions = 0;
        health.lock().unwrap().confirmation_rpc_errors = 1;
        assert!(handle
            .health_issue()
            .unwrap()
            .contains("confirmation RPC failed"));
        health.lock().unwrap().confirmation_rpc_errors = 0;
        health.lock().unwrap().confirmation_poller_disconnected = true;
        assert!(handle
            .health_issue()
            .unwrap()
            .contains("confirmation poller is disconnected"));
        health.lock().unwrap().confirmation_poller_disconnected = false;
        health.lock().unwrap().confirmation_poller_restarted_at = Some(Instant::now());
        assert!(handle
            .health_issue()
            .unwrap()
            .contains("recovering after restart"));
        health.lock().unwrap().confirmation_poller_restarted_at =
            Some(Instant::now() - Duration::from_secs(6));
        health.lock().unwrap().last_ok = Some(Instant::now());
        health.lock().unwrap().last_progress = Some(Instant::now() - Duration::from_secs(6));
        assert!(handle.health_issue().unwrap().contains("not made progress"));
        health.lock().unwrap().last_progress = Some(Instant::now());
        assert_eq!(handle.health_issue(), None);
    }
    #[test]
    fn policy_update_is_immediate_without_fee_worker_progress() {
        let (sender, _receiver) = mpsc::sync_channel(1);
        let handle = FeeHandle {
            sender,
            queued_events: Arc::new(AtomicUsize::new(0)),
            peak_queued_events: Arc::new(AtomicUsize::new(0)),
            owner_hex: String::new(),
            config_hex: String::new(),
            mint: String::new(),
            health: Arc::new(Mutex::new(FeeHealth::default())),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            rescan_requested: Arc::new(AtomicBool::new(false)),
            gap_recovery: Arc::new(Mutex::new(None)),
            next_gap_epoch: AtomicU64::new(0),
            started: Instant::now(),
        };
        let policy = FeeGuardFile {
            program: String::new(),
            config_account: String::new(),
            mint: String::new(),
            guardian_keypair: None,
            approved_recoveries: vec![],
            approved_changes: vec![FeeApproval {
                id: 7,
                basis_points: 25,
                maximum_fee: 5,
                expires_at_slot: 100,
                review_seconds: 0,
            }],
        };
        handle.update(&policy, "validated revision").unwrap();
        assert_eq!(handle.policy.read().unwrap().approvals[&7].basis_points, 25);
        assert!(handle.rescan_requested.load(Ordering::Acquire));
    }

    #[test]
    fn fee_ack_requires_last_validated_policy_file_bytes() {
        let path = std::env::temp_dir().join(format!(
            "guardian-fee-policy-{}-{}",
            std::process::id(),
            crate::unix_ns()
        ));
        fs::write(&path, "revision-one").unwrap();
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        let approval = FeeApproval {
            id: 7,
            basis_points: 25,
            maximum_fee: 5,
            expires_at_slot: 100,
            review_seconds: 0,
        };
        let policy = RwLock::new(ValidatedFeePolicy {
            raw: "revision-one".into(),
            approvals: HashMap::from([(approval.id, approval.clone())]),
            recovery_approvals: HashMap::new(),
        });
        let active = RwLock::new("revision-one".to_owned());
        let config = Config {
            guardian: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            min_id: 0,
            epoch: 0,
            pending_recovery: None,
            pending_admin_recovery: false,
            pending_replacement: Pubkey::default(),
            pending_council: [Pubkey::default(); 3],
        };
        let proposal = Proposal {
            status: STATUS_PENDING,
            id: approval.id,
            bps: approval.basis_points,
            max: approval.maximum_fee,
            eta: 50,
            ack_expiry: 0,
            epoch: 0,
        };
        assert!(matches!(
            decide_with_validated_policy(
                path.to_str().unwrap(),
                &policy,
                &active,
                proposal,
                config,
                10
            ),
            Ok((Some(Action::Ack), 100))
        ));
        // A per-adapter update is not yet active until the main worker
        // publishes the same raw policy to every adapter.
        fs::write(&path, "revision-two").unwrap();
        policy.write().unwrap().raw = "revision-two".into();
        assert!(matches!(
            decide_with_validated_policy(
                path.to_str().unwrap(),
                &policy,
                &active,
                proposal,
                config,
                10
            ),
            Err(InspectError::Retryable(_))
        ));
        *active.write().unwrap() = "revision-two".into();
        assert!(matches!(
            decide_with_validated_policy(
                path.to_str().unwrap(),
                &policy,
                &active,
                proposal,
                config,
                10
            ),
            Ok((Some(Action::Ack), 100))
        ));
        fs::write(&path, "revision-two-not-yet-validated").unwrap();
        assert!(matches!(
            decide_with_validated_policy(
                path.to_str().unwrap(),
                &policy,
                &active,
                proposal,
                config,
                10
            ),
            Err(InspectError::Retryable(_))
        ));
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            decide_with_validated_policy(
                path.to_str().unwrap(),
                &policy,
                &active,
                proposal,
                config,
                10
            ),
            Err(InspectError::Retryable(_))
        ));
    }
    #[test]
    fn fee_event_dispatches_only_for_configured_program() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let proposal = Pubkey::new_unique();
        let handle = FeeHandle {
            sender,
            queued_events: Arc::new(AtomicUsize::new(0)),
            peak_queued_events: Arc::new(AtomicUsize::new(0)),
            owner_hex: hex::encode(program.to_bytes()),
            config_hex: hex::encode(config.to_bytes()),
            mint: Pubkey::new_unique().to_string(),
            health: Arc::new(Mutex::new(FeeHealth::default())),
            policy: Arc::new(RwLock::new(ValidatedFeePolicy::default())),
            rescan_requested: Arc::new(AtomicBool::new(false)),
            gap_recovery: Arc::new(Mutex::new(None)),
            next_gap_epoch: AtomicU64::new(0),
            started: Instant::now(),
        };
        let mut event = json!({
            "kind":"account", "owner_hex":hex::encode(Pubkey::new_unique().to_bytes()),
            "pubkey_hex":hex::encode(proposal.to_bytes()),
            "data_hex":format!("e20000{}", hex::encode(config.to_bytes()))
        });
        handle.on_event(&event).unwrap();
        assert!(receiver.try_recv().is_err());
        event["owner_hex"] = json!(hex::encode(program.to_bytes()));
        event["data_hex"] = json!(format!(
            "e20000{}",
            hex::encode(Pubkey::new_unique().to_bytes())
        ));
        handle.on_event(&event).unwrap();
        assert!(receiver.try_recv().is_err());
        event["data_hex"] = json!(format!("e20000{}", hex::encode(config.to_bytes())));
        handle.on_event(&event).unwrap();
        assert_eq!(handle.queued_events.load(Ordering::Acquire), 1);
        assert_eq!(handle.peak_queued_events.load(Ordering::Acquire), 1);
        assert!(handle.on_event(&event).is_err());
        assert_eq!(handle.queued_events.load(Ordering::Acquire), 1);
        assert!(matches!(receiver.try_recv(), Ok(Message::Account(key)) if key == proposal));
        event["pubkey_hex"] = json!(hex::encode(config.to_bytes()));
        let mut config_data = vec![0; CONFIG_LEN];
        config_data[0] = CONFIG_TAG;
        config_data[243] = 1;
        event["data_hex"] = json!(hex::encode(config_data));
        handle.on_event(&event).unwrap();
        assert!(handle.rescan_requested.load(Ordering::Acquire));
        assert!(matches!(receiver.try_recv(), Ok(Message::Config)));
    }
    #[test]
    fn fee_decision_uses_exact_values_expiry_and_epoch() {
        let c = Config {
            guardian: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            min_id: 0,
            epoch: 0,
            pending_recovery: None,
            pending_admin_recovery: false,
            pending_replacement: Pubkey::default(),
            pending_council: [Pubkey::default(); 3],
        };
        let p = Proposal {
            status: 0,
            id: 1,
            bps: 25,
            max: 5,
            eta: 50,
            ack_expiry: 0,
            epoch: 0,
        };
        let mut a = HashMap::new();
        assert_eq!(decide(p, c, &a, 10), Some(Action::Cancel));
        a.insert(
            1,
            FeeApproval {
                id: 1,
                basis_points: 25,
                maximum_fee: 5,
                expires_at_slot: 100,
                review_seconds: 0,
            },
        );
        assert_eq!(decide(p, c, &a, 10), Some(Action::Ack));
        a.get_mut(&1).unwrap().expires_at_slot = 49;
        assert_eq!(decide(p, c, &a, 10), Some(Action::Cancel));
        a.get_mut(&1).unwrap().expires_at_slot = 50;
        assert_eq!(decide(p, c, &a, 10), Some(Action::Ack));
        assert_eq!(
            decide(
                Proposal {
                    ack_expiry: 20,
                    ..p
                },
                c,
                &a,
                10
            ),
            None
        );
        assert_eq!(
            decide(Proposal { max: 6, ..p }, c, &a, 10),
            Some(Action::Cancel)
        );
        assert_eq!(decide(p, c, &a, 101), Some(Action::Cancel));
        assert_eq!(
            decide(p, Config { epoch: 1, ..c }, &a, 10),
            Some(Action::Cancel)
        );
    }

    #[test]
    fn recovery_veto_uses_distinct_admin_and_guardian_tags() {
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let guardian = Pubkey::new_unique();
        let ordinary = recovery_veto_instruction(program, config, guardian, 7, false);
        let admin = recovery_veto_instruction(program, config, guardian, 7, true);
        assert_eq!(ordinary.data[0], 7);
        assert_eq!(admin.data[0], 10);
        assert_eq!(&ordinary.data[1..], &7u64.to_le_bytes());
        assert_eq!(&admin.data[1..], &7u64.to_le_bytes());
        assert_eq!(ordinary.accounts, admin.accounts);
    }
}
