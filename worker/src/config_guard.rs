//! Policy-driven guardian for the reviewed DeFi configuration adapter.
//! It polls confirmed state even without feed events; account events only wake it sooner.
use crate::operator_approval::{
    Approval as ConfigApproval, Bundle as ApprovalBundle, CapEnvelope, Council, EnvelopeBundle,
};
use crate::{action_replay, cancel_replay, incident};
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
    hash::{hashv, Hash},
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
    transaction::Transaction,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        Arc, Mutex, RwLock, Weak,
    },
    thread,
    time::{Duration, Instant},
};

const CONFIG_LEN: usize = 350;
const PROPOSAL_LEN: usize = 100;
const MAX_PENDING_FEED_SLOTS: usize = 256;
const FEED_SLOT_HINT_TTL: Duration = Duration::from_secs(5);

fn can_pay_guardian_fee(balance: u64) -> bool {
    balance >= crate::MIN_FEE_LAMPORTS
}

fn take_confirmed_slot_hints(
    slots: &mut VecDeque<(u64, Instant, Pubkey)>,
    confirmed_slot: u64,
    now: Instant,
) -> Vec<Pubkey> {
    let mut due = Vec::new();
    slots.retain(|(slot, seen, proposal)| {
        if now.saturating_duration_since(*seen) > FEED_SLOT_HINT_TTL {
            return false;
        }
        if *slot <= confirmed_slot {
            due.push(*proposal);
            return false;
        }
        true
    });
    due
}

fn is_pending_proposal_hex(data: &str) -> bool {
    data.starts_with("d7")
        && data.as_bytes().get(4..6) == Some(b"00".as_slice())
        && data.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigGuardFile {
    pub program: String,
    pub config_account: String,
    pub state: String,
    #[serde(default)]
    pub guardian_keypair: Option<String>,
    #[serde(default)]
    pub approved_changes: Vec<ConfigApproval>,
    #[serde(default)]
    pub signed_cap_envelopes: Vec<CapEnvelope>,
    #[serde(default)]
    pub quarantine_until_slot: u64,
    #[serde(default)]
    pub quarantine_incident: Option<String>,
}

fn config_review_ready(
    seen: &mut HashMap<Pubkey, (Authorization, String, Instant)>,
    proposal: Pubkey,
    approval: &Authorization,
    policy_raw: &str,
    now: Instant,
) -> bool {
    if seen.len() > 4096 {
        seen.retain(|_, (_, _, started)| {
            now.saturating_duration_since(*started) < Duration::from_secs(86_400)
        });
        if seen.len() > 4096 {
            seen.clear(); // Restarting a review is safer than unbounded memory.
        }
    }
    let review = seen
        .entry(proposal)
        .or_insert_with(|| (approval.clone(), policy_raw.to_owned(), now));
    if review.0 != *approval || review.1 != policy_raw {
        *review = (approval.clone(), policy_raw.to_owned(), now);
    }
    now.saturating_duration_since(review.2) >= Duration::from_secs(approval.review_seconds())
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    program: String,
    config_account: String,
    state: String,
    guardian_keypair: Option<String>,
}
impl From<&ConfigGuardFile> for Identity {
    fn from(file: &ConfigGuardFile) -> Self {
        Self {
            program: file.program.clone(),
            config_account: file.config_account.clone(),
            state: file.state.clone(),
            guardian_keypair: file.guardian_keypair.clone(),
        }
    }
}

fn key(data: &[u8], offset: usize) -> Pubkey {
    Pubkey::new_from_array(data[offset..offset + 32].try_into().unwrap())
}
fn number(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}
fn approvals(
    file: &ConfigGuardFile,
    council: &Council,
    genesis: &Hash,
) -> Result<HashMap<u64, ConfigApproval>, String> {
    let mut out = HashMap::new();
    for entry in &file.approved_changes {
        council
            .verify(
                &ApprovalBundle {
                    program: file.program.clone(),
                    config_account: file.config_account.clone(),
                    state: file.state.clone(),
                    approval: entry.clone(),
                },
                genesis,
            )
            .map_err(|error| format!("invalid DeFi approval {}: {error}", entry.id))?;
        // Signatures are checked once when the policy is loaded. The hot scan
        // only needs the authenticated fields, not the signature blobs.
        let mut accepted = entry.clone();
        accepted.operator_signatures.clear();
        accepted.genesis_hash.clear();
        if out.insert(entry.id, accepted).is_some() {
            return Err(format!("duplicate DeFi approval {}", entry.id));
        }
    }
    Ok(out)
}
fn cap_envelope(
    file: &ConfigGuardFile,
    council: &Council,
    genesis: &Hash,
) -> Result<Option<CapEnvelope>, String> {
    if file.signed_cap_envelopes.len() > 1 {
        return Err("only one active Solend cap envelope is allowed".into());
    }
    let Some(envelope) = file.signed_cap_envelopes.first() else {
        return Ok(None);
    };
    council.verify_envelope(
        &EnvelopeBundle {
            program: file.program.clone(),
            config_account: file.config_account.clone(),
            state: file.state.clone(),
            envelope: envelope.clone(),
        },
        genesis,
    )?;
    let mut accepted = envelope.clone();
    accepted.operator_signatures.clear();
    accepted.genesis_hash.clear();
    Ok(Some(accepted))
}
fn auto_decrease_floor_for_state(state: Pubkey) -> Result<Option<u64>, String> {
    let Ok(raw) = std::env::var("GUARDIAN_AUTO_DECREASE_FLOORS") else {
        return Ok(None);
    };
    parse_auto_decrease_floors(&raw, state)
}
fn parse_auto_decrease_floors(raw: &str, state: Pubkey) -> Result<Option<u64>, String> {
    let mut found = None;
    let mut states = HashSet::new();
    for entry in raw.split(',') {
        let (address, value) = entry
            .split_once('=')
            .ok_or("invalid GUARDIAN_AUTO_DECREASE_FLOORS entry")?;
        let address =
            Pubkey::from_str(address.trim()).map_err(|_| "invalid auto-decrease state key")?;
        let floor: u64 = value
            .trim()
            .parse()
            .map_err(|_| "invalid auto-decrease floor")?;
        if floor == 0 || !states.insert(address) {
            return Err("auto-decrease floors must be positive and states unique".into());
        }
        if address == state {
            found = Some(floor);
        }
    }
    Ok(found)
}
fn validate_quarantine(file: &ConfigGuardFile) -> Result<(), String> {
    match (&file.quarantine_incident, file.quarantine_until_slot) {
        (None, 0) => Ok(()),
        (Some(id), until)
            if until > 0
                && (1..=128).contains(&id.len())
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_:".contains(&byte)) =>
        {
            Ok(())
        }
        _ => Err("invalid DeFi quarantine incident or expiry".into()),
    }
}
fn approval_allowed(
    approval: Option<&ConfigApproval>,
    proposal: &Proposal,
    now: u64,
    quarantine_until: u64,
) -> bool {
    approval.is_some_and(|approval| {
        now >= quarantine_until
            && approval.execution_epoch == proposal.epoch
            && approval.kind == proposal.kind
            && approval
                .value_hex
                .eq_ignore_ascii_case(&hex::encode(proposal.value))
            && approval.expires_at_slot >= now.max(proposal.eta)
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Authorization {
    Exact(ConfigApproval),
    CapEnvelope(CapEnvelope),
    AutoDecrease {
        floor: u64,
        prior_cap: u64,
        expires_at_slot: u64,
    },
}
impl Authorization {
    fn lane(&self) -> &'static str {
        match self {
            Self::Exact(_) => "exact_quorum",
            Self::CapEnvelope(_) => "signed_cap_envelope",
            Self::AutoDecrease { .. } => "auto_cap_decrease",
        }
    }
    fn expires_at_slot(&self) -> u64 {
        match self {
            Self::Exact(a) => a.expires_at_slot,
            Self::CapEnvelope(e) => e.expires_at_slot,
            Self::AutoDecrease {
                expires_at_slot, ..
            } => *expires_at_slot,
        }
    }
    fn review_seconds(&self) -> u64 {
        match self {
            Self::Exact(a) => a.review_seconds,
            Self::CapEnvelope(e) => e.review_seconds,
            Self::AutoDecrease { .. } => 0,
        }
    }
}

fn solend_cap_before(
    account: Option<&Account>,
    guard_program: Pubkey,
    target_program: Pubkey,
    state: Pubkey,
    proposal: &Proposal,
) -> Option<u64> {
    let account = account?;
    let data = &account.data;
    let authority =
        Pubkey::find_program_address(&[b"op-authority", state.as_ref()], &guard_program).0;
    let risk =
        Pubkey::find_program_address(&[b"op-risk-authority", state.as_ref()], &guard_program).0;
    if account.owner != target_program
        || data.len() != 290
        || data[0] != 1
        || proposal.kind != 3
        || data[2..34] != authority.to_bytes()
        || data[250..282] != risk.to_bytes()
        || !(1..=600).contains(&number(data, 170))
    {
        return None;
    }
    let prior_cap = number(data, 162);
    if prior_cap == 0
        || proposal.value[8..32]
            != hashv(&[
                b"gf-solend-admin-state-v2",
                &data[162..170],
                &data[170..178],
                &data[218..250],
                &data[250..282],
            ])
            .to_bytes()[..24]
    {
        return None;
    }
    Some(prior_cap)
}

fn authorization_for(
    exact: Option<&ConfigApproval>,
    envelope: Option<&CapEnvelope>,
    floor: Option<u64>,
    proposal: &Proposal,
    now: u64,
    quarantine_until: u64,
    target_kind: u8,
    automation_supported: bool,
    authorization_nonce: u64,
    guard_program: Pubkey,
    target_program: Pubkey,
    state: Pubkey,
    market: Option<&Account>,
) -> Option<Authorization> {
    if now < quarantine_until {
        return None;
    }
    if exact.is_some_and(|approval| approval.authorization_nonce == authorization_nonce)
        && approval_allowed(exact, proposal, now, quarantine_until)
    {
        return exact.cloned().map(Authorization::Exact);
    }
    // There is no automatic lane for the demo target, oracle/collateral or
    // authority return. A Solend proposal must carry the exact live snapshot.
    if target_kind != 1 || !automation_supported || proposal.kind != 3 {
        return None;
    }
    let prior = solend_cap_before(market, guard_program, target_program, state, proposal)?;
    let new_cap = number(&proposal.value, 0);
    if new_cap == 0 {
        return None;
    }
    if let Some(floor) = floor {
        if new_cap < prior && new_cap >= floor && now <= proposal.eta.saturating_add(150) {
            return Some(Authorization::AutoDecrease {
                floor,
                prior_cap: prior,
                expires_at_slot: proposal.eta.saturating_add(150),
            });
        }
    }
    let e = envelope?;
    let max_step = (prior as u128) * (e.max_step_bps as u128) / 10_000;
    (new_cap > prior
        && e.authorization_nonce == authorization_nonce
        && e.created_at_slot <= now
        && proposal.epoch >= e.epoch_start
        && proposal.epoch <= e.epoch_end
        && new_cap >= e.min_cap
        && new_cap <= e.max_cap
        && (new_cap - prior) as u128 <= max_step
        && e.expires_at_slot >= now.max(proposal.eta))
    .then(|| Authorization::CapEnvelope(e.clone()))
}
pub fn validate_guard_files(
    files: &[ConfigGuardFile],
    council: &Council,
    genesis: &Hash,
) -> Result<(), String> {
    let mut states = HashSet::new();
    let mut configs = HashSet::new();
    for file in files {
        let program = Pubkey::from_str(&file.program).map_err(|e| e.to_string())?;
        let state = Pubkey::from_str(&file.state).map_err(|e| e.to_string())?;
        let config = Pubkey::from_str(&file.config_account).map_err(|e| e.to_string())?;
        if Pubkey::find_program_address(&[b"op-config", state.as_ref()], &program).0 != config {
            return Err("DeFi config PDA mismatch".into());
        }
        if !states.insert(state) || !configs.insert((program, config)) {
            return Err("duplicate DeFi config guard".into());
        }
        approvals(file, council, genesis)?;
        cap_envelope(file, council, genesis)?;
        validate_quarantine(file)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Config {
    released: bool,
    admin: Pubkey,
    guardian: Pubkey,
    state: Pubkey,
    target_program: Pubkey,
    target_kind: u8,
    automation_supported: bool,
    authorization_nonce: u64,
    min_id: u64,
    epoch: u64,
    pending_recovery: bool,
    pending_recovery_nonce: u64,
    pending_recovery_ready_slot: u64,
    admin_recovery_expires_slot: u64,
}
fn parse_config(
    account: &Account,
    program: Pubkey,
    config: Pubkey,
    state: Pubkey,
) -> Result<Config, String> {
    let data = &account.data;
    if account.owner != program
        || data.len() != CONFIG_LEN
        || !matches!(data[0], 0xC7 | 0xC8)
        || key(data, 99) != state
        || Pubkey::find_program_address(&[b"op-config", state.as_ref()], &program).0 != config
    {
        return Err("DeFi guard config mismatch".into());
    }
    Ok(Config {
        released: data[0] == 0xC8,
        admin: key(data, 3),
        guardian: key(data, 35),
        state,
        target_program: key(data, 67),
        target_kind: data[332],
        automation_supported: data[333] & 2 != 0,
        authorization_nonce: number(data, 342),
        min_id: number(data, 147),
        epoch: number(data, 155),
        pending_recovery: data[323] == 1,
        pending_recovery_nonce: number(data, 315),
        pending_recovery_ready_slot: number(data, 307),
        admin_recovery_expires_slot: number(data, 334),
    })
}
fn admin_recovery_pending(config: &Config, slot: u64) -> bool {
    config.admin_recovery_expires_slot != 0 && slot <= config.admin_recovery_expires_slot
}
#[derive(Clone, Copy)]
struct Proposal {
    status: u8,
    id: u64,
    kind: u8,
    value: [u8; 32],
    eta: u64,
    ack_expiry: u64,
    epoch: u64,
}
fn parse_proposal(
    account: &Account,
    program: Pubkey,
    config: Pubkey,
    address: Pubkey,
) -> Result<Proposal, String> {
    let data = &account.data;
    if account.owner != program
        || data.len() != PROPOSAL_LEN
        || data[0] != 0xD7
        || key(data, 3) != config
    {
        return Err("DeFi proposal mismatch".into());
    }
    let id = number(data, 35);
    if Pubkey::find_program_address(
        &[b"op-proposal", config.as_ref(), &id.to_le_bytes()],
        &program,
    )
    .0 != address
    {
        return Err("DeFi proposal PDA mismatch".into());
    }
    Ok(Proposal {
        status: data[2],
        id,
        kind: data[43],
        value: data[44..76].try_into().unwrap(),
        eta: number(data, 76),
        ack_expiry: number(data, 84),
        epoch: number(data, 92),
    })
}
#[derive(Default)]
struct Health {
    last_scan: Option<Instant>,
    last_error: Option<String>,
}
struct ValidatedPolicy {
    raw: String,
    approvals: HashMap<u64, ConfigApproval>,
    cap_envelope: Option<CapEnvelope>,
    quarantine_until_slot: u64,
}
#[derive(Clone)]
struct PendingAction {
    record: action_replay::Record,
    sent_at: Instant,
}
type ConfirmationResult = (Vec<Signature>, Option<String>);

fn start_confirmation_worker(
    rpc_url: String,
    program: Pubkey,
    config: Pubkey,
    wake: Option<Weak<SyncSender<ScanRequest>>>,
) -> (
    SyncSender<HashMap<Signature, PendingAction>>,
    mpsc::Receiver<ConfirmationResult>,
) {
    let (request, input) = mpsc::sync_channel::<HashMap<Signature, PendingAction>>(1);
    let (output, result) = mpsc::channel();
    thread::spawn(move || {
        let rpc = RpcClient::new_with_timeout_and_commitment(
            rpc_url,
            Duration::from_secs(5),
            CommitmentConfig::confirmed(),
        );
        while let Ok(snapshot) = input.recv() {
            let signatures: Vec<Signature> = snapshot.keys().copied().collect();
            let mut remaining = snapshot;
            let error = reconcile_pending(&rpc, program, config, &mut remaining).err();
            let resolved: Vec<Signature> = signatures
                .into_iter()
                .filter(|signature| !remaining.contains_key(signature))
                .collect();
            if output.send((resolved, error)).is_err() {
                break;
            }
            // A completed confirmation must wake the owner loop immediately;
            // otherwise it can sit behind the scan channel's 250 ms timeout.
            if let Some(wake) = wake.as_ref().and_then(Weak::upgrade) {
                let _ = wake.try_send(ScanRequest::ConfirmationReady);
            }
        }
    });
    (request, result)
}

#[derive(Clone)]
enum ScanRequest {
    Full,
    Proposal(Pubkey),
    Proposals(Vec<Pubkey>),
    ConfirmationReady,
}

fn pop_priority_scan(backlog: &mut VecDeque<ScanRequest>) -> Option<ScanRequest> {
    let index = backlog
        .iter()
        .position(|request| matches!(request, ScanRequest::Full))
        .or_else(|| {
            backlog
                .iter()
                .position(|request| matches!(request, ScanRequest::Proposals(_)))
        })
        .unwrap_or(0);
    backlog.remove(index)
}
pub struct Handle {
    sender: Arc<SyncSender<ScanRequest>>,
    owner_hex: String,
    config_hex: String,
    policy: Arc<RwLock<ValidatedPolicy>>,
    health: Arc<Mutex<Health>>,
    started: Instant,
    state: String,
    pending_feed_slots: Mutex<VecDeque<(u64, Instant, Pubkey)>>,
    slot_wake_enabled: bool,
    released: Arc<AtomicBool>,
    council: Council,
    genesis: Hash,
}
impl Handle {
    pub fn start(
        rpc_url: String,
        policy_path: String,
        policy_raw: String,
        active_policy_raw: Arc<RwLock<String>>,
        guardian_path: &str,
        file: &ConfigGuardFile,
        council: &Council,
        genesis: Hash,
        replay: Vec<action_replay::Record>,
    ) -> Result<Self, String> {
        let program = Pubkey::from_str(&file.program).map_err(|e| e.to_string())?;
        let config = Pubkey::from_str(&file.config_account).map_err(|e| e.to_string())?;
        let state = Pubkey::from_str(&file.state).map_err(|e| e.to_string())?;
        let guardian = crate::local_file::read_keypair(guardian_path)?;
        if council.is_member(guardian.pubkey()) {
            return Err("operator approval key must be independent of guardian key".into());
        }
        let approved = Arc::new(RwLock::new(ValidatedPolicy {
            raw: policy_raw,
            approvals: approvals(file, council, &genesis)?,
            cap_envelope: cap_envelope(file, council, &genesis)?,
            quarantine_until_slot: file.quarantine_until_slot,
        }));
        let auto_decrease_floor = auto_decrease_floor_for_state(state)?;
        let health = Arc::new(Mutex::new(Health::default()));
        let released = Arc::new(AtomicBool::new(false));
        let released_thread = Arc::clone(&released);
        // Keep individual proposal hints without allowing an unbounded feed backlog.
        // A periodic full scan recovers hints dropped when this queue is full.
        let (sender, receiver) = mpsc::sync_channel(16);
        let sender = Arc::new(sender);
        let approvals_thread = Arc::clone(&approved);
        let active_policy_thread = Arc::clone(&active_policy_raw);
        let council_thread = council.clone();
        let auto_decrease_floor_thread = auto_decrease_floor;
        let health_thread = Arc::clone(&health);
        let confirmation_wake = {
            #[cfg(feature = "test-hooks")]
            {
                (std::env::var("GUARDIAN_TEST_DISABLE_DEFI_CONFIRM_WAKE").as_deref() != Ok("1"))
                    .then(|| Arc::downgrade(&sender))
            }
            #[cfg(not(feature = "test-hooks"))]
            {
                Some(Arc::downgrade(&sender))
            }
        };
        thread::spawn(move || {
            #[cfg(feature = "test-hooks")]
            let full_scan_interval = std::env::var("GUARDIAN_TEST_DEFI_FULL_SCAN_MS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .map(|value| Duration::from_millis(value.clamp(100, 30_000)))
                .unwrap_or(Duration::from_secs(1));
            #[cfg(not(feature = "test-hooks"))]
            let full_scan_interval = Duration::from_secs(1);
            let mut pending: HashMap<Signature, PendingAction> = replay
                .into_iter()
                .map(|record| {
                    (
                        record.signature,
                        PendingAction {
                            record,
                            sent_at: Instant::now(),
                        },
                    )
                })
                .collect();
            let mut review_started: HashMap<Pubkey, (Authorization, String, Instant)> =
                HashMap::new();
            let mut last_recovery_veto: Option<(u64, Instant)> = None;
            let confirmation_rpc_url = rpc_url.clone();
            let (mut confirmation_request, mut confirmation_result) = start_confirmation_worker(
                confirmation_rpc_url.clone(),
                program,
                config,
                confirmation_wake.clone(),
            );
            let rpc = RpcClient::new_with_timeout_and_commitment(
                rpc_url,
                Duration::from_secs(5),
                CommitmentConfig::confirmed(),
            );
            let mut last_full_scan = Instant::now();
            let mut request = Some(ScanRequest::Full);
            let mut backlog = VecDeque::new();
            let mut confirmation_in_flight = false;
            let mut confirmation_error: Option<String> = None;
            let mut scan_error: Option<String> = None;
            let mut last_confirmation_restart = Instant::now();
            let mut next_confirmation_at = Instant::now();
            loop {
                let targeted = match request.as_ref() {
                    Some(ScanRequest::Proposal(key))
                        if last_full_scan.elapsed() < full_scan_interval =>
                    {
                        Some(vec![*key])
                    }
                    Some(ScanRequest::Proposals(keys)) => Some(keys.clone()),
                    _ => None,
                };
                let should_scan = matches!(
                    request.as_ref(),
                    Some(ScanRequest::Full | ScanRequest::Proposal(_) | ScanRequest::Proposals(_))
                ) || last_full_scan.elapsed() >= full_scan_interval;
                if should_scan {
                    #[cfg(feature = "test-hooks")]
                    let scan_started_unix_ns = crate::unix_ns();
                    #[cfg(feature = "test-hooks")]
                    let scan_started = Instant::now();
                    let result = scan_once(
                        &rpc,
                        &policy_path,
                        program,
                        config,
                        state,
                        &guardian,
                        &council_thread,
                        auto_decrease_floor_thread,
                        &approvals_thread,
                        &active_policy_thread,
                        &mut pending,
                        &mut review_started,
                        &mut last_recovery_veto,
                        targeted.as_deref(),
                        matches!(request.as_ref(), Some(ScanRequest::Proposals(_))),
                    );
                    if targeted.is_none() {
                        last_full_scan = Instant::now();
                    }
                    #[cfg(feature = "test-hooks")]
                    if std::env::var("GUARDIAN_TEST_DEFI_SCAN_METRICS").as_deref() == Ok("1") {
                        println!(
                            "{}",
                            json!({"kind":"defi_guard_scan_sample",
                            "started_unix_ns":scan_started_unix_ns,
                            "elapsed_ms":scan_started.elapsed().as_secs_f64() * 1000.0,
                            "scan_mode":if targeted.is_some() {"target"} else {"full"},
                            "ok":result.is_ok()})
                        );
                    }
                    if let Ok(mut health) = health_thread.lock() {
                        match result {
                            Ok(is_released) => {
                                if is_released {
                                    released_thread.store(true, Ordering::Release);
                                }
                                // Only a full scan proves that the fallback
                                // inventory is healthy. A targeted read must
                                // not hide a failing reconciliation scan.
                                if targeted.is_none() {
                                    health.last_scan = Some(Instant::now());
                                    scan_error = None;
                                }
                            }
                            Err(error) => {
                                scan_error = Some(error.clone());
                                eprintln!("DeFi guard: {error}");
                            }
                        }
                        health.last_error =
                            scan_error.clone().or_else(|| confirmation_error.clone());
                    }
                    if released_thread.load(Ordering::Acquire) {
                        break;
                    }
                }
                match confirmation_result.try_recv() {
                    Ok((resolved, error)) => {
                        for signature in resolved {
                            pending.remove(&signature);
                        }
                        confirmation_error = error;
                        confirmation_in_flight = false;
                        next_confirmation_at = Instant::now()
                            + if confirmation_error.is_some() {
                                Duration::from_secs(1)
                            } else if confirmation_wake.is_some() && !pending.is_empty() {
                                // Waking on every completed RPC must not turn
                                // an unconfirmed signature into a busy loop.
                                Duration::from_millis(100)
                            } else {
                                Duration::ZERO
                            };
                        if let Ok(mut health) = health_thread.lock() {
                            health.last_error =
                                scan_error.clone().or_else(|| confirmation_error.clone());
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => {
                        confirmation_error = Some("DeFi confirmation worker stopped".into());
                        if last_confirmation_restart.elapsed() >= Duration::from_secs(1) {
                            (confirmation_request, confirmation_result) = start_confirmation_worker(
                                confirmation_rpc_url.clone(),
                                program,
                                config,
                                confirmation_wake.clone(),
                            );
                            confirmation_in_flight = false;
                            last_confirmation_restart = Instant::now();
                            next_confirmation_at = Instant::now();
                        }
                        if let Ok(mut health) = health_thread.lock() {
                            health.last_error =
                                scan_error.clone().or_else(|| confirmation_error.clone());
                        }
                    }
                }
                if !confirmation_in_flight
                    && (!pending.is_empty() || confirmation_error.is_some())
                    && Instant::now() >= next_confirmation_at
                {
                    if confirmation_request.try_send(pending.clone()).is_ok() {
                        confirmation_in_flight = true;
                    }
                }
                let wait = if confirmation_wake.is_some()
                    && !confirmation_in_flight
                    && !pending.is_empty()
                {
                    next_confirmation_at
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(250))
                } else {
                    Duration::from_millis(250)
                };
                if backlog.is_empty() {
                    match receiver.recv_timeout(wait) {
                        Ok(next) => backlog.push_back(next),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                while let Ok(next) = receiver.try_recv() {
                    backlog.push_back(next);
                }
                #[cfg(feature = "test-hooks")]
                let priority_enabled =
                    std::env::var("GUARDIAN_TEST_DEFI_PRIORITY_OFF").as_deref() != Ok("1");
                #[cfg(not(feature = "test-hooks"))]
                let priority_enabled = true;
                request = if priority_enabled {
                    pop_priority_scan(&mut backlog)
                } else {
                    backlog.pop_front()
                };
            }
        });
        Ok(Self {
            sender,
            owner_hex: hex::encode(program.to_bytes()),
            config_hex: hex::encode(config.to_bytes()),
            policy: approved,
            health,
            started: Instant::now(),
            state: file.state.clone(),
            pending_feed_slots: Mutex::new(VecDeque::new()),
            slot_wake_enabled: {
                #[cfg(feature = "test-hooks")]
                {
                    std::env::var("GUARDIAN_TEST_DISABLE_DEFI_SLOT_WAKE").as_deref() != Ok("1")
                }
                #[cfg(not(feature = "test-hooks"))]
                {
                    true
                }
            },
            released,
            council: council.clone(),
            genesis,
        })
    }
    pub fn on_event(&self, value: &Value) {
        if self.is_released() {
            return;
        }
        if self.slot_wake_enabled
            && value["kind"] == "slot"
            && matches!(value["status"].as_u64(), Some(2 | 3))
        {
            if let (Some(slot), Ok(mut pending)) =
                (value["slot"].as_u64(), self.pending_feed_slots.lock())
            {
                let due = take_confirmed_slot_hints(&mut pending, slot, Instant::now());
                if !due.is_empty() {
                    // This is a wake-up hint, never a policy input. scan_once
                    // still reads the proposal and config at confirmed commitment.
                    // A single confirmed slot can contain many proposals.
                    // Read each batch with the same confirmed config snapshot
                    // instead of repeating config and blockhash RPCs per key.
                    // getMultipleAccounts accepts at most 100 addresses; two
                    // slots are reserved for config and the guardian signer.
                    let mut seen = HashSet::new();
                    let due: Vec<Pubkey> =
                        due.into_iter().filter(|key| seen.insert(*key)).collect();
                    #[cfg(feature = "test-hooks")]
                    let batch_enabled = std::env::var("GUARDIAN_TEST_DEFI_BATCH_SLOT_WAKE_OFF")
                        .as_deref()
                        != Ok("1");
                    #[cfg(not(feature = "test-hooks"))]
                    let batch_enabled = true;
                    let queued: usize = if batch_enabled {
                        due.chunks(98)
                            .filter_map(|keys| {
                                self.sender
                                    .try_send(ScanRequest::Proposals(keys.to_vec()))
                                    .is_ok()
                                    .then_some(keys.len())
                            })
                            .sum()
                    } else {
                        due.iter()
                            .filter(|key| {
                                self.sender.try_send(ScanRequest::Proposal(**key)).is_ok()
                            })
                            .count()
                    };
                    println!(
                        "{}",
                        json!({"kind":"defi_guard_slot_wake", "slot":slot,
                            "queued":queued > 0, "due_count":due.len(),
                            "queued_count":queued, "worker_unix_ns":crate::unix_ns()})
                    );
                }
            }
        }
        if value["kind"] == "account"
            && value["owner_hex"].as_str() == Some(&self.owner_hex)
            && value["data_hex"].as_str().is_some_and(|d| {
                d.starts_with("d7")
                    || (d.starts_with("c7")
                        && value["pubkey_hex"].as_str() == Some(&self.config_hex))
            })
        {
            let pending_hint = value["data_hex"]
                .as_str()
                .is_some_and(is_pending_proposal_hex);
            let proposal_key = value["pubkey_hex"]
                .as_str()
                .and_then(|encoded| hex::decode(encoded).ok())
                .and_then(|bytes| Pubkey::try_from(bytes.as_slice()).ok());
            if pending_hint {
                if let (Some(slot), Some(proposal), Ok(mut pending)) = (
                    value["slot"].as_u64(),
                    proposal_key,
                    self.pending_feed_slots.lock(),
                ) {
                    if pending.len() >= MAX_PENDING_FEED_SLOTS {
                        pending.pop_front(); // Periodic confirmed scan remains the fallback.
                    }
                    pending.push_back((slot, Instant::now(), proposal));
                }
            }
            #[cfg(feature = "test-hooks")]
            let force_full_scan =
                std::env::var("GUARDIAN_TEST_DEFI_FORCE_FULL_SCAN").as_deref() == Ok("1");
            #[cfg(not(feature = "test-hooks"))]
            let force_full_scan = false;
            let request = if force_full_scan {
                ScanRequest::Full
            } else if value["data_hex"]
                .as_str()
                .is_some_and(|data| data.starts_with("d7"))
            {
                proposal_key.map_or(ScanRequest::Full, ScanRequest::Proposal)
            } else {
                ScanRequest::Full
            };
            let queued = self.sender.try_send(request).is_ok();
            if value["data_hex"]
                .as_str()
                .is_some_and(|data| data.starts_with("d7"))
            {
                let proposal = proposal_key.map(|key| key.to_string());
                println!(
                    "{}",
                    json!({"kind":"defi_guard_wake",
                        "proposal":proposal,
                        "event_slot":value["slot"],
                        "callback_unix_ns":value["created_unix_ns"],
                        "receiver_unix_ns":value["received_unix_ns"],
                        "worker_unix_ns":crate::unix_ns(),
                        "queued":queued, "pending_hint":pending_hint})
                );
            }
        }
    }
    pub fn update(&self, file: &ConfigGuardFile, raw: &str) -> Result<(), String> {
        if self.is_released() {
            return Ok(());
        }
        let next = approvals(file, &self.council, &self.genesis)?;
        validate_quarantine(file)?;
        *self
            .policy
            .write()
            .map_err(|_| "DeFi policy lock poisoned")? = ValidatedPolicy {
            raw: raw.to_owned(),
            approvals: next,
            cap_envelope: cap_envelope(file, &self.council, &self.genesis)?,
            quarantine_until_slot: file.quarantine_until_slot,
        };
        let _ = self.sender.try_send(ScanRequest::Full);
        Ok(())
    }

    pub fn request_scan(&self) {
        let _ = self.sender.try_send(ScanRequest::Full);
    }
    pub fn health_issue(&self) -> Option<String> {
        if self.is_released() {
            return None;
        }
        let health = self.health.lock().ok()?;
        if let Some(error) = &health.last_error {
            return Some(error.clone());
        }
        if health
            .last_scan
            .is_none_or(|at| at.elapsed() > Duration::from_secs(10))
            && self.started.elapsed() > Duration::from_secs(3)
        {
            return Some("DeFi guard scan stale".into());
        }
        None
    }
    pub fn approval_count(&self) -> Option<usize> {
        self.policy.read().ok().map(|p| p.approvals.len())
    }
    pub fn state(&self) -> &str {
        &self.state
    }
    pub fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
}

fn accepted_approvals(
    path: &str,
    shared: &RwLock<ValidatedPolicy>,
    active_policy_raw: &RwLock<String>,
) -> Result<
    (
        HashMap<u64, ConfigApproval>,
        Option<CapEnvelope>,
        String,
        u64,
    ),
    String,
> {
    let active = active_policy_raw
        .read()
        .map_err(|_| "active policy lock is unavailable")?;
    if active.is_empty() {
        // Invalid/missing policy is an emergency denial, not a reason to
        // preserve approvals that may already have produced an onchain Ack.
        return Ok((HashMap::new(), None, String::new(), u64::MAX));
    }
    let raw = crate::local_file::read_private(path)
        .map_err(|e| format!("cannot read DeFi policy: {e}"))?;
    let policy = shared.read().map_err(|_| "DeFi policy lock poisoned")?;
    if raw != policy.raw || policy.raw != *active {
        return Err("DeFi policy changed before main worker validated its revision".into());
    }
    Ok((
        policy.approvals.clone(),
        policy.cap_envelope.clone(),
        policy.raw.clone(),
        policy.quarantine_until_slot,
    ))
}

fn guard_id(program: Pubkey, config: Pubkey) -> cancel_replay::GuardId {
    cancel_replay::GuardId {
        adapter: "defi_admin",
        program,
        config,
        mint: None,
    }
}

fn confirmed_blockhash_at_or_after(
    rpc: &RpcClient,
    min_slot: u64,
) -> Result<(u64, Hash, u64), String> {
    let latest: Response<RpcBlockhash> = rpc
        .send(
            RpcRequest::GetLatestBlockhash,
            json!([CommitmentConfig::confirmed()]),
        )
        .map_err(|e| e.to_string())?;
    parse_confirmed_blockhash(latest, min_slot)
}

fn parse_confirmed_blockhash(
    latest: Response<RpcBlockhash>,
    min_slot: u64,
) -> Result<(u64, Hash, u64), String> {
    if latest.context.slot < min_slot {
        return Err("DeFi blockhash RPC context is behind the config snapshot".into());
    }
    let hash = latest
        .value
        .blockhash
        .parse::<Hash>()
        .map_err(|e| format!("invalid DeFi blockhash: {e}"))?;
    Ok((
        latest.context.slot,
        hash,
        latest.value.last_valid_block_height,
    ))
}

fn emit_confirmed(
    record: &action_replay::Record,
    proposal: Proposal,
    observed_slot: u64,
) -> Result<(), String> {
    let is_ack = record.action == action_replay::ActionKind::Ack;
    incident::emit(incident::CaseRecord::confirmed(incident::CaseInput {
        protocol: "defi_admin",
        program: record.guard.program,
        config: record.guard.config,
        subject: record.subject,
        risk_type: match proposal.kind {
            1 => "collateral_listing",
            2 => "oracle_change",
            3 => "withdraw_cap_change",
            4 => "authority_return",
            _ => "unknown_config_change",
        },
        proposal: record.proposal,
        proposal_id: proposal.id,
        observed_slot,
        action: record.action.label(),
        signature: record.signature,
        proposal_eta_slot: proposal.eta,
        executed_after_ack: is_ack && proposal.status == 2,
        details: json!({"proposal_status":proposal.status,"operation_kind":proposal.kind,
            "value_hex":hex::encode(proposal.value),"expected_epoch":proposal.epoch,
            "ack_expiry_slot":proposal.ack_expiry}),
    }))
}

fn expired_action_is_unapplied(record: &action_replay::Record, proposal: Proposal) -> bool {
    proposal.id == record.proposal_id
        && proposal.status == 0
        && match record.action {
            action_replay::ActionKind::Cancel => true,
            action_replay::ActionKind::Ack => proposal.ack_expiry == 0,
        }
}

fn expired_action_is_moot_after_cancel(record: &action_replay::Record, proposal: Proposal) -> bool {
    proposal.id == record.proposal_id && proposal.status == 1
}

fn missing_history_ack_is_already_effective(
    record: &action_replay::Record,
    proposal: Proposal,
) -> bool {
    record.action == action_replay::ActionKind::Ack
        && proposal.id == record.proposal_id
        && (proposal.status == 2 || (proposal.status == 0 && proposal.ack_expiry > 0))
}

#[derive(Debug, PartialEq, Eq)]
enum MissingHistoryResolution {
    CancelledMoot,
    AckEffectPresent,
    ExpiredUnapplied,
    ManualNoExpiry,
    ManualChanged,
}

fn classify_missing_history(
    record: &action_replay::Record,
    proposal: Proposal,
) -> MissingHistoryResolution {
    if expired_action_is_moot_after_cancel(record, proposal) {
        MissingHistoryResolution::CancelledMoot
    } else if missing_history_ack_is_already_effective(record, proposal) {
        MissingHistoryResolution::AckEffectPresent
    } else if record.last_valid_block_height.is_none() {
        MissingHistoryResolution::ManualNoExpiry
    } else if expired_action_is_unapplied(record, proposal) {
        MissingHistoryResolution::ExpiredUnapplied
    } else {
        MissingHistoryResolution::ManualChanged
    }
}

fn reconcile_one_pending(
    rpc: &RpcClient,
    program: Pubkey,
    config: Pubkey,
    pending: &mut HashMap<Signature, PendingAction>,
    signature: Signature,
) -> Result<(), String> {
    let Some(entry) = pending.get(&signature) else {
        return Ok(());
    };
    let status = rpc
        .get_signature_statuses_with_history(&[signature])
        .map_err(|e| format!("DeFi confirmation RPC failed: {e}"))?
        .value
        .into_iter()
        .next()
        .flatten();
    if status.is_none() {
        if let Some(last_valid) = entry.record.last_valid_block_height {
            let finalized_height = rpc
                .get_block_height_with_commitment(CommitmentConfig::finalized())
                .map_err(|e| format!("DeFi finalized block-height RPC failed: {e}"))?;
            if finalized_height <= last_valid {
                return Ok(());
            }
        }
        let response = rpc
            .get_account_with_commitment(&entry.record.proposal, CommitmentConfig::finalized())
            .map_err(|e| format!("DeFi missing-history effect RPC failed: {e}"))?;
        let account = response
            .value
            .ok_or("DeFi missing-history proposal missing")?;
        let proposal = parse_proposal(&account, program, config, entry.record.proposal)?;
        let note = match classify_missing_history(&entry.record, proposal) {
            MissingHistoryResolution::CancelledMoot =>
                "proposal was cancelled; transaction outcome is unknown",
            MissingHistoryResolution::AckEffectPresent =>
                "on-chain Ack effect exists; signature outcome is unknown",
            MissingHistoryResolution::ExpiredUnapplied =>
                "transaction expired without effect; retry is permitted",
            MissingHistoryResolution::ManualNoExpiry =>
                return Err(format!("DeFi action {signature} has no recorded expiry and no conclusive on-chain effect; manual reconciliation required")),
            MissingHistoryResolution::ManualChanged =>
                return Err(format!("DeFi action {signature} history unavailable after expiry, but proposal changed; manual reconciliation required")),
        };
        action_replay::resolved(guard_id(program, config), signature)?;
        pending.remove(&signature);
        eprintln!("DeFi action {signature} resolved without signature history: {note}");
        return Ok(());
    }
    let Some(status) = status.filter(|s| s.satisfies_commitment(CommitmentConfig::confirmed()))
    else {
        return Ok(());
    };
    if status.err.is_none() && status.status.is_ok() {
        let response = rpc
            .get_account_with_commitment(&entry.record.proposal, CommitmentConfig::confirmed())
            .map_err(|e| format!("DeFi effect RPC failed: {e}"))?;
        if response.context.slot < status.slot {
            return Err("DeFi effect snapshot predates confirmed signature".into());
        }
        let account = response
            .value
            .ok_or("DeFi proposal missing after confirmed action")?;
        let proposal = parse_proposal(&account, program, config, entry.record.proposal)?;
        let effected = match entry.record.action {
            action_replay::ActionKind::Cancel => proposal.status == 1,
            action_replay::ActionKind::Ack => proposal.ack_expiry > 0 || proposal.status == 2,
        };
        if proposal.id != entry.record.proposal_id || !effected {
            return Err("DeFi confirmed action effect not visible".into());
        }
        emit_confirmed(&entry.record, proposal, response.context.slot)?;
    }
    action_replay::resolved(guard_id(program, config), signature)?;
    pending.remove(&signature);
    Ok(())
}

fn reconcile_pending(
    rpc: &RpcClient,
    program: Pubkey,
    config: Pubkey,
    pending: &mut HashMap<Signature, PendingAction>,
) -> Result<(), String> {
    let signatures: Vec<Signature> = pending.keys().copied().collect();
    let mut first_error = None;
    for signature in signatures {
        if let Err(error) = reconcile_one_pending(rpc, program, config, pending, signature) {
            first_error.get_or_insert(error);
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(())
}

fn read_pending_proposals(
    rpc: &RpcClient,
    program: Pubkey,
    config_key: Pubkey,
) -> Result<Vec<(Pubkey, Account)>, String> {
    rpc.get_program_accounts_with_config(
        &program,
        RpcProgramAccountsConfig {
            filters: Some(vec![
                RpcFilterType::DataSize(PROPOSAL_LEN as u64),
                RpcFilterType::Memcmp(Memcmp::new_raw_bytes(0, vec![0xD7])),
                RpcFilterType::Memcmp(Memcmp::new_raw_bytes(2, vec![0])),
                RpcFilterType::Memcmp(Memcmp::new_raw_bytes(3, config_key.to_bytes().to_vec())),
            ]),
            account_config: RpcAccountInfoConfig {
                encoding: Some(UiAccountEncoding::Base64),
                commitment: Some(CommitmentConfig::confirmed()),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .map_err(|e| e.to_string())
}

fn scan_once(
    rpc: &RpcClient,
    policy_path: &str,
    program: Pubkey,
    config_key: Pubkey,
    state: Pubkey,
    guardian: &Keypair,
    council: &Council,
    auto_decrease_floor: Option<u64>,
    policy: &RwLock<ValidatedPolicy>,
    active_policy_raw: &RwLock<String>,
    pending: &mut HashMap<Signature, PendingAction>,
    review_started: &mut HashMap<Pubkey, (Authorization, String, Instant)>,
    last_recovery_veto: &mut Option<(u64, Instant)>,
    targets: Option<&[Pubkey]>,
    confirmed_proposal_hint: bool,
) -> Result<bool, String> {
    let scan_started = Instant::now();
    let scan_started_unix_ns = crate::unix_ns();
    // Preserve the timing field for existing reports; confirmations now run
    // on an independent RPC worker and are not part of this scan.
    let reconcile_ms = 0.0;
    let (snapshot, config_read_ms, config, recovery_error, prefetched_full, prefetched_hash) =
        thread::scope(|scope| {
            let mut addresses = vec![config_key, guardian.pubkey()];
            if let Some(targets) = targets {
                addresses.extend_from_slice(targets);
            }
            addresses.push(state);
            #[cfg(feature = "test-hooks")]
            let parallel_full_reads =
                std::env::var("GUARDIAN_TEST_DEFI_PARALLEL_FULL_OFF").as_deref() != Ok("1");
            #[cfg(not(feature = "test-hooks"))]
            let parallel_full_reads = true;
            #[cfg(feature = "test-hooks")]
            let parallel_hash_read =
                std::env::var("GUARDIAN_TEST_DEFI_PARALLEL_HASH_OFF").as_deref() != Ok("1");
            #[cfg(not(feature = "test-hooks"))]
            let parallel_hash_read = true;
            let prefetched_full = (targets.is_none() && parallel_full_reads).then(|| {
                scope.spawn(|| {
                    let started = Instant::now();
                    let result = read_pending_proposals(rpc, program, config_key);
                    (result, started.elapsed().as_secs_f64() * 1000.0)
                })
            });
            let prefetched_hash =
                (targets.is_some() && confirmed_proposal_hint && parallel_hash_read).then(|| {
                    scope.spawn(|| {
                        let started = Instant::now();
                        let result: Result<Response<RpcBlockhash>, String> = rpc
                            .send(
                                RpcRequest::GetLatestBlockhash,
                                json!([CommitmentConfig::confirmed()]),
                            )
                            .map_err(|e| e.to_string());
                        (
                            result,
                            started.elapsed().as_secs_f64() * 1000.0,
                            Instant::now(),
                        )
                    })
                });
            let snapshot_started = Instant::now();
            let snapshot = rpc
                .get_multiple_accounts_with_commitment(&addresses, CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            let config_read_ms = snapshot_started.elapsed().as_secs_f64() * 1000.0;
            let config_account = snapshot
                .value
                .first()
                .and_then(Option::as_ref)
                .ok_or("DeFi config account missing")?;
            let config = parse_config(config_account, program, config_key, state)?;
            if config.released {
                return Ok::<_, String>((snapshot, config_read_ms, config, None, None, None));
            }
            if config.guardian != guardian.pubkey() {
                return Err("DeFi guardian signer does not match chain config".into());
            }
            let balance = snapshot
                .value
                .get(1)
                .and_then(Option::as_ref)
                .map_or(0, |account| account.lamports);
            if !can_pay_guardian_fee(balance) {
                return Err(format!(
                    "DeFi guardian cannot pay even one transaction fee: {balance} lamports"
                ));
            }
            if balance < crate::FEE_RESERVE_LAMPORTS {
                // A low reserve is an operator alert, never a reason to skip a veto or
                // a malicious-proposal Cancel while the signer can still pay fees.
                println!(
                    "{}",
                    json!({"kind":"defi_guardian_low_fee_reserve", "balance_lamports":balance, "reserve_lamports":crate::FEE_RESERVE_LAMPORTS, "observed_unix_ns":crate::unix_ns()})
                );
            }
            let mut recovery_error = None;
            if config.pending_recovery {
                let slot = rpc
                    .get_slot_with_commitment(CommitmentConfig::confirmed())
                    .map_err(|e| e.to_string())?;
                if slot >= config.pending_recovery_ready_slot {
                    recovery_error = Some(
                        "DeFi recovery veto window ended; operator intervention required"
                            .to_owned(),
                    );
                } else if !last_recovery_veto.as_ref().is_some_and(|(nonce, sent)| {
                    *nonce == config.pending_recovery_nonce
                        && sent.elapsed() < Duration::from_secs(2)
                }) {
                    let ix = Instruction {
                        program_id: program,
                        accounts: vec![
                            AccountMeta::new(config_key, false),
                            AccountMeta::new_readonly(guardian.pubkey(), true),
                        ],
                        data: [&[7][..], &config.pending_recovery_nonce.to_le_bytes()].concat(),
                    };
                    let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
                    let tx = Transaction::new_signed_with_payer(
                        &[ix],
                        Some(&guardian.pubkey()),
                        &[guardian],
                        blockhash,
                    );
                    *last_recovery_veto = Some((config.pending_recovery_nonce, Instant::now()));
                    if let Err(error) = rpc.send_transaction(&tx) {
                        recovery_error =
                            Some(format!("DeFi recovery veto submission uncertain: {error}"));
                    }
                }
            } else {
                *last_recovery_veto = None;
            }
            let prefetched_full = prefetched_full.map(|task| {
                task.join().unwrap_or_else(|_| {
                    (
                        Err("DeFi proposal inventory RPC worker panicked".into()),
                        0.0,
                    )
                })
            });
            let prefetched_hash = prefetched_hash.map(|task| task.join().ok());
            Ok::<_, String>((
                snapshot,
                config_read_ms,
                config,
                recovery_error,
                prefetched_full,
                prefetched_hash,
            ))
        })?;
    if config.released {
        let finalized = rpc
            .get_account_with_commitment(&config_key, CommitmentConfig::finalized())
            .map_err(|e| format!("DeFi release finality check failed: {e}"))?;
        let Some(finalized) = finalized.value else {
            return Err("DeFi released config missing at finalized commitment".into());
        };
        if finalized.owner != program
            || finalized.data.len() != CONFIG_LEN
            || finalized.data[0] != 0xC8
            || snapshot.value[0]
                .as_ref()
                .is_none_or(|confirmed| confirmed.data != finalized.data)
        {
            // A confirmed release may still roll back. Keep the handler alive
            // until a finalized config proves that the guard is terminal.
            return Ok(false);
        }
        println!(
            "{}",
            json!({"kind":"defi_guard_released","config":config_key.to_string(),"observed_unix_ns":crate::unix_ns()})
        );
        return Ok(true);
    }
    let (accounts, proposal_list_ms) = if let Some(targets) = targets {
        let accounts = targets
            .iter()
            .enumerate()
            .filter_map(|(index, target)| {
                snapshot
                    .value
                    .get(index + 2)
                    .and_then(Option::as_ref)
                    .map(|account| (*target, account.clone()))
            })
            .collect::<Vec<_>>();
        (accounts, 0.0)
    } else {
        match prefetched_full {
            Some((result, elapsed_ms)) => (result?, elapsed_ms),
            None => {
                let started = Instant::now();
                let accounts = read_pending_proposals(rpc, program, config_key)?;
                (accounts, started.elapsed().as_secs_f64() * 1000.0)
            }
        }
    };
    let market = snapshot.value.last().and_then(Option::as_ref);
    // A confirmed blockhash response carries the slot used for policy expiry
    // checks. Fetch it only when a proposal actually needs a decision.
    // A speculative hash is only usable if its confirmed context is at least
    // as recent as the account snapshot. A stale or failed read falls back to
    // the normal sequential RPC before any transaction is signed.
    let (mut latest, prefetched_hash_ms, hash_fetched_at) = match prefetched_hash {
        Some(Some((Ok(response), elapsed_ms, fetched_at))) => (
            parse_confirmed_blockhash(response, snapshot.context.slot).ok(),
            elapsed_ms,
            fetched_at,
        ),
        Some(Some((Err(_), elapsed_ms, _))) => (None, elapsed_ms, Instant::now()),
        Some(None) => (None, 0.0, Instant::now()),
        None => (None, 0.0, Instant::now()),
    };
    let parallel_hash_used = latest.is_some();
    let mut slot_read_ms = 0.0;
    let mut hash_fetched_at = hash_fetched_at;
    let mut action_error = None;
    for (proposal_key, account) in accounts {
        let proposal_started = Instant::now();
        let proposal = parse_proposal(&account, program, config_key, proposal_key)?;
        if proposal.status != 0 || proposal.epoch != config.epoch || proposal.id < config.min_id {
            continue;
        }
        let latest_pending = pending
            .values()
            .filter(|entry| entry.record.proposal == proposal_key)
            .max_by_key(|entry| entry.sent_at);
        // A recent Cancel takes precedence over any later approval. The normal
        // decision path below would also defer it, so no slot or blockhash RPC
        // is needed until its retry window ends.
        if latest_pending.is_some_and(|entry| {
            entry.record.action == action_replay::ActionKind::Cancel
                && entry.sent_at.elapsed() < Duration::from_secs(5)
        }) {
            continue;
        }
        let mut blockhash_ms = 0.0;
        let first_fetch = latest.is_none();
        if first_fetch || hash_fetched_at.elapsed() >= Duration::from_secs(2) {
            let fetch_started = Instant::now();
            let min_slot = latest
                .as_ref()
                .map_or(snapshot.context.slot, |(slot, _, _)| *slot);
            latest = Some(confirmed_blockhash_at_or_after(rpc, min_slot)?);
            let fetch_ms = fetch_started.elapsed().as_secs_f64() * 1000.0;
            if first_fetch {
                slot_read_ms = fetch_ms;
            } else {
                blockhash_ms = fetch_ms;
            }
            hash_fetched_at = Instant::now();
        }
        let (now, blockhash, last_valid_block_height) =
            latest.ok_or("DeFi proposal has no confirmed blockhash")?;
        let (approvals, envelope, accepted_raw, quarantine_until) =
            accepted_approvals(policy_path, policy, active_policy_raw)?;
        let authorization = (!council.is_member(config.admin)
            && !council.is_member(config.guardian)
            && !admin_recovery_pending(&config, snapshot.context.slot))
        .then(|| {
            authorization_for(
                approvals.get(&proposal.id),
                envelope.as_ref(),
                auto_decrease_floor,
                &proposal,
                now,
                quarantine_until,
                config.target_kind,
                config.automation_supported,
                config.authorization_nonce,
                program,
                config.target_program,
                state,
                market,
            )
        })
        .flatten();
        let allowed = authorization.is_some();
        let deadline = authorization
            .as_ref()
            .map_or(0, Authorization::expires_at_slot);
        if allowed && proposal.ack_expiry >= now && proposal.ack_expiry > 0 {
            review_started.remove(&proposal_key);
            continue;
        }
        if !allowed && proposal.status != 0 {
            continue;
        }
        if allowed {
            let approval = authorization
                .as_ref()
                .expect("allowed authorization exists");
            let review_started_now = review_started
                .get(&proposal_key)
                .is_none_or(|(previous, raw, _)| previous != approval || raw != &accepted_raw);
            if !config_review_ready(
                review_started,
                proposal_key,
                approval,
                &accepted_raw,
                Instant::now(),
            ) {
                if review_started_now && approval.review_seconds() > 0 {
                    println!(
                        "{}",
                        json!({
                            "kind": "guardian_review_pending",
                            "protocol": "defi_admin",
                            "proposal": proposal_key.to_string(),
                            "proposal_id": proposal.id,
                            "review_seconds": approval.review_seconds(),
                            "expires_at_slot": approval.expires_at_slot(),
                            "authorization_lane": approval.lane(),
                            "observed_unix_ns": crate::unix_ns(),
                        })
                    );
                }
                continue;
            }
            // Keep the on-chain Ack window short. Before this window, a
            // revoked approval or RPC outage cannot leave an executable Ack.
            if !crate::ack_window_open(now, proposal.eta) {
                continue;
            }
            // A policy edit observed before signing must defer the Ack. The
            // next scan will load and evaluate the new revision instead.
            if crate::local_file::read_private(policy_path)? != accepted_raw {
                continue;
            }
        } else {
            review_started.remove(&proposal_key);
        }
        // The CLI writer uses this same lock. Keep it through sendTransaction
        // so a revoke and an Ack have an unambiguous local ordering.
        let _ack_policy_lock = if allowed {
            let lock = crate::policy_lock::try_lock_policy(std::path::Path::new(policy_path))?;
            let (current, current_envelope, current_raw, current_quarantine_until) =
                accepted_approvals(policy_path, policy, active_policy_raw)?;
            let current_authorization = authorization_for(
                current.get(&proposal.id),
                current_envelope.as_ref(),
                auto_decrease_floor,
                &proposal,
                now,
                current_quarantine_until,
                config.target_kind,
                config.automation_supported,
                config.authorization_nonce,
                program,
                config.target_program,
                state,
                market,
            );
            if current_raw != accepted_raw
                || now < current_quarantine_until
                || current_authorization != authorization
            {
                continue;
            }
            Some(lock)
        } else {
            None
        };
        let (tag, data) = if allowed {
            let mut bytes = vec![2];
            bytes.extend_from_slice(&proposal.id.to_le_bytes());
            bytes.push(proposal.kind);
            bytes.extend_from_slice(&proposal.value);
            bytes.extend_from_slice(&deadline.to_le_bytes());
            ("ack", bytes)
        } else {
            ("cancel", vec![3])
        };
        let action = if allowed {
            action_replay::ActionKind::Ack
        } else {
            action_replay::ActionKind::Cancel
        };
        if let Some(entry) = latest_pending {
            if entry.record.action == action
                || (entry.record.action == action_replay::ActionKind::Cancel && allowed)
            {
                if action == action_replay::ActionKind::Ack
                    || entry.sent_at.elapsed() < Duration::from_secs(5)
                {
                    continue;
                }
            }
        }
        let ix = Instruction {
            program_id: program,
            accounts: vec![
                AccountMeta::new_readonly(guardian.pubkey(), true),
                AccountMeta::new(config_key, false),
                AccountMeta::new(proposal_key, false),
            ],
            data,
        };
        let proposal_decision_ms = proposal_started.elapsed().as_secs_f64() * 1000.0;
        let sign_started = Instant::now();
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&guardian.pubkey()),
            &[guardian],
            blockhash,
        );
        let sign_ms = sign_started.elapsed().as_secs_f64() * 1000.0;
        let record = action_replay::Record {
            guard: guard_id(program, config_key),
            proposal: proposal_key,
            proposal_id: proposal.id,
            subject: config.state,
            action,
            signature: tx.signatures[0],
            last_valid_block_height: Some(last_valid_block_height),
        };
        let journal_started = Instant::now();
        let journal_error = match action_replay::intent(&record) {
            Ok(()) => None,
            Err(error) if action == action_replay::ActionKind::Cancel => Some(error),
            Err(error) => {
                action_error = Some(format!("cannot journal DeFi Ack: {error}"));
                continue;
            }
        };
        let journal_ms = journal_started.elapsed().as_secs_f64() * 1000.0;
        pending.insert(
            record.signature,
            PendingAction {
                record,
                sent_at: Instant::now(),
            },
        );
        #[cfg(feature = "test-hooks")]
        if action == action_replay::ActionKind::Ack
            && std::env::var("GUARDIAN_TEST_DEFI_ACK_HOLD_ID")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                == Some(proposal.id)
        {
            let hold_ms = std::env::var("GUARDIAN_TEST_DEFI_ACK_HOLD_MS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                .min(2_000);
            println!(
                "{}",
                json!({"kind":"guardian_test_ack_policy_lock_held",
                    "protocol":"defi_admin", "proposal_id":proposal.id,
                    "hold_ms":hold_ms})
            );
            std::thread::sleep(Duration::from_millis(hold_ms));
        }
        let send_started = Instant::now();
        let result = rpc.send_transaction(&tx);
        let send_rpc_ms = send_started.elapsed().as_secs_f64() * 1000.0;
        println!(
            "{}",
            json!({
                "kind":"defi_guard_timing", "stage":"send_response",
                "scan_mode":if targets.is_some() {"target"} else {"full"},
                "target_count":targets.map_or(0, <[Pubkey]>::len),
                "proposal":proposal_key.to_string(), "id":proposal.id,
                "action":tag, "signature":tx.signatures[0].to_string(),
                "authorization_lane":authorization.as_ref().map(Authorization::lane),
                "scan_started_unix_ns":scan_started_unix_ns,
                "send_response_unix_ns":crate::unix_ns(),
                "reconcile_ms":reconcile_ms, "config_read_ms":config_read_ms,
                "proposal_list_ms":proposal_list_ms, "slot_read_ms":slot_read_ms,
                "slot_and_blockhash_ms":slot_read_ms,
                "prefetched_hash_ms":prefetched_hash_ms,
                "parallel_hash_used":parallel_hash_used,
                "proposal_decision_ms":proposal_decision_ms,
                "blockhash_ms":blockhash_ms, "sign_ms":sign_ms,
                "journal_ms":journal_ms, "send_rpc_ms":send_rpc_ms,
                "scan_to_send_response_ms":scan_started.elapsed().as_secs_f64()*1000.0,
                "send_ok":result.is_ok()
            })
        );
        if let Some(error) = journal_error {
            action_error = Some(format!(
                "DeFi Cancel sent without durable action journal: {error}"
            ));
            continue;
        }
        if let Err(error) = result {
            action_error = Some(format!(
                "DeFi guard action {tag} proposal {} uncertain: {error}",
                proposal.id
            ));
        }
    }
    if let Some(error) = action_error {
        return Err(error);
    }
    if let Some(error) = recovery_error {
        return Err(error);
    }
    if config.pending_recovery {
        return Err("DeFi recovery request pending; guardian veto submitted".into());
    }
    if pending
        .values()
        .any(|entry| entry.sent_at.elapsed() >= Duration::from_secs(3))
    {
        return Err(format!(
            "{} DeFi action confirmation(s) pending",
            pending.len()
        ));
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn blockhash_context_must_not_regress_behind_config_snapshot() {
        let hash = Hash::new_unique();
        let response: Response<RpcBlockhash> = serde_json::from_value(json!({
            "context": {"slot": 42},
            "value": {"blockhash": hash.to_string(), "lastValidBlockHeight": 150}
        }))
        .unwrap();
        assert_eq!(
            parse_confirmed_blockhash(response.clone(), 42).unwrap(),
            (42, hash, 150)
        );
        assert!(parse_confirmed_blockhash(response, 43).is_err());
    }

    #[test]
    fn confirmed_slot_wakes_only_recent_matching_defi_proposals() {
        let now = Instant::now();
        let old = Pubkey::new_unique();
        let first = Pubkey::new_unique();
        let second = Pubkey::new_unique();
        let mut slots = VecDeque::from([
            (100, now - Duration::from_secs(6), old),
            (101, now, first),
            (102, now, second),
        ]);
        assert!(take_confirmed_slot_hints(&mut slots, 100, now).is_empty());
        assert_eq!(slots.len(), 2);
        assert_eq!(take_confirmed_slot_hints(&mut slots, 101, now), vec![first]);
        assert_eq!(slots.len(), 1);
        assert!(take_confirmed_slot_hints(&mut slots, 101, now).is_empty());
        assert_eq!(
            take_confirmed_slot_hints(&mut slots, 102, now),
            vec![second]
        );
        assert!(slots.is_empty());
    }

    #[test]
    fn urgent_full_and_confirmed_batch_precede_processed_hints() {
        let key = Pubkey::new_unique();
        let mut backlog = VecDeque::from([
            ScanRequest::Proposal(key),
            ScanRequest::Proposal(key),
            ScanRequest::Proposals(vec![key]),
            ScanRequest::Full,
        ]);
        assert!(matches!(
            pop_priority_scan(&mut backlog),
            Some(ScanRequest::Full)
        ));
        assert!(matches!(
            pop_priority_scan(&mut backlog),
            Some(ScanRequest::Proposals(_))
        ));
        assert!(matches!(
            pop_priority_scan(&mut backlog),
            Some(ScanRequest::Proposal(_))
        ));
    }

    #[test]
    fn processed_hint_is_bounded_and_never_panics_on_non_hex_text() {
        assert!(is_pending_proposal_hex("d70100"));
        assert!(!is_pending_proposal_hex("d70101"));
        assert!(!is_pending_proposal_hex("d7é00"));
        assert!(!is_pending_proposal_hex("d7"));
    }

    #[test]
    fn low_reserve_still_allows_veto_when_one_fee_is_affordable() {
        assert!(!can_pay_guardian_fee(crate::MIN_FEE_LAMPORTS - 1));
        assert!(can_pay_guardian_fee(crate::MIN_FEE_LAMPORTS));
        assert!(can_pay_guardian_fee(crate::FEE_RESERVE_LAMPORTS - 1));
    }

    #[test]
    fn worker_layout_and_seeds_match_onchain_guard() {
        assert_eq!(CONFIG_LEN, gf_config_guard::CONFIG_LEN);
        assert_eq!(PROPOSAL_LEN, gf_config_guard::PROPOSAL_LEN);
        let program = Pubkey::new_unique();
        let state = Pubkey::new_unique();
        let config = Pubkey::find_program_address(&[b"op-config", state.as_ref()], &program).0;
        assert_eq!(config, gf_config_guard::config_pda(&program, &state).0);
        assert_eq!(
            Pubkey::find_program_address(
                &[b"op-proposal", config.as_ref(), &7_u64.to_le_bytes()],
                &program
            )
            .0,
            gf_config_guard::proposal_pda(&program, &config, 7).0
        );
    }

    #[test]
    fn admin_recovery_blocks_until_bounded_expiry_without_extra_rpc() {
        let config = Config {
            released: false,
            admin: Pubkey::new_unique(),
            guardian: Pubkey::new_unique(),
            state: Pubkey::new_unique(),
            target_program: Pubkey::new_unique(),
            target_kind: 0,
            automation_supported: true,
            authorization_nonce: 0,
            min_id: 0,
            epoch: 1,
            pending_recovery: false,
            pending_recovery_nonce: 0,
            pending_recovery_ready_slot: 0,
            admin_recovery_expires_slot: 6000,
        };
        assert!(admin_recovery_pending(&config, 6000));
        assert!(!admin_recovery_pending(&config, 6001));
        let mut cleared = config;
        cleared.admin_recovery_expires_slot = 0;
        assert!(!admin_recovery_pending(&cleared, 0));
    }

    #[test]
    fn defi_review_waits_and_restarts_on_policy_revision() {
        let proposal = Pubkey::new_unique();
        let now = Instant::now();
        let mut seen = HashMap::new();
        let approval = ConfigApproval {
            id: 7,
            execution_epoch: 1,
            authorization_nonce: 0,
            kind: 3,
            value_hex: "01".to_owned() + &"00".repeat(31),
            expires_at_slot: 1000,
            review_seconds: 60,
            genesis_hash: String::new(),
            operator_signatures: Vec::new(),
        };
        let approval = Authorization::Exact(approval);
        assert!(!config_review_ready(
            &mut seen, proposal, &approval, "rev=1", now
        ));
        assert!(config_review_ready(
            &mut seen,
            proposal,
            &approval,
            "rev=1",
            now + Duration::from_secs(60)
        ));
        assert!(!config_review_ready(
            &mut seen,
            proposal,
            &approval,
            "rev=2",
            now + Duration::from_secs(60)
        ));
    }

    #[test]
    fn malformed_approvals_are_rejected() {
        let program = Pubkey::new_unique();
        let state = Pubkey::new_unique();
        let config = Pubkey::find_program_address(&[b"op-config", state.as_ref()], &program).0;
        let genesis = Hash::new_unique();
        let operator = Keypair::new();
        let council = Council::new(&operator.pubkey().to_string(), 1).unwrap();
        let mut file = ConfigGuardFile {
            program: program.to_string(),
            config_account: config.to_string(),
            state: state.to_string(),
            guardian_keypair: None,
            approved_changes: vec![ConfigApproval {
                id: 0,
                execution_epoch: 1,
                authorization_nonce: 0,
                kind: 3,
                value_hex: "00".repeat(32),
                expires_at_slot: 100,
                review_seconds: 0,
                genesis_hash: genesis.to_string(),
                operator_signatures: Vec::new(),
            }],
            signed_cap_envelopes: Vec::new(),
            quarantine_until_slot: 0,
            quarantine_incident: None,
        };
        assert!(validate_guard_files(&[file.clone()], &council, &genesis).is_err());
        file.approved_changes[0].value_hex = "01".to_string() + &"00".repeat(31);
        assert!(validate_guard_files(&[file.clone()], &council, &genesis).is_err());
        let mut bundle = ApprovalBundle {
            program: file.program.clone(),
            config_account: file.config_account.clone(),
            state: file.state.clone(),
            approval: file.approved_changes[0].clone(),
        };
        bundle.sign(&operator).unwrap();
        file.approved_changes[0] = bundle.approval;
        assert!(validate_guard_files(&[file.clone()], &council, &genesis).is_ok());
        let mut forged = file.clone();
        forged.approved_changes[0].value_hex = "63".to_string() + &"00".repeat(31);
        assert!(validate_guard_files(&[forged], &council, &genesis).is_err());
        assert!(validate_guard_files(&[file.clone(), file], &council, &genesis).is_err());
    }

    #[test]
    fn bounded_quarantine_blocks_ack_then_requires_fresh_approval() {
        let file = ConfigGuardFile {
            program: Pubkey::new_unique().to_string(),
            config_account: Pubkey::new_unique().to_string(),
            state: Pubkey::new_unique().to_string(),
            guardian_keypair: None,
            approved_changes: Vec::new(),
            signed_cap_envelopes: Vec::new(),
            quarantine_until_slot: 200,
            quarantine_incident: Some("incident:42".into()),
        };
        assert!(validate_quarantine(&file).is_ok());
        let proposal = Proposal {
            status: 0,
            id: 1,
            kind: 3,
            value: [1; 32],
            eta: 150,
            ack_expiry: 0,
            epoch: 0,
        };
        let approval = ConfigApproval {
            id: 1,
            execution_epoch: 0,
            authorization_nonce: 0,
            kind: 3,
            value_hex: hex::encode(proposal.value),
            expires_at_slot: 250,
            review_seconds: 0,
            genesis_hash: String::new(),
            operator_signatures: Vec::new(),
        };
        assert!(!approval_allowed(Some(&approval), &proposal, 180, 200));
        assert!(approval_allowed(Some(&approval), &proposal, 200, 200));
        let mut stale_epoch = approval.clone();
        stale_epoch.execution_epoch += 1;
        assert!(!approval_allowed(Some(&stale_epoch), &proposal, 200, 200));
        // The CLI clears approvals when quarantine is set, so expiry alone
        // cannot restore an old Ack: an operator must publish a new approval.
        assert!(!approval_allowed(None, &proposal, 200, 200));
        let mut bad = file;
        bad.quarantine_incident = Some("attacker\nvalue".into());
        assert!(validate_quarantine(&bad).is_err());
    }

    #[test]
    fn cap_automation_only_accepts_snapshot_bound_decrease_or_bounded_increase() {
        let guard = Pubkey::new_unique();
        let state = Pubkey::new_unique();
        let target = Pubkey::new_unique();
        let mut data = vec![0u8; 290];
        data[0] = 1;
        data[2..34].copy_from_slice(
            Pubkey::find_program_address(&[b"op-authority", state.as_ref()], &guard)
                .0
                .as_ref(),
        );
        data[162..170].copy_from_slice(&10u64.to_le_bytes());
        data[170..178].copy_from_slice(&100u64.to_le_bytes());
        data[250..282].copy_from_slice(
            Pubkey::find_program_address(&[b"op-risk-authority", state.as_ref()], &guard)
                .0
                .as_ref(),
        );
        let market = Account {
            owner: target,
            data,
            ..Account::default()
        };
        let mut proposal = Proposal {
            status: 0,
            id: 7,
            kind: 3,
            value: [0; 32],
            eta: 100,
            ack_expiry: 0,
            epoch: 2,
        };
        let snapshot = hashv(&[
            b"gf-solend-admin-state-v2",
            &market.data[162..170],
            &market.data[170..178],
            &market.data[218..250],
            &market.data[250..282],
        ]);
        proposal.value[8..32].copy_from_slice(&snapshot.to_bytes()[..24]);
        let set_cap = |proposal: &mut Proposal, cap: u64| {
            proposal.value[..8].copy_from_slice(&cap.to_le_bytes())
        };
        let authorization_for = |exact: Option<&ConfigApproval>,
                                 envelope: Option<&CapEnvelope>,
                                 floor: Option<u64>,
                                 proposal: &Proposal,
                                 now: u64,
                                 quarantine: u64,
                                 target_kind: u8,
                                 target_program: Pubkey,
                                 market: Option<&Account>| {
            super::authorization_for(
                exact,
                envelope,
                floor,
                proposal,
                now,
                quarantine,
                target_kind,
                true,
                3,
                guard,
                target_program,
                state,
                market,
            )
        };
        set_cap(&mut proposal, 7);
        assert!(matches!(
            authorization_for(
                None,
                None,
                Some(5),
                &proposal,
                100,
                0,
                1,
                target,
                Some(&market)
            ),
            Some(Authorization::AutoDecrease { .. })
        ));
        assert!(authorization_for(
            None,
            None,
            None,
            &proposal,
            100,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
        assert!(authorization_for(
            None,
            None,
            Some(8),
            &proposal,
            100,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
        assert!(authorization_for(
            None,
            None,
            Some(5),
            &proposal,
            100,
            101,
            1,
            target,
            Some(&market)
        )
        .is_none());
        assert!(authorization_for(
            None,
            None,
            Some(5),
            &proposal,
            100,
            0,
            0,
            target,
            Some(&market)
        )
        .is_none());
        let mut wrong = proposal;
        wrong.value[8] ^= 1;
        assert!(authorization_for(
            None,
            None,
            Some(5),
            &wrong,
            100,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
        assert!(authorization_for(
            None,
            None,
            Some(5),
            &proposal,
            100,
            0,
            1,
            Pubkey::new_unique(),
            Some(&market)
        )
        .is_none());
        set_cap(&mut proposal, 10);
        assert!(authorization_for(
            None,
            None,
            Some(5),
            &proposal,
            100,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
        let envelope = CapEnvelope {
            authorization_nonce: 3,
            created_at_slot: 1,
            epoch_start: 2,
            epoch_end: 3,
            min_cap: 6,
            max_cap: 12,
            max_step_bps: 2_000,
            expires_at_slot: 200,
            review_seconds: 60,
            genesis_hash: String::new(),
            operator_signatures: vec![],
        };
        set_cap(&mut proposal, 12);
        assert!(matches!(
            authorization_for(
                None,
                Some(&envelope),
                None,
                &proposal,
                100,
                0,
                1,
                target,
                Some(&market)
            ),
            Some(Authorization::CapEnvelope(_))
        ));
        assert!(super::authorization_for(
            None,
            Some(&envelope),
            None,
            &proposal,
            100,
            0,
            1,
            true,
            4,
            guard,
            target,
            state,
            Some(&market)
        )
        .is_none());
        set_cap(&mut proposal, 13);
        assert!(authorization_for(
            None,
            Some(&envelope),
            None,
            &proposal,
            100,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
        set_cap(&mut proposal, 12);
        proposal.epoch = 4;
        assert!(authorization_for(
            None,
            Some(&envelope),
            None,
            &proposal,
            100,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
        proposal.epoch = 2;
        assert!(authorization_for(
            None,
            Some(&envelope),
            None,
            &proposal,
            201,
            0,
            1,
            target,
            Some(&market)
        )
        .is_none());
    }

    #[test]
    fn auto_decrease_floor_is_state_specific_and_fails_closed_on_bad_entries() {
        let state = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        assert_eq!(
            parse_auto_decrease_floors(&format!("{state}=5,{other}=9"), state).unwrap(),
            Some(5)
        );
        assert_eq!(
            parse_auto_decrease_floors(&format!("{other}=9"), state).unwrap(),
            None
        );
        assert!(parse_auto_decrease_floors(&format!("{state}=5,{state}=9"), state).is_err());
        assert!(parse_auto_decrease_floors(&format!("{state}=0"), state).is_err());
        assert!(parse_auto_decrease_floors("invalid", state).is_err());
    }

    #[test]
    fn defi_policy_rejects_unknown_approval_fields() {
        assert!(serde_json::from_str::<ConfigApproval>(
            r#"{"id":1,"kind":3,"value_hex":"01","expires_at_slot":50,"review_seconds":60,"reviw_seconds":0}"#
        )
        .is_err());
    }

    #[test]
    fn defi_actions_require_exact_last_validated_policy_bytes() {
        let path = std::env::temp_dir().join(format!(
            "gf-defi-policy-{}-{}",
            std::process::id(),
            crate::unix_ns()
        ));
        let accepted = RwLock::new(ValidatedPolicy {
            raw: "{\"policy_revision\":2}".into(),
            approvals: HashMap::from([(
                1,
                ConfigApproval {
                    id: 1,
                    execution_epoch: 1,
                    authorization_nonce: 0,
                    kind: 3,
                    value_hex: "01".to_owned() + &"00".repeat(31),
                    expires_at_slot: 100,
                    review_seconds: 0,
                    genesis_hash: String::new(),
                    operator_signatures: Vec::new(),
                },
            )]),
            cap_envelope: None,
            quarantine_until_slot: 0,
        });
        let active = RwLock::new("{\"policy_revision\":2}".to_owned());
        fs::write(&path, "{\"policy_revision\":2}").unwrap();
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        assert!(accepted_approvals(path.to_str().unwrap(), &accepted, &active).is_ok());
        accepted.write().unwrap().raw = "{\"policy_revision\":3}".into();
        fs::write(&path, "{\"policy_revision\":3}").unwrap();
        assert!(accepted_approvals(path.to_str().unwrap(), &accepted, &active).is_err());
        *active.write().unwrap() = "{\"policy_revision\":3}".into();
        assert!(accepted_approvals(path.to_str().unwrap(), &accepted, &active).is_ok());
        fs::write(&path, "{\"policy_revision\":1}").unwrap();
        assert!(accepted_approvals(path.to_str().unwrap(), &accepted, &active).is_err());
        let _ = fs::remove_file(&path);
        *active.write().unwrap() = String::new();
        assert!(
            accepted_approvals(path.to_str().unwrap(), &accepted, &active)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn expired_ack_retries_only_when_account_still_has_no_ack_effect() {
        let mut record = action_replay::Record {
            guard: guard_id(Pubkey::new_unique(), Pubkey::new_unique()),
            proposal: Pubkey::new_unique(),
            proposal_id: 9,
            subject: Pubkey::new_unique(),
            action: action_replay::ActionKind::Ack,
            signature: Signature::new_unique(),
            last_valid_block_height: Some(10),
        };
        let mut proposal = Proposal {
            status: 0,
            id: 9,
            kind: 3,
            value: [0; 32],
            eta: 0,
            ack_expiry: 0,
            epoch: 0,
        };
        assert!(expired_action_is_unapplied(&record, proposal));
        proposal.ack_expiry = 12;
        assert!(!expired_action_is_unapplied(&record, proposal));
        proposal.ack_expiry = 0;
        proposal.status = 2;
        assert!(!expired_action_is_unapplied(&record, proposal));
        assert!(missing_history_ack_is_already_effective(&record, proposal));
        proposal.status = 0;
        proposal.ack_expiry = 12;
        assert!(missing_history_ack_is_already_effective(&record, proposal));
        proposal.status = 1;
        assert!(expired_action_is_moot_after_cancel(&record, proposal));
        assert!(!missing_history_ack_is_already_effective(&record, proposal));
        proposal.id = 10;
        assert!(!expired_action_is_moot_after_cancel(&record, proposal));
        proposal.id = 9;
        record.action = action_replay::ActionKind::Cancel;
        assert!(!missing_history_ack_is_already_effective(&record, proposal));
        proposal.status = 0;
        assert!(expired_action_is_unapplied(&record, proposal));
        proposal.id = 10;
        assert!(!expired_action_is_unapplied(&record, proposal));

        proposal.id = 9;
        record.last_valid_block_height = None;
        proposal.status = 1;
        assert_eq!(
            classify_missing_history(&record, proposal),
            MissingHistoryResolution::CancelledMoot
        );
        proposal.status = 0;
        proposal.ack_expiry = 0;
        assert_eq!(
            classify_missing_history(&record, proposal),
            MissingHistoryResolution::ManualNoExpiry
        );
        record.action = action_replay::ActionKind::Ack;
        proposal.ack_expiry = 12;
        assert_eq!(
            classify_missing_history(&record, proposal),
            MissingHistoryResolution::AckEffectPresent
        );
        record.last_valid_block_height = Some(10);
        proposal.ack_expiry = 0;
        assert_eq!(
            classify_missing_history(&record, proposal),
            MissingHistoryResolution::ExpiredUnapplied
        );
        record.action = action_replay::ActionKind::Cancel;
        proposal.status = 2;
        assert_eq!(
            classify_missing_history(&record, proposal),
            MissingHistoryResolution::ManualChanged
        );
    }
}
