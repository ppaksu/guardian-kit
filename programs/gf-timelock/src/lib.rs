//! gf-timelock: minimal upgrade timelock for one loader-v3 program.
//!
//! PDAs (all derived from this program id):
//!   config    = ["config",    target_program]
//!   authority = ["authority", target_program]   <- sole upgrade authority of target + all buffers
//!   proposal  = ["proposal",  config, id_le_u64]
//!
//! Instructions (first byte = tag):
//!   0 Init     { proposer: Pubkey, guardian: Pubkey, delay_slots: u64,
//!                recovery: [Pubkey; 3], recovery_delay_slots: u64 }
//!       accounts: payer(s,w), current_upgrade_authority(s), config(w), authority,
//!                 target_program, target_programdata(w), loader_v3, system_program
//!       Atomically moves the target's upgrade authority to the authority PDA. Rotate and
//!       FinalizeRecovery update roles; Ack, Execute, and FinalizeRecovery advance the
//!       execution floor.
//!   1 Propose  {}   accounts: proposer(s,w), config(w), proposal(w), buffer_marker(w), buffer, system_program
//!   2 Cancel   {}   accounts: guardian(s), config, proposal(w), buffer(w), spill(w), authority, loader_v3
//!   3 Execute  {}   accounts: config(w), proposal(w), authority, target_program(w),
//!                             target_programdata(w), buffer(w), spill(w), rent, clock, loader_v3
//!       Permissionless, but requires now >= eta AND a live guardian Ack for this proposal's
//!       frozen buffer hash. There is no timeout fallback: without an Ack nothing executes.
//!   4 Ack      { id: u64, buffer_hash: [u8; 32], not_after_slot: u64 }
//!       accounts: guardian(s), config(w), proposal(w)
//!       Guardian approves exactly this pending proposal + hash. Valid until
//!       max(ack_slot, proposal_eta) + delay_slots; the guardian may re-Ack,
//!       or still Cancel, while pending.
//!   5 Rotate   { proposer, guardian, recovery[3] }
//!       accounts: config(w), current_guardian(s), current_recovery(s), changed_role_keys(s)...
//!   6 StartRecovery { roles[5], expected_nonce, not_after_slot }
//!       accounts: config(w), recovery_a(s), recovery_b(s), changed_role_keys(s)...
//!   7 VetoRecovery { nonce } accounts: config(w), current_guardian(s)
//!   8 FinalizeRecovery { nonce } accounts: config(w)
#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    bpf_loader_upgradeable as loader,
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub const CONFIG_SEED: &[u8] = b"config";
pub const AUTHORITY_SEED: &[u8] = b"authority";
pub const PROPOSAL_SEED: &[u8] = b"proposal";
pub const BUFFER_MARKER_SEED: &[u8] = b"buffer";
pub const RETURN_SEED: &[u8] = b"return";

const CONFIG_TAG: u8 = 0xC1;
const RELEASED_CONFIG_TAG: u8 = 0xC2;
const PROPOSAL_TAG: u8 = 0xD1;
const RETURN_TAG: u8 = 0xE1;
const BUFFER_MARKER_TAG: u8 = 0xB1;
// Existing offsets remain stable through execution_epoch (243). Recovery fields follow.
pub const CONFIG_LEN: usize = 452;
pub const IX_VETO_RECOVERY: u8 = 7;
// tag, bump, status, config, id, buffer, spill, eta, buffer_len, buffer_hash,
// ack_hash, ack_expiry_slot (0 = no Ack), ack_epoch, expected_execution_epoch
pub const PROPOSAL_LEN: usize = 3 + 32 + 8 + 32 + 32 + 8 + 8 + 32 + 32 + 8 + 8 + 8;
pub const RETURN_LEN: usize = 3 + 32 + 32 + 8 + 8 + 8 + 8 + 8;

pub const STATUS_PENDING: u8 = 0;
pub const STATUS_CANCELLED: u8 = 1;
pub const STATUS_EXECUTED: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnPlan {
    pub bump: u8,
    pub status: u8,
    pub config: Pubkey,
    pub recipient: Pubkey,
    pub nonce: u64,
    pub eta_slot: u64,
    pub ack_expiry_slot: u64,
    pub ack_epoch: u64,
    pub expected_execution_epoch: u64,
}

impl ReturnPlan {
    pub fn unpack(d: &[u8]) -> Result<Self, ProgramError> {
        if d.len() != RETURN_LEN || d[0] != RETURN_TAG {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: d[1],
            status: d[2],
            config: pk(d, 3),
            recipient: pk(d, 35),
            nonce: u64_at(d, 67),
            eta_slot: u64_at(d, 75),
            ack_expiry_slot: u64_at(d, 83),
            ack_epoch: u64_at(d, 91),
            expected_execution_epoch: u64_at(d, 99),
        })
    }
    fn pack(&self, d: &mut [u8]) {
        d[0] = RETURN_TAG;
        d[1] = self.bump;
        d[2] = self.status;
        d[3..35].copy_from_slice(self.config.as_ref());
        d[35..67].copy_from_slice(self.recipient.as_ref());
        d[67..75].copy_from_slice(&self.nonce.to_le_bytes());
        d[75..83].copy_from_slice(&self.eta_slot.to_le_bytes());
        d[83..91].copy_from_slice(&self.ack_expiry_slot.to_le_bytes());
        d[91..99].copy_from_slice(&self.ack_epoch.to_le_bytes());
        d[99..107].copy_from_slice(&self.expected_execution_epoch.to_le_bytes());
    }
}

// loader-v3 state layout (bincode): u32 enum tag, then fields.
const LS_BUFFER: u8 = 1;
const LS_PROGRAM: u8 = 2;
const LS_PROGRAMDATA: u8 = 3;
const BUFFER_META: usize = 37; // tag(4) + Option<Pubkey>(1+32)
const PROGRAMDATA_META: usize = 45; // tag(4) + slot(8) + Option<Pubkey>(1+32)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub bump: u8,
    pub auth_bump: u8,
    pub proposer: Pubkey,
    pub guardian: Pubkey,
    pub target: Pubkey,
    pub delay_slots: u64,
    pub next_id: u64,
    pub recovery: [Pubkey; 3],
    pub authority_epoch: u64,
    pub last_rotation_slot: u64,
    pub min_executable_id: u64,
    pub execution_epoch: u64,
    pub recovery_delay_slots: u64,
    pub next_recovery_nonce: u64,
    pub pending_nonce: u64,
    pub pending_ready_slot: u64,
    pub pending_epoch: u64,
    pub pending_proposer: Pubkey,
    pub pending_guardian: Pubkey,
    pub pending_recovery: [Pubkey; 3],
    pub pending_active: bool,
    pub recovery_cooldown_until: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub bump: u8,
    pub status: u8,
    pub config: Pubkey,
    pub id: u64,
    pub buffer: Pubkey,
    pub spill: Pubkey,
    pub eta_slot: u64,
    pub buffer_len: u64,
    pub buffer_hash: [u8; 32],
    /// Hash the guardian acknowledged; Execute checks it against the hash
    /// recorded when Propose froze this buffer under the timelock PDA.
    pub ack_hash: [u8; 32],
    /// Last slot at which the Ack authorizes Execute. 0 = not acknowledged.
    pub ack_expiry_slot: u64,
    pub ack_epoch: u64,
    pub expected_execution_epoch: u64,
}

fn pk(d: &[u8], o: usize) -> Pubkey {
    Pubkey::new_from_array(d[o..o + 32].try_into().unwrap())
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

impl Config {
    pub fn unpack(d: &[u8]) -> Result<Self, ProgramError> {
        if d.len() != CONFIG_LEN || d[0] != CONFIG_TAG {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: d[1],
            auth_bump: d[2],
            proposer: pk(d, 3),
            guardian: pk(d, 35),
            target: pk(d, 67),
            delay_slots: u64_at(d, 99),
            next_id: u64_at(d, 107),
            recovery: [pk(d, 115), pk(d, 147), pk(d, 179)],
            authority_epoch: u64_at(d, 211),
            last_rotation_slot: u64_at(d, 219),
            min_executable_id: u64_at(d, 227),
            execution_epoch: u64_at(d, 235),
            recovery_delay_slots: u64_at(d, 243),
            next_recovery_nonce: u64_at(d, 251),
            pending_nonce: u64_at(d, 259),
            pending_ready_slot: u64_at(d, 267),
            pending_epoch: u64_at(d, 275),
            pending_proposer: pk(d, 283),
            pending_guardian: pk(d, 315),
            pending_recovery: [pk(d, 347), pk(d, 379), pk(d, 411)],
            pending_active: d[443] == 1,
            recovery_cooldown_until: u64_at(d, 444),
        })
    }
    pub fn pack(&self, d: &mut [u8]) {
        d[0] = CONFIG_TAG;
        d[1] = self.bump;
        d[2] = self.auth_bump;
        d[3..35].copy_from_slice(self.proposer.as_ref());
        d[35..67].copy_from_slice(self.guardian.as_ref());
        d[67..99].copy_from_slice(self.target.as_ref());
        d[99..107].copy_from_slice(&self.delay_slots.to_le_bytes());
        d[107..115].copy_from_slice(&self.next_id.to_le_bytes());
        for (index, key) in self.recovery.iter().enumerate() {
            d[115 + index * 32..147 + index * 32].copy_from_slice(key.as_ref());
        }
        d[211..219].copy_from_slice(&self.authority_epoch.to_le_bytes());
        d[219..227].copy_from_slice(&self.last_rotation_slot.to_le_bytes());
        d[227..235].copy_from_slice(&self.min_executable_id.to_le_bytes());
        d[235..243].copy_from_slice(&self.execution_epoch.to_le_bytes());
        d[243..251].copy_from_slice(&self.recovery_delay_slots.to_le_bytes());
        d[251..259].copy_from_slice(&self.next_recovery_nonce.to_le_bytes());
        d[259..267].copy_from_slice(&self.pending_nonce.to_le_bytes());
        d[267..275].copy_from_slice(&self.pending_ready_slot.to_le_bytes());
        d[275..283].copy_from_slice(&self.pending_epoch.to_le_bytes());
        d[283..315].copy_from_slice(self.pending_proposer.as_ref());
        d[315..347].copy_from_slice(self.pending_guardian.as_ref());
        for (index, key) in self.pending_recovery.iter().enumerate() {
            d[347 + index * 32..379 + index * 32].copy_from_slice(key.as_ref());
        }
        d[443] = self.pending_active as u8;
        d[444..452].copy_from_slice(&self.recovery_cooldown_until.to_le_bytes());
    }
}

impl Proposal {
    pub fn unpack(d: &[u8]) -> Result<Self, ProgramError> {
        if d.len() != PROPOSAL_LEN || d[0] != PROPOSAL_TAG {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: d[1],
            status: d[2],
            config: pk(d, 3),
            id: u64_at(d, 35),
            buffer: pk(d, 43),
            spill: pk(d, 75),
            eta_slot: u64_at(d, 107),
            buffer_len: u64_at(d, 115),
            buffer_hash: d[123..155].try_into().unwrap(),
            ack_hash: d[155..187].try_into().unwrap(),
            ack_expiry_slot: u64_at(d, 187),
            ack_epoch: u64_at(d, 195),
            expected_execution_epoch: u64_at(d, 203),
        })
    }
    fn pack(&self, d: &mut [u8]) {
        d[0] = PROPOSAL_TAG;
        d[1] = self.bump;
        d[2] = self.status;
        d[3..35].copy_from_slice(self.config.as_ref());
        d[35..43].copy_from_slice(&self.id.to_le_bytes());
        d[43..75].copy_from_slice(self.buffer.as_ref());
        d[75..107].copy_from_slice(self.spill.as_ref());
        d[107..115].copy_from_slice(&self.eta_slot.to_le_bytes());
        d[115..123].copy_from_slice(&self.buffer_len.to_le_bytes());
        d[123..155].copy_from_slice(&self.buffer_hash);
        d[155..187].copy_from_slice(&self.ack_hash);
        d[187..195].copy_from_slice(&self.ack_expiry_slot.to_le_bytes());
        d[195..203].copy_from_slice(&self.ack_epoch.to_le_bytes());
        d[203..211].copy_from_slice(&self.expected_execution_epoch.to_le_bytes());
    }
}

fn validate_keys(proposer: &Pubkey, guardian: &Pubkey, recovery: &[Pubkey; 3]) -> ProgramResult {
    let keys = [*proposer, *guardian, recovery[0], recovery[1], recovery[2]];
    require(
        keys.iter().all(|key| *key != Pubkey::default()),
        "zero role key",
    )?;
    for (index, key) in keys.iter().enumerate() {
        require(!keys[..index].contains(key), "role keys must be distinct")?;
    }
    Ok(())
}

fn role_keys(proposer: &Pubkey, guardian: &Pubkey, recovery: &[Pubkey; 3]) -> [Pubkey; 5] {
    [*proposer, *guardian, recovery[0], recovery[1], recovery[2]]
}

fn require_new_role_signatures(
    old: [Pubkey; 5],
    new: [Pubkey; 5],
    existing_signers: [Pubkey; 2],
    signers: &[AccountInfo],
) -> ProgramResult {
    for (before, after) in old.iter().zip(new.iter()) {
        if before != after {
            require(
                existing_signers.contains(after)
                    || signers
                        .iter()
                        .any(|account| account.is_signer && account.key == after),
                "changed role key must accept by signing",
            )?;
        }
    }
    Ok(())
}

pub fn config_pda(program_id: &Pubkey, target: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[CONFIG_SEED, target.as_ref()], program_id)
}
pub fn authority_pda(program_id: &Pubkey, target: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[AUTHORITY_SEED, target.as_ref()], program_id)
}
pub fn proposal_pda(program_id: &Pubkey, config: &Pubkey, id: u64) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[PROPOSAL_SEED, config.as_ref(), &id.to_le_bytes()],
        program_id,
    )
}
pub fn return_pda(program_id: &Pubkey, config: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[RETURN_SEED, config.as_ref()], program_id)
}

pub fn buffer_marker_pda(program_id: &Pubkey, buffer: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[BUFFER_MARKER_SEED, buffer.as_ref()], program_id)
}

/// sha256 over the buffer's program bytes (everything after the 37-byte loader header),
/// i.e. exactly the bytes loader-v3 Upgrade copies into ProgramData.
pub fn buffer_fingerprint(buffer_data: &[u8]) -> (u64, [u8; 32]) {
    let body = &buffer_data[BUFFER_META.min(buffer_data.len())..];
    (body.len() as u64, hashv(&[body]).to_bytes())
}

fn fail(m: &str) -> ProgramError {
    msg!("gf-timelock: {}", m);
    ProgramError::InvalidArgument
}

fn require(c: bool, m: &str) -> ProgramResult {
    if c {
        Ok(())
    } else {
        Err(fail(m))
    }
}

/// Returns Some(authority) of a loader-v3 Option<Pubkey> at `o`, None if unset.
fn opt_pk(d: &[u8], o: usize) -> Option<Pubkey> {
    (d[o] == 1).then(|| pk(d, o + 1))
}

/// Loader-v3 Buffer account whose authority is `expected_auth`.
fn check_buffer(buf: &AccountInfo, expected_auth: &Pubkey) -> ProgramResult {
    require(buf.owner == &loader::id(), "buffer not owned by loader-v3")?;
    let d = buf.try_borrow_data()?;
    require(
        d.len() > BUFFER_META && d[0] == LS_BUFFER && d[1..4] == [0; 3],
        "not a buffer",
    )?;
    require(
        opt_pk(&d, 4) == Some(*expected_auth),
        "buffer authority is not the timelock PDA",
    )
}

/// Target program + its ProgramData; returns the current upgrade authority.
fn check_target(
    program: &AccountInfo,
    programdata: &AccountInfo,
) -> Result<Option<Pubkey>, ProgramError> {
    require(
        program.owner == &loader::id() && program.executable,
        "target not a loader-v3 program",
    )?;
    {
        let d = program.try_borrow_data()?;
        require(
            d.len() >= 36 && d[0] == LS_PROGRAM && d[1..4] == [0; 3],
            "bad program account",
        )?;
        require(pk(&d, 4) == *programdata.key, "programdata mismatch")?;
    }
    require(
        programdata.owner == &loader::id(),
        "programdata not owned by loader-v3",
    )?;
    let d = programdata.try_borrow_data()?;
    require(
        d.len() >= PROGRAMDATA_META && d[0] == LS_PROGRAMDATA && d[1..4] == [0; 3],
        "bad programdata",
    )?;
    Ok(opt_pk(&d, 12))
}

/// Create a PDA account owned by this program; tolerates pre-funded addresses (anti-griefing).
fn create_pda<'a>(
    payer: &AccountInfo<'a>,
    acct: &AccountInfo<'a>,
    sys: &AccountInfo<'a>,
    program_id: &Pubkey,
    len: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    require(
        acct.owner == &system_program::id() && acct.data_is_empty(),
        "account already initialized",
    )?;
    let rent = Rent::get()?.minimum_balance(len);
    if acct.lamports() == 0 {
        return invoke_signed(
            &system_instruction::create_account(payer.key, acct.key, rent, len as u64, program_id),
            &[payer.clone(), acct.clone(), sys.clone()],
            &[seeds],
        );
    }
    let need = rent.saturating_sub(acct.lamports());
    if need > 0 {
        invoke(
            &system_instruction::transfer(payer.key, acct.key, need),
            &[payer.clone(), acct.clone(), sys.clone()],
        )?;
    }
    invoke_signed(
        &system_instruction::allocate(acct.key, len as u64),
        &[acct.clone(), sys.clone()],
        &[seeds],
    )?;
    invoke_signed(
        &system_instruction::assign(acct.key, program_id),
        &[acct.clone(), sys.clone()],
        &[seeds],
    )
}

fn load_config(program_id: &Pubkey, acct: &AccountInfo) -> Result<Config, ProgramError> {
    require(acct.owner == program_id, "config not owned by timelock")?;
    let c = Config::unpack(&acct.try_borrow_data()?)?;
    let (expected, _) = config_pda(program_id, &c.target);
    require(expected == *acct.key, "config PDA mismatch")?;
    Ok(c)
}

fn load_proposal(
    program_id: &Pubkey,
    acct: &AccountInfo,
    config: &Pubkey,
) -> Result<Proposal, ProgramError> {
    require(acct.owner == program_id, "proposal not owned by timelock")?;
    let p = Proposal::unpack(&acct.try_borrow_data()?)?;
    require(p.config == *config, "proposal belongs to another config")?;
    Ok(p)
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (&tag, rest) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let it = &mut accounts.iter();
    match tag {
        0 => init(program_id, it, rest),
        1 if rest.is_empty() => propose(program_id, it),
        2 if rest.is_empty() => cancel(program_id, it),
        3 if rest.is_empty() => execute(program_id, it),
        4 => ack(program_id, it, rest),
        5 => rotate(program_id, it, rest),
        6 => start_recovery(program_id, it, rest),
        IX_VETO_RECOVERY => veto_recovery(program_id, it, rest),
        8 => finalize_recovery(program_id, it, rest),
        9 => return_propose(program_id, it, rest),
        10 => return_ack(program_id, it, rest),
        11 if rest.is_empty() => return_cancel(program_id, it),
        12 if rest.is_empty() => return_execute(program_id, it),
        13 if rest.is_empty() => cleanup_returned_buffer(program_id, it),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn init<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    let payer = next_account_info(it)?;
    let current_auth = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let program = next_account_info(it)?;
    let programdata = next_account_info(it)?;
    let loader_ai = next_account_info(it)?;
    let sys = next_account_info(it)?;

    require(args.len() == 176, "bad init args")?;
    let proposer = pk(args, 0);
    let guardian = pk(args, 32);
    let delay_slots = u64_at(args, 64);
    let recovery = [pk(args, 72), pk(args, 104), pk(args, 136)];
    let recovery_delay_slots = u64_at(args, 168);
    require(delay_slots >= 300, "delay must be >= 300 slots")?;
    require(
        recovery_delay_slots >= 3000 && recovery_delay_slots >= delay_slots,
        "recovery delay must be >= 3000 slots and >= delay",
    )?;
    validate_keys(&proposer, &guardian, &recovery)?;
    require(
        payer.is_signer && current_auth.is_signer,
        "payer and current upgrade authority must sign",
    )?;
    require(
        *loader_ai.key == loader::id() && *sys.key == system_program::id(),
        "bad program accounts",
    )?;

    let target = *program.key;
    require(target != *program_id, "timelock cannot govern itself")?;
    let (cfg_key, bump) = config_pda(program_id, &target);
    let (auth_key, auth_bump) = authority_pda(program_id, &target);
    require(
        *config_ai.key == cfg_key && *authority.key == auth_key,
        "PDA mismatch",
    )?;
    // Only the program's real upgrade authority can bind it to a config (no front-running).
    let observed_authority = check_target(program, programdata)?;
    msg!(
        "gf-timelock: init signer={} observed_authority={:?} target={} programdata={}",
        current_auth.key,
        observed_authority,
        program.key,
        programdata.key
    );
    require(
        observed_authority == Some(*current_auth.key),
        "signer is not the upgrade authority",
    )?;

    create_pda(
        payer,
        config_ai,
        sys,
        program_id,
        CONFIG_LEN,
        &[CONFIG_SEED, target.as_ref(), &[bump]],
    )?;
    Config {
        bump,
        auth_bump,
        proposer,
        guardian,
        target,
        delay_slots,
        next_id: 0,
        recovery,
        authority_epoch: 0,
        last_rotation_slot: 0,
        min_executable_id: 0,
        execution_epoch: 0,
        recovery_delay_slots,
        next_recovery_nonce: 0,
        pending_nonce: 0,
        pending_ready_slot: 0,
        pending_epoch: 0,
        pending_proposer: Pubkey::default(),
        pending_guardian: Pubkey::default(),
        pending_recovery: [Pubkey::default(); 3],
        pending_active: false,
        recovery_cooldown_until: 0,
    }
    .pack(&mut config_ai.try_borrow_mut_data()?);

    invoke(
        &loader::set_upgrade_authority(&target, current_auth.key, Some(&auth_key)),
        &[
            programdata.clone(),
            current_auth.clone(),
            authority.clone(),
            loader_ai.clone(),
        ],
    )
}

fn propose<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let proposer = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let buffer_marker = next_account_info(it)?;
    let buffer = next_account_info(it)?;
    let sys = next_account_info(it)?;

    let mut cfg = load_config(program_id, config_ai)?;
    require(
        proposer.is_signer && *proposer.key == cfg.proposer,
        "proposer must sign",
    )?;
    require(*sys.key == system_program::id(), "bad system program")?;
    let (auth_key, _) = authority_pda(program_id, &cfg.target);
    // Buffer must already be frozen under the PDA: nobody else can Write/SetAuthority/Close it.
    check_buffer(buffer, &auth_key)?;
    let (buffer_len, buffer_hash) = buffer_fingerprint(&buffer.try_borrow_data()?);
    let expected_execution_epoch = cfg.execution_epoch;

    let id = cfg.next_id;
    let (pkey, bump) = proposal_pda(program_id, config_ai.key, id);
    require(*proposal_ai.key == pkey, "proposal PDA mismatch")?;
    let (marker_key, marker_bump) = buffer_marker_pda(program_id, buffer.key);
    require(
        *buffer_marker.key == marker_key,
        "buffer marker PDA mismatch",
    )?;
    let id_le = id.to_le_bytes();
    create_pda(
        proposer,
        proposal_ai,
        sys,
        program_id,
        PROPOSAL_LEN,
        &[PROPOSAL_SEED, config_ai.key.as_ref(), &id_le, &[bump]],
    )?;
    // A buffer address can back exactly one proposal. Keep this one-byte marker after
    // cancellation so a closed and recreated buffer cannot revive a second proposal.
    create_pda(
        proposer,
        buffer_marker,
        sys,
        program_id,
        1,
        &[BUFFER_MARKER_SEED, buffer.key.as_ref(), &[marker_bump]],
    )?;
    buffer_marker.try_borrow_mut_data()?[0] = BUFFER_MARKER_TAG;

    let eta_slot = Clock::get()?
        .slot
        .checked_add(cfg.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    Proposal {
        bump,
        status: STATUS_PENDING,
        config: *config_ai.key,
        id,
        buffer: *buffer.key,
        spill: *proposer.key,
        eta_slot,
        buffer_len,
        buffer_hash,
        ack_hash: [0; 32],
        ack_expiry_slot: 0,
        ack_epoch: 0,
        expected_execution_epoch,
    }
    .pack(&mut proposal_ai.try_borrow_mut_data()?);
    cfg.next_id = id.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    msg!(
        "gf-timelock: proposed id={} eta_slot={} buffer={} len={}",
        id,
        eta_slot,
        buffer.key,
        buffer_len
    );
    Ok(())
}

fn cancel<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let buffer = next_account_info(it)?;
    let spill = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let loader_ai = next_account_info(it)?;

    let cfg = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == cfg.guardian,
        "guardian must sign",
    )?;
    let mut p = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(p.status == STATUS_PENDING, "proposal not pending")?;
    require(
        *buffer.key == p.buffer && *spill.key == p.spill,
        "buffer/spill mismatch",
    )?;
    let (auth_key, _) = authority_pda(program_id, &cfg.target);
    require(
        *authority.key == auth_key && *loader_ai.key == loader::id(),
        "bad authority/loader",
    )?;
    check_buffer(buffer, &auth_key)?;

    p.status = STATUS_CANCELLED; // terminal: no instruction leaves this state
    p.pack(&mut proposal_ai.try_borrow_mut_data()?);
    // Close the vetoed buffer (rent back to proposer) so its bytes can never be reused.
    invoke_signed(
        &loader::close_any(buffer.key, spill.key, Some(&auth_key), None),
        &[
            buffer.clone(),
            spill.clone(),
            authority.clone(),
            loader_ai.clone(),
        ],
        &[&[AUTHORITY_SEED, cfg.target.as_ref(), &[cfg.auth_bump]]],
    )?;
    msg!("gf-timelock: cancelled id={}", p.id);
    Ok(())
}

fn ack<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;

    require(args.len() == 48, "bad ack args")?;
    let id = u64_at(args, 0);
    let hash: [u8; 32] = args[8..40].try_into().unwrap();
    let not_after_slot = u64_at(args, 40);

    let mut cfg = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == cfg.guardian,
        "guardian must sign",
    )?;
    let mut p = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(p.status == STATUS_PENDING, "proposal not pending")?;
    // The guardian states which proposal and which bytes it approved; both must match.
    require(p.id == id, "ack for a different proposal")?;
    require(p.buffer_hash == hash, "ack hash does not match proposal")?;
    require(
        p.id >= cfg.min_executable_id,
        "newer proposal already acked or executed",
    )?;
    require(
        p.expected_execution_epoch == cfg.execution_epoch,
        "execution epoch changed since proposal",
    )?;

    let now = Clock::get()?.slot;
    p.ack_hash = hash;
    require(
        not_after_slot >= now.max(p.eta_slot),
        "ack deadline before execution window",
    )?;
    p.ack_expiry_slot = now
        .max(p.eta_slot)
        .checked_add(cfg.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?
        .min(not_after_slot);
    p.ack_epoch = cfg.authority_epoch;
    p.pack(&mut proposal_ai.try_borrow_mut_data()?);
    cfg.min_executable_id = p.id;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    msg!(
        "gf-timelock: acked id={} expiry_slot={}",
        p.id,
        p.ack_expiry_slot
    );
    Ok(())
}

fn rotate<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let guardian_signer = next_account_info(it)?;
    let recovery_signer = next_account_info(it)?;
    require(args.len() == 160, "bad rotate args")?;
    let mut cfg = load_config(program_id, config_ai)?;
    require(!cfg.pending_active, "recovery pending")?;
    require(
        guardian_signer.is_signer && *guardian_signer.key == cfg.guardian,
        "current guardian must sign rotation",
    )?;
    require(
        recovery_signer.is_signer && cfg.recovery.contains(recovery_signer.key),
        "recovery signer not in council",
    )?;
    let proposer = pk(args, 0);
    let guardian = pk(args, 32);
    let recovery = [pk(args, 64), pk(args, 96), pk(args, 128)];
    validate_keys(&proposer, &guardian, &recovery)?;
    if proposer != cfg.proposer || recovery != cfg.recovery {
        require(
            it.as_slice()
                .iter()
                .any(|account| account.is_signer && *account.key == cfg.proposer),
            "current proposer must sign proposer or recovery rotation",
        )?;
    }
    if proposer != cfg.proposer {
        // Do not let proposals created by the outgoing proposer be Acked by
        // the new roles after the rotation has removed that proposer.
        cfg.min_executable_id = cfg.next_id;
    }
    require_new_role_signatures(
        role_keys(&cfg.proposer, &cfg.guardian, &cfg.recovery),
        role_keys(&proposer, &guardian, &recovery),
        [*guardian_signer.key, *recovery_signer.key],
        it.as_slice(),
    )?;
    cfg.authority_epoch = cfg
        .authority_epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.last_rotation_slot = Clock::get()?.slot;
    cfg.proposer = proposer;
    cfg.guardian = guardian;
    cfg.recovery = recovery;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    msg!(
        "gf-timelock: roles rotated authority_epoch={}",
        cfg.authority_epoch
    );
    Ok(())
}

fn start_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let signer_a = next_account_info(it)?;
    let signer_b = next_account_info(it)?;
    require(args.len() == 176, "bad recovery args")?;
    let mut cfg = load_config(program_id, config_ai)?;
    require(!cfg.pending_active, "recovery already pending")?;
    require(
        signer_a.is_signer && signer_b.is_signer && signer_a.key != signer_b.key,
        "two distinct recovery signatures required",
    )?;
    require(
        cfg.recovery.contains(signer_a.key) && cfg.recovery.contains(signer_b.key),
        "recovery signer not in council",
    )?;
    let proposer = pk(args, 0);
    let guardian = pk(args, 32);
    let recovery = [pk(args, 64), pk(args, 96), pk(args, 128)];
    let expected_nonce = u64_at(args, 160);
    let not_after_slot = u64_at(args, 168);
    validate_keys(&proposer, &guardian, &recovery)?;
    require(guardian != cfg.guardian, "recovery must replace guardian")?;
    let now = Clock::get()?.slot;
    require(
        now >= cfg.recovery_cooldown_until,
        "recovery cooldown active",
    )?;
    require(now <= not_after_slot, "recovery signature expired")?;
    require(
        not_after_slot
            <= now
                .checked_add(cfg.recovery_delay_slots)
                .ok_or(ProgramError::ArithmeticOverflow)?,
        "recovery signature deadline too distant",
    )?;
    require(
        expected_nonce == cfg.next_recovery_nonce,
        "wrong recovery nonce",
    )?;
    require_new_role_signatures(
        role_keys(&cfg.proposer, &cfg.guardian, &cfg.recovery),
        role_keys(&proposer, &guardian, &recovery),
        [*signer_a.key, *signer_b.key],
        it.as_slice(),
    )?;
    cfg.pending_nonce = expected_nonce;
    cfg.next_recovery_nonce = expected_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.pending_ready_slot = now
        .checked_add(cfg.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.pending_epoch = cfg.authority_epoch;
    cfg.pending_proposer = proposer;
    cfg.pending_guardian = guardian;
    cfg.pending_recovery = recovery;
    cfg.pending_active = true;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    msg!(
        "gf-timelock: recovery started nonce={} ready_slot={}",
        expected_nonce,
        cfg.pending_ready_slot
    );
    Ok(())
}

fn veto_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    require(args.len() == 8, "bad veto args")?;
    let mut cfg = load_config(program_id, config_ai)?;
    let nonce = u64_at(args, 0);
    require(
        cfg.pending_active && cfg.pending_nonce == nonce,
        "no matching recovery",
    )?;
    require(
        guardian.is_signer && *guardian.key == cfg.guardian,
        "current guardian must veto",
    )?;
    let now = Clock::get()?.slot;
    require(now < cfg.pending_ready_slot, "recovery veto window ended")?;
    cfg.pending_active = false;
    cfg.recovery_cooldown_until = now
        .checked_add(cfg.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    msg!("gf-timelock: recovery vetoed nonce={}", nonce);
    Ok(())
}

fn finalize_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    require(args.len() == 8, "bad finalize args")?;
    let mut cfg = load_config(program_id, config_ai)?;
    let nonce = u64_at(args, 0);
    require(
        cfg.pending_active && cfg.pending_nonce == nonce,
        "no matching recovery",
    )?;
    require(
        cfg.pending_epoch == cfg.authority_epoch,
        "authority epoch changed",
    )?;
    let now = Clock::get()?.slot;
    require(now >= cfg.pending_ready_slot, "recovery delay not expired")?;
    cfg.proposer = cfg.pending_proposer;
    cfg.guardian = cfg.pending_guardian;
    cfg.recovery = cfg.pending_recovery;
    cfg.pending_active = false;
    cfg.authority_epoch = cfg
        .authority_epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.min_executable_id = cfg.next_id;
    cfg.last_rotation_slot = now;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    msg!("gf-timelock: recovery finalized nonce={}", nonce);
    Ok(())
}

fn execute<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let program = next_account_info(it)?;
    let programdata = next_account_info(it)?;
    let buffer = next_account_info(it)?;
    let spill = next_account_info(it)?;
    let rent = next_account_info(it)?;
    let clock = next_account_info(it)?;
    let loader_ai = next_account_info(it)?;

    let mut cfg = load_config(program_id, config_ai)?;
    let mut p = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(p.status == STATUS_PENDING, "proposal not pending")?;
    require(
        p.id >= cfg.min_executable_id,
        "newer proposal already acked or executed",
    )?;
    require(
        p.expected_execution_epoch == cfg.execution_epoch,
        "execution epoch changed since proposal",
    )?;
    let now = Clock::get()?.slot;
    require(now >= p.eta_slot, "timelock not expired")?;
    // Fail closed: no guardian Ack (or an expired one) means no upgrade, however late.
    require(p.ack_expiry_slot != 0, "no guardian ack")?;
    require(p.ack_hash == p.buffer_hash, "ack hash mismatch")?;
    require(
        p.ack_epoch == cfg.authority_epoch,
        "guardian ack from old authority epoch",
    )?;
    require(now <= p.ack_expiry_slot, "guardian ack expired")?;
    require(*program.key == cfg.target, "wrong target program")?;
    require(
        *buffer.key == p.buffer && *spill.key == p.spill,
        "buffer/spill mismatch",
    )?;
    let (auth_key, _) = authority_pda(program_id, &cfg.target);
    require(
        *authority.key == auth_key && *loader_ai.key == loader::id(),
        "bad authority/loader",
    )?;
    require(
        check_target(program, programdata)? == Some(auth_key),
        "target authority is not the timelock PDA",
    )?;
    check_buffer(buffer, &auth_key)?;
    // Propose freezes this exact buffer under our authority PDA and its
    // one-use marker forbids another proposal. Loader-v3 Write requires that
    // same PDA signer, which this program never supplies after Propose.

    p.status = STATUS_EXECUTED; // set before CPI; whole tx reverts if upgrade fails
    p.pack(&mut proposal_ai.try_borrow_mut_data()?);
    cfg.min_executable_id =
        p.id.checked_add(1)
            .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.execution_epoch = cfg
        .execution_epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    cfg.pack(&mut config_ai.try_borrow_mut_data()?);
    invoke_signed(
        &loader::upgrade(program.key, buffer.key, &auth_key, spill.key),
        &[
            programdata.clone(),
            program.clone(),
            buffer.clone(),
            spill.clone(),
            rent.clone(),
            clock.clone(),
            authority.clone(),
            loader_ai.clone(),
        ],
        &[&[AUTHORITY_SEED, cfg.target.as_ref(), &[cfg.auth_bump]]],
    )?;
    msg!("gf-timelock: executed id={} at slot {}", p.id, now);
    Ok(())
}

fn load_return(
    program_id: &Pubkey,
    account: &AccountInfo,
    config: &Pubkey,
) -> Result<ReturnPlan, ProgramError> {
    require(
        account.owner == program_id,
        "return plan not owned by timelock",
    )?;
    let plan = ReturnPlan::unpack(&account.try_borrow_data()?)?;
    require(
        plan.config == *config && return_pda(program_id, config).0 == *account.key,
        "return plan PDA mismatch",
    )?;
    Ok(plan)
}

// The proposer may request an exit, but cannot approve or execute it alone.
fn return_propose<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    require(args.len() == 32, "bad return recipient")?;
    let recipient = pk(args, 0);
    require(recipient != Pubkey::default(), "zero return recipient")?;
    let proposer = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let target = next_account_info(it)?;
    let programdata = next_account_info(it)?;
    let sys = next_account_info(it)?;
    let cfg = load_config(program_id, config_ai)?;
    require(
        proposer.is_signer && *proposer.key == cfg.proposer,
        "proposer must sign return",
    )?;
    require(!cfg.pending_active, "recovery pending; return is blocked")?;
    require(
        recipient != authority_pda(program_id, &cfg.target).0
            && recipient != *config_ai.key
            && recipient != return_pda(program_id, config_ai.key).0,
        "return recipient cannot be guard PDA",
    )?;
    require(
        *target.key == cfg.target && *sys.key == system_program::id(),
        "bad return accounts",
    )?;
    require(
        check_target(target, programdata)? == Some(authority_pda(program_id, &cfg.target).0),
        "target authority is not the timelock PDA",
    )?;
    let (expected, bump) = return_pda(program_id, config_ai.key);
    require(*return_ai.key == expected, "return PDA mismatch")?;
    let nonce = if return_ai.owner == program_id {
        let old = load_return(program_id, return_ai, config_ai.key)?;
        require(
            old.status == STATUS_CANCELLED
                || (old.status == STATUS_PENDING
                    && (old.ack_epoch != cfg.authority_epoch
                        || old.expected_execution_epoch != cfg.execution_epoch
                        || (old.ack_expiry_slot != 0 && Clock::get()?.slot > old.ack_expiry_slot))),
            "return request active in current authority and execution epoch",
        )?;
        old.nonce
            .checked_add(1)
            .ok_or(ProgramError::ArithmeticOverflow)?
    } else {
        create_pda(
            proposer,
            return_ai,
            sys,
            program_id,
            RETURN_LEN,
            &[RETURN_SEED, config_ai.key.as_ref(), &[bump]],
        )?;
        0
    };
    let eta_slot = Clock::get()?
        .slot
        .checked_add(cfg.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    ReturnPlan {
        bump,
        status: STATUS_PENDING,
        config: *config_ai.key,
        recipient,
        nonce,
        eta_slot,
        ack_expiry_slot: 0,
        ack_epoch: cfg.authority_epoch,
        expected_execution_epoch: cfg.execution_epoch,
    }
    .pack(&mut return_ai.try_borrow_mut_data()?);
    msg!(
        "gf-timelock: return proposed nonce={} recipient={} eta={}",
        nonce,
        recipient,
        eta_slot
    );
    Ok(())
}

// The guardian approves a specific recipient and nonce, with a bounded execution window.
fn return_ack<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    args: &[u8],
) -> ProgramResult {
    require(args.len() == 48, "bad return ack args")?;
    let nonce = u64_at(args, 0);
    let recipient = pk(args, 8);
    let not_after_slot = u64_at(args, 40);
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let cfg = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == cfg.guardian,
        "guardian must sign return ack",
    )?;
    require(!cfg.pending_active, "recovery pending; return is blocked")?;
    let mut plan = load_return(program_id, return_ai, config_ai.key)?;
    require(
        plan.status == STATUS_PENDING && plan.nonce == nonce && plan.recipient == recipient,
        "return ack does not match request",
    )?;
    require(
        plan.ack_epoch == cfg.authority_epoch,
        "return request from old authority epoch",
    )?;
    require(
        plan.expected_execution_epoch == cfg.execution_epoch,
        "execution epoch changed since return request",
    )?;
    let now = Clock::get()?.slot;
    require(
        not_after_slot >= now.max(plan.eta_slot),
        "return ack deadline before execution window",
    )?;
    plan.ack_expiry_slot = now
        .max(plan.eta_slot)
        .checked_add(cfg.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?
        .min(not_after_slot);
    plan.ack_epoch = cfg.authority_epoch;
    plan.pack(&mut return_ai.try_borrow_mut_data()?);
    Ok(())
}

fn return_cancel<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let cfg = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == cfg.guardian,
        "guardian must sign return cancel",
    )?;
    let mut plan = load_return(program_id, return_ai, config_ai.key)?;
    require(plan.status == STATUS_PENDING, "return request not pending")?;
    plan.status = STATUS_CANCELLED;
    plan.ack_expiry_slot = 0;
    plan.pack(&mut return_ai.try_borrow_mut_data()?);
    Ok(())
}

fn return_execute<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let target = next_account_info(it)?;
    let programdata = next_account_info(it)?;
    let recipient = next_account_info(it)?;
    let loader_ai = next_account_info(it)?;
    let cfg = load_config(program_id, config_ai)?;
    let mut plan = load_return(program_id, return_ai, config_ai.key)?;
    require(!cfg.pending_active, "recovery pending; return is blocked")?;
    require(plan.status == STATUS_PENDING, "return request not pending")?;
    require(
        *target.key == cfg.target && *recipient.key == plan.recipient,
        "return target or recipient mismatch",
    )?;
    require(
        recipient.is_signer,
        "return recipient must accept authority",
    )?;
    let (auth_key, _) = authority_pda(program_id, &cfg.target);
    require(
        *authority.key == auth_key && *loader_ai.key == loader::id(),
        "bad return authority or loader",
    )?;
    require(
        check_target(target, programdata)? == Some(auth_key),
        "target authority is not the timelock PDA",
    )?;
    let now = Clock::get()?.slot;
    require(now >= plan.eta_slot, "return timelock not expired")?;
    require(
        plan.ack_expiry_slot != 0 && now <= plan.ack_expiry_slot,
        "return guardian ack missing or expired",
    )?;
    require(
        plan.ack_epoch == cfg.authority_epoch
            && plan.expected_execution_epoch == cfg.execution_epoch,
        "return approval stale",
    )?;
    plan.status = STATUS_EXECUTED;
    plan.pack(&mut return_ai.try_borrow_mut_data()?);
    // A distinct terminal config tag makes every old or future timelock action fail closed.
    config_ai.try_borrow_mut_data()?[0] = RELEASED_CONFIG_TAG;
    invoke_signed(
        &loader::set_upgrade_authority_checked(target.key, &auth_key, recipient.key),
        &[
            programdata.clone(),
            authority.clone(),
            recipient.clone(),
            loader_ai.clone(),
        ],
        &[&[AUTHORITY_SEED, cfg.target.as_ref(), &[cfg.auth_bump]]],
    )?;
    msg!("gf-timelock: authority returned to {}", recipient.key);
    Ok(())
}

// Returning upgrade authority must not strand rent in buffers previously
// frozen by this guard. Anyone may close one of its old, unexecuted proposals,
// but the lamports can only go to that proposal's original spill account.
fn cleanup_returned_buffer<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let authority_ai = next_account_info(it)?;
    let buffer_ai = next_account_info(it)?;
    let spill_ai = next_account_info(it)?;
    let loader_ai = next_account_info(it)?;
    require(
        config_ai.owner == program_id
            && config_ai.data_len() == CONFIG_LEN
            && config_ai.try_borrow_data()?[0] == RELEASED_CONFIG_TAG,
        "guard has not returned authority",
    )?;
    let target = pk(&config_ai.try_borrow_data()?, 67);
    let (config_key, _) = config_pda(program_id, &target);
    let (authority_key, authority_bump) = authority_pda(program_id, &target);
    require(
        *config_ai.key == config_key
            && *authority_ai.key == authority_key
            && *loader_ai.key == loader::id(),
        "return cleanup account mismatch",
    )?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(
        proposal_pda(program_id, config_ai.key, proposal.id).0 == *proposal_ai.key
            && proposal.status != STATUS_EXECUTED,
        "return cleanup proposal mismatch",
    )?;
    require(
        *buffer_ai.key == proposal.buffer
            && *spill_ai.key == proposal.spill
            && buffer_ai.key != spill_ai.key,
        "return cleanup buffer or spill mismatch",
    )?;
    check_buffer(buffer_ai, &authority_key)?;
    let ix = loader::close(buffer_ai.key, spill_ai.key, &authority_key);
    invoke_signed(
        &ix,
        &[
            buffer_ai.clone(),
            spill_ai.clone(),
            authority_ai.clone(),
            loader_ai.clone(),
        ],
        &[&[AUTHORITY_SEED, target.as_ref(), &[authority_bump]]],
    )?;
    proposal.status = STATUS_CANCELLED;
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?);
    Ok(())
}
