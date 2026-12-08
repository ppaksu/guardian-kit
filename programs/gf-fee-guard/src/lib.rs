//! Timelock and guardian veto for a Token-2022 mint's transfer-fee configuration.
//! The only CPI signed by the fee-authority PDA is SetTransferFee for the fixed mint.
#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};
use spl_token_2022::{
    extension::{transfer_fee::TransferFeeConfig, BaseStateWithExtensions, StateWithExtensions},
    instruction::{set_authority, AuthorityType},
    state::Mint,
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub const CONFIG_SEED: &[u8] = b"fee-config";
pub const AUTHORITY_SEED: &[u8] = b"fee-authority";
pub const PROPOSAL_SEED: &[u8] = b"fee-proposal";
pub const RETURN_SEED: &[u8] = b"fee-return";
pub const CONFIG_TAG: u8 = 0xE1;
pub const PROPOSAL_TAG: u8 = 0xE2;
pub const RETURN_TAG: u8 = 0xE3;
pub const RELEASED_CONFIG_TAG: u8 = 0xEF;
pub const STATUS_PENDING: u8 = 0;
pub const STATUS_CANCELLED: u8 = 1;
pub const STATUS_EXECUTED: u8 = 2;
// Existing offsets through execution_epoch (131) stay fixed for the worker.
pub const CONFIG_LEN: usize = 412;
pub const PROPOSAL_LEN: usize = 77;
pub const RETURN_LEN: usize = 107;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub bump: u8,
    pub authority_bump: u8,
    pub admin: Pubkey,
    pub guardian: Pubkey,
    pub mint: Pubkey,
    pub delay_slots: u64,
    pub next_id: u64,
    pub min_executable_id: u64,
    pub execution_epoch: u64,
    pub recovery: [Pubkey; 3],
    pub recovery_delay_slots: u64,
    pub next_recovery_nonce: u64,
    pub pending_active: bool,
    pub pending_nonce: u64,
    pub pending_ready_slot: u64,
    pub pending_guardian: Pubkey,
    pub pending_recovery: [Pubkey; 3],
    pub authority_epoch: u64,
    pub pending_epoch: u64,
    pub recovery_cooldown_until: u64,
}

impl Config {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        require(
            data.len() == CONFIG_LEN && data[0] == CONFIG_TAG,
            "bad fee config",
        )?;
        Ok(Self {
            bump: data[1],
            authority_bump: data[2],
            admin: pubkey_at(data, 3),
            guardian: pubkey_at(data, 35),
            mint: pubkey_at(data, 67),
            delay_slots: u64_at(data, 99),
            next_id: u64_at(data, 107),
            min_executable_id: u64_at(data, 115),
            execution_epoch: u64_at(data, 123),
            recovery: [
                pubkey_at(data, 131),
                pubkey_at(data, 163),
                pubkey_at(data, 195),
            ],
            recovery_delay_slots: u64_at(data, 227),
            next_recovery_nonce: u64_at(data, 235),
            pending_active: data[243] != 0,
            pending_nonce: u64_at(data, 244),
            pending_ready_slot: u64_at(data, 252),
            pending_guardian: pubkey_at(data, 260),
            pending_recovery: [
                pubkey_at(data, 292),
                pubkey_at(data, 324),
                pubkey_at(data, 356),
            ],
            authority_epoch: u64_at(data, 388),
            pending_epoch: u64_at(data, 396),
            recovery_cooldown_until: u64_at(data, 404),
        })
    }

    pub fn pack(&self, data: &mut [u8]) -> ProgramResult {
        require(data.len() == CONFIG_LEN, "bad fee config size")?;
        data[0] = CONFIG_TAG;
        data[1] = self.bump;
        data[2] = self.authority_bump;
        data[3..35].copy_from_slice(self.admin.as_ref());
        data[35..67].copy_from_slice(self.guardian.as_ref());
        data[67..99].copy_from_slice(self.mint.as_ref());
        data[99..107].copy_from_slice(&self.delay_slots.to_le_bytes());
        data[107..115].copy_from_slice(&self.next_id.to_le_bytes());
        data[115..123].copy_from_slice(&self.min_executable_id.to_le_bytes());
        data[123..131].copy_from_slice(&self.execution_epoch.to_le_bytes());
        for (index, key) in self.recovery.iter().enumerate() {
            data[131 + index * 32..163 + index * 32].copy_from_slice(key.as_ref());
        }
        data[227..235].copy_from_slice(&self.recovery_delay_slots.to_le_bytes());
        data[235..243].copy_from_slice(&self.next_recovery_nonce.to_le_bytes());
        data[243] = u8::from(self.pending_active);
        data[244..252].copy_from_slice(&self.pending_nonce.to_le_bytes());
        data[252..260].copy_from_slice(&self.pending_ready_slot.to_le_bytes());
        data[260..292].copy_from_slice(self.pending_guardian.as_ref());
        for (index, key) in self.pending_recovery.iter().enumerate() {
            data[292 + index * 32..324 + index * 32].copy_from_slice(key.as_ref());
        }
        data[388..396].copy_from_slice(&self.authority_epoch.to_le_bytes());
        data[396..404].copy_from_slice(&self.pending_epoch.to_le_bytes());
        data[404..412].copy_from_slice(&self.recovery_cooldown_until.to_le_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub bump: u8,
    pub status: u8,
    pub config: Pubkey,
    pub id: u64,
    pub basis_points: u16,
    pub maximum_fee: u64,
    pub eta_slot: u64,
    pub ack_expiry_slot: u64,
    pub expected_execution_epoch: u64,
}

impl Proposal {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        require(
            data.len() == PROPOSAL_LEN && data[0] == PROPOSAL_TAG,
            "bad fee proposal",
        )?;
        Ok(Self {
            bump: data[1],
            status: data[2],
            config: pubkey_at(data, 3),
            id: u64_at(data, 35),
            basis_points: u16_at(data, 43),
            maximum_fee: u64_at(data, 45),
            eta_slot: u64_at(data, 53),
            ack_expiry_slot: u64_at(data, 61),
            expected_execution_epoch: u64_at(data, 69),
        })
    }

    pub fn pack(&self, data: &mut [u8]) -> ProgramResult {
        require(data.len() == PROPOSAL_LEN, "bad fee proposal size")?;
        data[0] = PROPOSAL_TAG;
        data[1] = self.bump;
        data[2] = self.status;
        data[3..35].copy_from_slice(self.config.as_ref());
        data[35..43].copy_from_slice(&self.id.to_le_bytes());
        data[43..45].copy_from_slice(&self.basis_points.to_le_bytes());
        data[45..53].copy_from_slice(&self.maximum_fee.to_le_bytes());
        data[53..61].copy_from_slice(&self.eta_slot.to_le_bytes());
        data[61..69].copy_from_slice(&self.ack_expiry_slot.to_le_bytes());
        data[69..77].copy_from_slice(&self.expected_execution_epoch.to_le_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReturnPlan {
    pub bump: u8,
    pub status: u8,
    pub config: Pubkey,
    pub recipient: Pubkey,
    pub nonce: u64,
    pub eta_slot: u64,
    pub ack_expiry_slot: u64,
    pub authority_epoch: u64,
    pub execution_epoch: u64,
}

impl ReturnPlan {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        require(data.len() == RETURN_LEN && data[0] == RETURN_TAG, "bad fee return plan")?;
        Ok(Self {
            bump: data[1],
            status: data[2],
            config: pubkey_at(data, 3),
            recipient: pubkey_at(data, 35),
            nonce: u64_at(data, 67),
            eta_slot: u64_at(data, 75),
            ack_expiry_slot: u64_at(data, 83),
            authority_epoch: u64_at(data, 91),
            execution_epoch: u64_at(data, 99),
        })
    }

    pub fn pack(&self, data: &mut [u8]) -> ProgramResult {
        require(data.len() == RETURN_LEN, "bad fee return plan size")?;
        data[0] = RETURN_TAG;
        data[1] = self.bump;
        data[2] = self.status;
        data[3..35].copy_from_slice(self.config.as_ref());
        data[35..67].copy_from_slice(self.recipient.as_ref());
        data[67..75].copy_from_slice(&self.nonce.to_le_bytes());
        data[75..83].copy_from_slice(&self.eta_slot.to_le_bytes());
        data[83..91].copy_from_slice(&self.ack_expiry_slot.to_le_bytes());
        data[91..99].copy_from_slice(&self.authority_epoch.to_le_bytes());
        data[99..107].copy_from_slice(&self.execution_epoch.to_le_bytes());
        Ok(())
    }
}

fn pubkey_at(data: &[u8], offset: usize) -> Pubkey {
    Pubkey::new_from_array(data[offset..offset + 32].try_into().unwrap())
}
fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}
fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}
fn fail(message: &str) -> ProgramError {
    msg!("gf-fee-guard: {}", message);
    ProgramError::InvalidArgument
}
fn require(condition: bool, message: &str) -> ProgramResult {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

fn validate_roles(admin: Pubkey, guardian: Pubkey, recovery: [Pubkey; 3]) -> ProgramResult {
    let keys = [admin, guardian, recovery[0], recovery[1], recovery[2]];
    require(
        keys.iter().all(|key| *key != Pubkey::default()),
        "zero role key",
    )?;
    for (index, key) in keys.iter().enumerate() {
        require(!keys[..index].contains(key), "role keys must be distinct")?;
    }
    Ok(())
}

fn require_changed_signatures(
    old: [Pubkey; 4],
    new: [Pubkey; 4],
    existing: [Pubkey; 2],
    signers: &[AccountInfo],
) -> ProgramResult {
    for (before, after) in old.iter().zip(new.iter()) {
        if before != after {
            require(
                existing.contains(after)
                    || signers
                        .iter()
                        .any(|account| account.is_signer && account.key == after),
                "new role key must accept by signing",
            )?;
        }
    }
    Ok(())
}

fn roles(guardian: Pubkey, recovery: [Pubkey; 3]) -> [Pubkey; 4] {
    [guardian, recovery[0], recovery[1], recovery[2]]
}

fn invalidate_pending(config: &mut Config) -> ProgramResult {
    config.authority_epoch = config
        .authority_epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.execution_epoch = config
        .execution_epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pending_active = false;
    Ok(())
}

pub fn config_pda(program_id: &Pubkey, mint: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[CONFIG_SEED, mint.as_ref()], program_id)
}
pub fn authority_pda(program_id: &Pubkey, mint: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[AUTHORITY_SEED, mint.as_ref()], program_id)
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

fn create_pda<'a>(
    payer: &AccountInfo<'a>,
    account: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    program_id: &Pubkey,
    len: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    require(
        account.owner == &system_program::id() && account.data_is_empty(),
        "already initialized",
    )?;
    let rent = Rent::get()?.minimum_balance(len);
    if account.lamports() == 0 {
        return invoke_signed(
            &system_instruction::create_account(
                payer.key,
                account.key,
                rent,
                len as u64,
                program_id,
            ),
            &[payer.clone(), account.clone(), system.clone()],
            &[seeds],
        );
    }
    let needed = rent.saturating_sub(account.lamports());
    if needed > 0 {
        invoke(
            &system_instruction::transfer(payer.key, account.key, needed),
            &[payer.clone(), account.clone(), system.clone()],
        )?;
    }
    invoke_signed(
        &system_instruction::allocate(account.key, len as u64),
        &[account.clone(), system.clone()],
        &[seeds],
    )?;
    invoke_signed(
        &system_instruction::assign(account.key, program_id),
        &[account.clone(), system.clone()],
        &[seeds],
    )
}

fn load_config(program_id: &Pubkey, account: &AccountInfo) -> Result<Config, ProgramError> {
    require(account.owner == program_id, "fee config owner mismatch")?;
    let config = Config::unpack(&account.try_borrow_data()?)?;
    let (expected, bump) = config_pda(program_id, &config.mint);
    require(
        expected == *account.key && bump == config.bump,
        "fee config PDA mismatch",
    )?;
    Ok(config)
}

fn load_proposal(
    program_id: &Pubkey,
    account: &AccountInfo,
    config: &Pubkey,
) -> Result<Proposal, ProgramError> {
    require(account.owner == program_id, "fee proposal owner mismatch")?;
    let proposal = Proposal::unpack(&account.try_borrow_data()?)?;
    let (expected, bump) = proposal_pda(program_id, config, proposal.id);
    require(
        proposal.config == *config && expected == *account.key && bump == proposal.bump,
        "fee proposal PDA mismatch",
    )?;
    Ok(proposal)
}

fn load_return(
    program_id: &Pubkey,
    account: &AccountInfo,
    config: &Pubkey,
) -> Result<ReturnPlan, ProgramError> {
    require(account.owner == program_id, "fee return plan owner mismatch")?;
    let plan = ReturnPlan::unpack(&account.try_borrow_data()?)?;
    let (expected, bump) = return_pda(program_id, config);
    require(
        plan.config == *config && expected == *account.key && bump == plan.bump,
        "fee return plan PDA mismatch",
    )?;
    Ok(plan)
}

fn fee_authority(mint: &AccountInfo) -> Result<Option<Pubkey>, ProgramError> {
    if mint.owner != &spl_token_2022::id() {
        msg!(
            "gf-fee-guard: mint={} owner={} expected={}",
            mint.key,
            mint.owner,
            spl_token_2022::id()
        );
    }
    require(
        mint.owner == &spl_token_2022::id(),
        "mint is not Token-2022",
    )?;
    let data = mint.try_borrow_data()?;
    let state = StateWithExtensions::<Mint>::unpack(&data)?;
    let extension = state.get_extension::<TransferFeeConfig>()?;
    Ok(Option::<Pubkey>::from(
        extension.transfer_fee_config_authority,
    ))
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
        1 => propose(program_id, it, rest),
        2 => ack(program_id, it, rest),
        3 if rest.is_empty() => cancel(program_id, it),
        4 if rest.is_empty() => execute(program_id, it),
        5 => rotate(program_id, it, rest),
        6 => start_recovery(program_id, it, rest),
        7 => veto_recovery(program_id, it, rest),
        8 => finalize_recovery(program_id, it, rest),
        9 => rotate_admin(program_id, it, rest),
        10 => veto_admin_recovery(program_id, it, rest),
        11 => finalize_admin_recovery(program_id, it, rest),
        12 => return_propose(program_id, it, rest),
        13 => return_ack(program_id, it, rest),
        14 if rest.is_empty() => return_cancel(program_id, it),
        15 if rest.is_empty() => return_execute(program_id, it),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn init<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 112, "init expects delay and recovery keys")?;
    let payer = next_account_info(it)?;
    let admin = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let authority_ai = next_account_info(it)?;
    let mint = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    let system = next_account_info(it)?;
    let delay_slots = u64_at(data, 0);
    let recovery = [pubkey_at(data, 8), pubkey_at(data, 40), pubkey_at(data, 72)];
    let recovery_delay_slots = u64_at(data, 104);
    require(delay_slots >= 300, "delay must be >= 300 slots")?;
    require(
        recovery_delay_slots >= 3000 && recovery_delay_slots >= delay_slots,
        "recovery delay must be >= 3000 slots and >= delay",
    )?;
    require(
        payer.is_signer && admin.is_signer && *admin.key != *guardian.key,
        "bad role signatures",
    )?;
    validate_roles(*admin.key, *guardian.key, recovery)?;
    require(
        *token_program.key == spl_token_2022::id() && *system.key == system_program::id(),
        "bad program IDs",
    )?;
    let (config_key, bump) = config_pda(program_id, mint.key);
    let (authority_key, authority_bump) = authority_pda(program_id, mint.key);
    require(
        *config_ai.key == config_key && *authority_ai.key == authority_key,
        "bad fee PDAs",
    )?;
    require(
        fee_authority(mint)? == Some(*admin.key),
        "admin is not current fee authority",
    )?;
    create_pda(
        payer,
        config_ai,
        system,
        program_id,
        CONFIG_LEN,
        &[CONFIG_SEED, mint.key.as_ref(), &[bump]],
    )?;
    invoke(
        &set_authority(
            token_program.key,
            mint.key,
            Some(&authority_key),
            AuthorityType::TransferFeeConfig,
            admin.key,
            &[],
        )?,
        &[mint.clone(), admin.clone(), token_program.clone()],
    )?;
    Config {
        bump,
        authority_bump,
        admin: *admin.key,
        guardian: *guardian.key,
        mint: *mint.key,
        delay_slots,
        next_id: 0,
        min_executable_id: 0,
        execution_epoch: 0,
        recovery,
        recovery_delay_slots,
        next_recovery_nonce: 0,
        pending_active: false,
        pending_nonce: 0,
        pending_ready_slot: 0,
        pending_guardian: Pubkey::default(),
        pending_recovery: [Pubkey::default(); 3],
        authority_epoch: 0,
        pending_epoch: 0,
        recovery_cooldown_until: 0,
    }
    .pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: initialized mint={}", mint.key);
    Ok(())
}

fn propose<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 10,
        "propose expects basis points and maximum fee",
    )?;
    let admin = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let system = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        admin.is_signer && *admin.key == config.admin,
        "admin must sign",
    )?;
    require(*system.key == system_program::id(), "bad system program")?;
    let basis_points = u16_at(data, 0);
    require(basis_points <= 10_000, "fee exceeds 100 percent")?;
    let maximum_fee = u64_at(data, 2);
    let id = config.next_id;
    let (proposal_key, bump) = proposal_pda(program_id, config_ai.key, id);
    require(*proposal_ai.key == proposal_key, "proposal PDA mismatch")?;
    let id_bytes = id.to_le_bytes();
    create_pda(
        admin,
        proposal_ai,
        system,
        program_id,
        PROPOSAL_LEN,
        &[PROPOSAL_SEED, config_ai.key.as_ref(), &id_bytes, &[bump]],
    )?;
    let eta_slot = Clock::get()?
        .slot
        .checked_add(config.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    Proposal {
        bump,
        status: STATUS_PENDING,
        config: *config_ai.key,
        id,
        basis_points,
        maximum_fee,
        eta_slot,
        ack_expiry_slot: 0,
        expected_execution_epoch: config.execution_epoch,
    }
    .pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.next_id = id.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-fee-guard: proposed id={} bps={} max={}",
        id,
        basis_points,
        maximum_fee
    );
    Ok(())
}

fn ack<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 26, "ack expects id, fee, maximum, deadline")?;
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "guardian must sign",
    )?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(proposal.status == STATUS_PENDING, "proposal not pending")?;
    require(
        proposal.id == u64_at(data, 0)
            && proposal.basis_points == u16_at(data, 8)
            && proposal.maximum_fee == u64_at(data, 10),
        "Ack values do not match proposal",
    )?;
    require(
        proposal.id >= config.min_executable_id,
        "newer proposal already approved",
    )?;
    require(
        proposal.expected_execution_epoch == config.execution_epoch,
        "execution epoch changed",
    )?;
    let now = Clock::get()?.slot;
    let deadline = u64_at(data, 18);
    require(
        deadline >= now.max(proposal.eta_slot),
        "Ack deadline before execution window",
    )?;
    proposal.ack_expiry_slot = now
        .max(proposal.eta_slot)
        .checked_add(config.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?
        .min(deadline);
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.min_executable_id = proposal.id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: acked id={}", proposal.id);
    Ok(())
}

fn cancel<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "guardian must sign",
    )?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(proposal.status == STATUS_PENDING, "proposal not pending")?;
    proposal.status = STATUS_CANCELLED;
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: cancelled id={}", proposal.id);
    Ok(())
}

fn rotate<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 128,
        "rotate expects guardian and recovery keys",
    )?;
    let config_ai = next_account_info(it)?;
    let old_guardian = next_account_info(it)?;
    let council = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(!config.pending_active, "recovery pending")?;
    require(
        old_guardian.is_signer && *old_guardian.key == config.guardian,
        "current guardian must sign",
    )?;
    require(
        council.is_signer && config.recovery.contains(council.key),
        "council signer required",
    )?;
    let guardian = pubkey_at(data, 0);
    let recovery = [
        pubkey_at(data, 32),
        pubkey_at(data, 64),
        pubkey_at(data, 96),
    ];
    validate_roles(config.admin, guardian, recovery)?;
    if recovery != config.recovery {
        require(
            it.as_slice().iter().any(|account| {
                account.is_signer
                    && (*account.key == config.admin
                        || (*account.key != *council.key && config.recovery.contains(account.key)))
            }),
            "admin or second current council signer required for council rotation",
        )?;
    }
    require_changed_signatures(
        roles(config.guardian, config.recovery),
        roles(guardian, recovery),
        [*old_guardian.key, *council.key],
        it.as_slice(),
    )?;
    config.guardian = guardian;
    config.recovery = recovery;
    invalidate_pending(&mut config)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-fee-guard: roles rotated authority_epoch={}",
        config.authority_epoch
    );
    Ok(())
}

// Planned rotation is immediate only with the outgoing admin's consent. The
// council path merely starts a delayed recovery, which the current guardian
// can veto. A compromised outgoing admin must not be able to veto its own replacement.
fn rotate_admin<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 48,
        "new admin, authority epoch and deadline required",
    )?;
    let config_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let incoming = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(!config.pending_active, "recovery pending")?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "current guardian must sign admin rotation",
    )?;
    let new_admin = pubkey_at(data, 0);
    require(
        incoming.is_signer && *incoming.key == new_admin && new_admin != config.admin,
        "incoming admin must accept",
    )?;
    require(
        u64_at(data, 32) == config.authority_epoch,
        "authority epoch changed",
    )?;
    let now = Clock::get()?.slot;
    let deadline = u64_at(data, 40);
    require(
        now <= deadline
            && deadline <= now.checked_add(config.recovery_delay_slots)
                .ok_or(ProgramError::ArithmeticOverflow)?,
        "admin rotation signature expired or deadline too distant",
    )?;
    validate_roles(new_admin, config.guardian, config.recovery)?;
    let authorizers = it.as_slice();
    let outgoing_signed = authorizers
        .iter()
        .any(|account| account.is_signer && *account.key == config.admin);
    let council_signers = config
        .recovery
        .iter()
        .filter(|key| {
            authorizers
                .iter()
                .any(|account| account.is_signer && account.key == *key)
        })
        .count();
    require(
        outgoing_signed || council_signers >= 2,
        "outgoing admin or two current council members must sign",
    )?;
    if outgoing_signed {
        config.admin = new_admin;
        invalidate_pending(&mut config)?;
        msg!(
            "gf-fee-guard: admin rotated authority_epoch={}",
            config.authority_epoch
        );
    } else {
        require(
            now >= config.recovery_cooldown_until,
            "recovery cooldown active",
        )?;
        config.pending_active = true;
        // Guardian recovery always chooses a *different* guardian. Equality is
        // a stable discriminator for a pending admin recovery without changing
        // the already deployed config account layout.
        config.pending_guardian = config.guardian;
        config.pending_recovery = [new_admin, config.recovery[1], config.recovery[2]];
        config.pending_nonce = config.next_recovery_nonce;
        config.next_recovery_nonce = config
            .next_recovery_nonce
            .checked_add(1)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        config.pending_epoch = config.authority_epoch;
        config.pending_ready_slot = now
            .checked_add(config.recovery_delay_slots)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        msg!(
            "gf-fee-guard: admin recovery started nonce={} ready_slot={}",
            config.pending_nonce,
            config.pending_ready_slot
        );
    }
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn veto_admin_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "admin recovery veto expects nonce")?;
    let config_ai = next_account_info(it)?;
    let vetoer = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        config.pending_active
            && config.pending_guardian == config.guardian
            && config.pending_nonce == u64_at(data, 0),
        "no matching admin recovery",
    )?;
    require(
        vetoer.is_signer && *vetoer.key == config.guardian,
        "current guardian must veto admin recovery",
    )?;
    let now = Clock::get()?.slot;
    require(now < config.pending_ready_slot, "admin veto window ended")?;
    config.pending_active = false;
    config.recovery_cooldown_until = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-fee-guard: admin recovery vetoed nonce={}",
        u64_at(data, 0)
    );
    Ok(())
}

fn finalize_admin_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "admin recovery finalize expects nonce")?;
    let config_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        config.pending_active
            && config.pending_guardian == config.guardian
            && config.pending_nonce == u64_at(data, 0),
        "no matching admin recovery",
    )?;
    require(
        config.pending_epoch == config.authority_epoch,
        "authority epoch changed",
    )?;
    require(
        Clock::get()?.slot >= config.pending_ready_slot,
        "admin recovery delay not elapsed",
    )?;
    config.admin = config.pending_recovery[0];
    invalidate_pending(&mut config)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-fee-guard: admin recovery finalized nonce={}",
        u64_at(data, 0)
    );
    Ok(())
}

fn start_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 144,
        "recovery expects roles, nonce and deadline",
    )?;
    let config_ai = next_account_info(it)?;
    let signer_a = next_account_info(it)?;
    let signer_b = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(!config.pending_active, "recovery already pending")?;
    require(
        signer_a.is_signer && signer_b.is_signer && signer_a.key != signer_b.key,
        "two distinct council signatures required",
    )?;
    require(
        config.recovery.contains(signer_a.key) && config.recovery.contains(signer_b.key),
        "council signer mismatch",
    )?;
    let guardian = pubkey_at(data, 0);
    let recovery = [
        pubkey_at(data, 32),
        pubkey_at(data, 64),
        pubkey_at(data, 96),
    ];
    let nonce = u64_at(data, 128);
    let deadline = u64_at(data, 136);
    validate_roles(config.admin, guardian, recovery)?;
    require(
        guardian != config.guardian,
        "recovery must replace guardian",
    )?;
    let now = Clock::get()?.slot;
    require(
        now >= config.recovery_cooldown_until,
        "recovery cooldown active",
    )?;
    require(now <= deadline, "recovery signature expired")?;
    require(
        deadline
            <= now
                .checked_add(config.recovery_delay_slots)
                .ok_or(ProgramError::ArithmeticOverflow)?,
        "recovery deadline too distant",
    )?;
    require(nonce == config.next_recovery_nonce, "wrong recovery nonce")?;
    require_changed_signatures(
        roles(config.guardian, config.recovery),
        roles(guardian, recovery),
        [*signer_a.key, *signer_b.key],
        it.as_slice(),
    )?;
    config.pending_nonce = nonce;
    config.next_recovery_nonce = nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pending_ready_slot = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pending_guardian = guardian;
    config.pending_recovery = recovery;
    config.pending_epoch = config.authority_epoch;
    config.pending_active = true;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-fee-guard: recovery started nonce={} ready_slot={}",
        nonce,
        config.pending_ready_slot
    );
    Ok(())
}

fn veto_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "veto expects nonce")?;
    let config_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let nonce = u64_at(data, 0);
    require(
        config.pending_active
            && config.pending_guardian != config.guardian
            && config.pending_nonce == nonce,
        "no matching recovery",
    )?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "current guardian must veto",
    )?;
    let now = Clock::get()?.slot;
    require(
        now < config.pending_ready_slot,
        "recovery veto window ended",
    )?;
    config.pending_active = false;
    config.recovery_cooldown_until = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: recovery vetoed nonce={}", nonce);
    Ok(())
}

fn finalize_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "finalize expects nonce")?;
    let config_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let nonce = u64_at(data, 0);
    require(
        config.pending_active
            && config.pending_guardian != config.guardian
            && config.pending_nonce == nonce,
        "no matching recovery",
    )?;
    require(
        config.pending_epoch == config.authority_epoch,
        "authority epoch changed",
    )?;
    require(
        Clock::get()?.slot >= config.pending_ready_slot,
        "recovery delay not elapsed",
    )?;
    config.guardian = config.pending_guardian;
    config.recovery = config.pending_recovery;
    invalidate_pending(&mut config)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: recovery finalized nonce={}", nonce);
    Ok(())
}

fn execute<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let authority_ai = next_account_info(it)?;
    let mint = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(proposal.status == STATUS_PENDING, "proposal not pending")?;
    require(
        proposal.id >= config.min_executable_id,
        "newer proposal already approved",
    )?;
    require(
        proposal.expected_execution_epoch == config.execution_epoch,
        "execution epoch changed",
    )?;
    let now = Clock::get()?.slot;
    require(now >= proposal.eta_slot, "fee delay not elapsed")?;
    require(
        proposal.ack_expiry_slot != 0 && now <= proposal.ack_expiry_slot,
        "guardian Ack missing or expired",
    )?;
    require(
        *mint.key == config.mint && *token_program.key == spl_token_2022::id(),
        "wrong mint or token program",
    )?;
    let (authority_key, bump) = authority_pda(program_id, mint.key);
    require(
        *authority_ai.key == authority_key && bump == config.authority_bump,
        "fee authority PDA mismatch",
    )?;
    require(
        fee_authority(mint)? == Some(authority_key),
        "mint fee authority moved",
    )?;
    invoke_signed(
        &spl_token_2022::extension::transfer_fee::instruction::set_transfer_fee(
            token_program.key,
            mint.key,
            &authority_key,
            &[],
            proposal.basis_points,
            proposal.maximum_fee,
        )?,
        &[mint.clone(), authority_ai.clone(), token_program.clone()],
        &[&[AUTHORITY_SEED, mint.key.as_ref(), &[bump]]],
    )?;
    proposal.status = STATUS_EXECUTED;
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.execution_epoch = config
        .execution_epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: executed id={}", proposal.id);
    Ok(())
}

// Authority exit is independent of normal fee proposals and deliberately uses
// the longer recovery delay. The admin alone cannot approve or complete it.
fn return_propose<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 32, "return expects recipient")?;
    let recipient = pubkey_at(data, 0);
    let admin = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let authority_ai = next_account_info(it)?;
    let mint = next_account_info(it)?;
    let system = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    require(admin.is_signer && *admin.key == config.admin, "admin must sign return")?;
    require(!config.pending_active, "recovery pending; return blocked")?;
    require(*mint.key == config.mint && *system.key == system_program::id(), "bad return accounts")?;
    let (authority, authority_bump) = authority_pda(program_id, mint.key);
    let (return_key, return_bump) = return_pda(program_id, config_ai.key);
    require(
        *authority_ai.key == authority && authority_bump == config.authority_bump
            && *return_ai.key == return_key,
        "bad fee return PDA",
    )?;
    require(
        recipient != Pubkey::default()
            && recipient != authority
            && recipient != *config_ai.key
            && recipient != return_key,
        "invalid return recipient",
    )?;
    require(fee_authority(mint)? == Some(authority), "fee authority moved")?;
    let now = Clock::get()?.slot;
    let nonce = if return_ai.owner == program_id {
        let old = load_return(program_id, return_ai, config_ai.key)?;
        require(
            old.status == STATUS_CANCELLED
                || (old.status == STATUS_PENDING
                    && (old.authority_epoch != config.authority_epoch
                        || old.execution_epoch != config.execution_epoch
                        || (old.ack_expiry_slot != 0 && now > old.ack_expiry_slot))),
            "fee return request still active",
        )?;
        old.nonce.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?
    } else {
        create_pda(
            admin,
            return_ai,
            system,
            program_id,
            RETURN_LEN,
            &[RETURN_SEED, config_ai.key.as_ref(), &[return_bump]],
        )?;
        0
    };
    let eta_slot = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    ReturnPlan {
        bump: return_bump,
        status: STATUS_PENDING,
        config: *config_ai.key,
        recipient,
        nonce,
        eta_slot,
        ack_expiry_slot: 0,
        authority_epoch: config.authority_epoch,
        execution_epoch: config.execution_epoch,
    }
    .pack(&mut return_ai.try_borrow_mut_data()?)?;
    msg!("gf-fee-guard: return proposed nonce={} eta={}", nonce, eta_slot);
    Ok(())
}

fn return_ack<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 48, "return Ack expects nonce, recipient and deadline")?;
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "guardian must sign return Ack",
    )?;
    require(!config.pending_active, "recovery pending; return blocked")?;
    let mut plan = load_return(program_id, return_ai, config_ai.key)?;
    require(
        plan.status == STATUS_PENDING
            && plan.nonce == u64_at(data, 0)
            && plan.recipient == pubkey_at(data, 8),
        "return Ack does not match plan",
    )?;
    require(
        plan.authority_epoch == config.authority_epoch
            && plan.execution_epoch == config.execution_epoch,
        "fee return plan epoch changed",
    )?;
    let now = Clock::get()?.slot;
    let deadline = u64_at(data, 40);
    require(deadline >= now.max(plan.eta_slot), "return Ack deadline before ETA")?;
    plan.ack_expiry_slot = now
        .max(plan.eta_slot)
        .checked_add(config.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?
        .min(deadline);
    plan.pack(&mut return_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn return_cancel<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let vetoer = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    require(
        vetoer.is_signer && (*vetoer.key == config.guardian || *vetoer.key == config.admin),
        "admin or guardian must cancel return",
    )?;
    let mut plan = load_return(program_id, return_ai, config_ai.key)?;
    require(plan.status == STATUS_PENDING, "return plan not pending")?;
    plan.status = STATUS_CANCELLED;
    plan.ack_expiry_slot = 0;
    plan.pack(&mut return_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn return_execute<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let return_ai = next_account_info(it)?;
    let authority_ai = next_account_info(it)?;
    let mint = next_account_info(it)?;
    let recipient = next_account_info(it)?;
    let token_program = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    let mut plan = load_return(program_id, return_ai, config_ai.key)?;
    require(!config.pending_active, "recovery pending; return blocked")?;
    require(plan.status == STATUS_PENDING, "return plan not pending")?;
    require(
        *mint.key == config.mint
            && *recipient.key == plan.recipient
            && recipient.is_signer
            && *token_program.key == spl_token_2022::id(),
        "return recipient, mint or token program mismatch",
    )?;
    let (authority, bump) = authority_pda(program_id, mint.key);
    require(
        *authority_ai.key == authority && bump == config.authority_bump,
        "return authority PDA mismatch",
    )?;
    require(fee_authority(mint)? == Some(authority), "mint fee authority moved")?;
    let now = Clock::get()?.slot;
    require(now >= plan.eta_slot, "fee return delay not elapsed")?;
    require(
        plan.ack_expiry_slot != 0 && now <= plan.ack_expiry_slot,
        "fee return guardian Ack missing or expired",
    )?;
    require(
        plan.authority_epoch == config.authority_epoch
            && plan.execution_epoch == config.execution_epoch,
        "fee return plan stale",
    )?;
    plan.status = STATUS_EXECUTED;
    plan.pack(&mut return_ai.try_borrow_mut_data()?)?;
    config_ai.try_borrow_mut_data()?[0] = RELEASED_CONFIG_TAG;
    invoke_signed(
        &set_authority(
            token_program.key,
            mint.key,
            Some(recipient.key),
            AuthorityType::TransferFeeConfig,
            &authority,
            &[],
        )?,
        &[mint.clone(), authority_ai.clone(), token_program.clone()],
        &[&[AUTHORITY_SEED, mint.key.as_ref(), &[bump]]],
    )?;
    msg!("gf-fee-guard: fee authority returned recipient={}", recipient.key);
    Ok(())
}
