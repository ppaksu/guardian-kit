//! Timelock and guardian veto for reviewed DeFi admin operations.
//! Adapters are limited to the reference demo ABI and the Solend lending-market
//! outflow cap. Arbitrary CPI bytes are deliberately unsupported. Upgradeable
//! targets are pinned to a reviewed ProgramData snapshot before admin CPI.
#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    bpf_loader_upgradeable as loader,
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    instruction::{AccountMeta, Instruction},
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

pub const CONFIG_SEED: &[u8] = b"op-config";
pub const AUTHORITY_SEED: &[u8] = b"op-authority";
pub const RISK_AUTHORITY_SEED: &[u8] = b"op-risk-authority";
pub const FREEZE_RECORD_SEED: &[u8] = b"freeze-record";
pub const PROPOSAL_SEED: &[u8] = b"op-proposal";
pub const TARGET_PIN_SEED: &[u8] = b"target-pin";
pub const ADMIN_RECOVERY_SEED: &[u8] = b"admin-recovery";
pub const CONFIG_TAG: u8 = 0xC7;
pub const RELEASED_CONFIG_TAG: u8 = 0xC8;
pub const PROPOSAL_TAG: u8 = 0xD7;
pub const CONFIG_LEN: usize = 350;
pub const TARGET_DEMO: u8 = 0;
pub const TARGET_SOLEND_MARKET: u8 = 1;
pub const PROPOSAL_LEN: usize = 100;
pub const ADMIN_RECOVERY_LEN: usize = 91;
pub const ADMIN_RECOVERY_TAG: u8 = 0xD9;
pub const PENDING: u8 = 0;
pub const CANCELLED: u8 = 1;
pub const EXECUTED: u8 = 2;
pub const COLLATERAL: u8 = 1;
pub const ORACLE: u8 = 2;
pub const WITHDRAW_CAP: u8 = 3;
pub const RETURN_AUTHORITY: u8 = 4;
pub const TARGET_PIN_LEN: usize = 114;
pub const MAX_PINNED_CODE_LEN: usize = 2 * 1024 * 1024;
// A frozen Save market cannot safely restore its previous cap until the old
// outflow window has aged out: changing its limiter resets usage counters.
// Keep that worst-case recovery bound finite for this adapter.
pub const MAX_SOLEND_WINDOW_SLOTS: u64 = 600;
pub const FREEZE_RECORD_LEN: usize = 67;
const FREEZE_RECORD_TAG: u8 = 0xF7;
const TARGET_PIN_TAG: u8 = 0xA7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminRecovery {
    pub bump: u8,
    pub status: u8,
    pub config: Pubkey,
    pub replacement: Pubkey,
    pub nonce: u64,
    pub ready_slot: u64,
    pub epoch: u64,
}

impl AdminRecovery {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        require(
            data.len() == ADMIN_RECOVERY_LEN && data[0] == ADMIN_RECOVERY_TAG,
            "bad admin recovery",
        )?;
        Ok(Self {
            bump: data[1],
            status: data[2],
            config: key(data, 3),
            replacement: key(data, 35),
            nonce: number(data, 67),
            ready_slot: number(data, 75),
            epoch: number(data, 83),
        })
    }
    pub fn pack(&self, data: &mut [u8]) -> ProgramResult {
        require(data.len() == ADMIN_RECOVERY_LEN, "bad admin recovery size")?;
        data[0] = ADMIN_RECOVERY_TAG;
        data[1] = self.bump;
        data[2] = self.status;
        data[3..35].copy_from_slice(self.config.as_ref());
        data[35..67].copy_from_slice(self.replacement.as_ref());
        data[67..75].copy_from_slice(&self.nonce.to_le_bytes());
        data[75..83].copy_from_slice(&self.ready_slot.to_le_bytes());
        data[83..91].copy_from_slice(&self.epoch.to_le_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TargetPin {
    bump: u8,
    config: Pubkey,
    code_hash: [u8; 32],
    code_len: u64,
    deploy_slot: u64,
    upgrade_authority: Pubkey,
}

impl TargetPin {
    fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        if data.len() != TARGET_PIN_LEN || data[0] != TARGET_PIN_TAG {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: data[1],
            config: key(data, 2),
            code_hash: data[34..66].try_into().unwrap(),
            code_len: number(data, 66),
            deploy_slot: number(data, 74),
            upgrade_authority: key(data, 82),
        })
    }
    fn pack(&self, data: &mut [u8]) -> ProgramResult {
        if data.len() != TARGET_PIN_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        data[0] = TARGET_PIN_TAG;
        data[1] = self.bump;
        data[2..34].copy_from_slice(self.config.as_ref());
        data[34..66].copy_from_slice(&self.code_hash);
        data[66..74].copy_from_slice(&self.code_len.to_le_bytes());
        data[74..82].copy_from_slice(&self.deploy_slot.to_le_bytes());
        data[82..114].copy_from_slice(self.upgrade_authority.as_ref());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FreezeRecord {
    bump: u8,
    config: Pubkey,
    active: bool,
    frozen_slot: u64,
    safe_resume_slot: u64,
    prior_cap: u64,
    window: u64,
}
impl FreezeRecord {
    fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        if data.len() != FREEZE_RECORD_LEN || data[0] != FREEZE_RECORD_TAG || data[34] > 1 {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: data[1],
            config: key(data, 2),
            active: data[34] == 1,
            frozen_slot: number(data, 35),
            safe_resume_slot: number(data, 43),
            prior_cap: number(data, 51),
            window: number(data, 59),
        })
    }
    fn pack(&self, data: &mut [u8]) -> ProgramResult {
        if data.len() != FREEZE_RECORD_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        data[0] = FREEZE_RECORD_TAG;
        data[1] = self.bump;
        data[2..34].copy_from_slice(self.config.as_ref());
        data[34] = u8::from(self.active);
        data[35..43].copy_from_slice(&self.frozen_slot.to_le_bytes());
        data[43..51].copy_from_slice(&self.safe_resume_slot.to_le_bytes());
        data[51..59].copy_from_slice(&self.prior_cap.to_le_bytes());
        data[59..67].copy_from_slice(&self.window.to_le_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub bump: u8,
    pub authority_bump: u8,
    pub admin: Pubkey,
    pub guardian: Pubkey,
    pub target_program: Pubkey,
    pub target_state: Pubkey,
    pub delay_slots: u64,
    pub next_id: u64,
    pub min_executable_id: u64,
    pub epoch: u64,
    pub recovery: [Pubkey; 3],
    pub recovery_delay_slots: u64,
    pub next_recovery_nonce: u64,
    pub pending_guardian: Pubkey,
    pub pending_ready_slot: u64,
    pub pending_nonce: u64,
    pub pending_active: bool,
    pub recovery_cooldown_until: u64,
    pub target_kind: u8,
    pub target_pinned: bool,
    pub admin_recovery_expires_slot: u64,
    pub authorization_nonce: u64,
}

impl Config {
    fn revoke_operator_signatures(&mut self) -> ProgramResult {
        self.authorization_nonce = self
            .authorization_nonce
            .checked_add(1)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        Ok(())
    }
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        if data.len() != CONFIG_LEN || data[0] != CONFIG_TAG {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: data[1],
            authority_bump: data[2],
            admin: key(data, 3),
            guardian: key(data, 35),
            target_program: key(data, 67),
            target_state: key(data, 99),
            delay_slots: number(data, 131),
            next_id: number(data, 139),
            min_executable_id: number(data, 147),
            epoch: number(data, 155),
            recovery: [key(data, 163), key(data, 195), key(data, 227)],
            recovery_delay_slots: number(data, 259),
            next_recovery_nonce: number(data, 267),
            pending_guardian: key(data, 275),
            pending_ready_slot: number(data, 307),
            pending_nonce: number(data, 315),
            pending_active: data[323] == 1,
            recovery_cooldown_until: number(data, 324),
            target_kind: data[332],
            target_pinned: data[333] & 1 == 1,
            admin_recovery_expires_slot: number(data, 334),
            authorization_nonce: number(data, 342),
        })
    }

    pub fn pack(&self, data: &mut [u8]) -> ProgramResult {
        if data.len() != CONFIG_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        data[0] = CONFIG_TAG;
        data[1] = self.bump;
        data[2] = self.authority_bump;
        data[3..35].copy_from_slice(self.admin.as_ref());
        data[35..67].copy_from_slice(self.guardian.as_ref());
        data[67..99].copy_from_slice(self.target_program.as_ref());
        data[99..131].copy_from_slice(self.target_state.as_ref());
        data[131..139].copy_from_slice(&self.delay_slots.to_le_bytes());
        data[139..147].copy_from_slice(&self.next_id.to_le_bytes());
        data[147..155].copy_from_slice(&self.min_executable_id.to_le_bytes());
        data[155..163].copy_from_slice(&self.epoch.to_le_bytes());
        for (index, recovery) in self.recovery.iter().enumerate() {
            data[163 + index * 32..195 + index * 32].copy_from_slice(recovery.as_ref());
        }
        data[259..267].copy_from_slice(&self.recovery_delay_slots.to_le_bytes());
        data[267..275].copy_from_slice(&self.next_recovery_nonce.to_le_bytes());
        data[275..307].copy_from_slice(self.pending_guardian.as_ref());
        data[307..315].copy_from_slice(&self.pending_ready_slot.to_le_bytes());
        data[315..323].copy_from_slice(&self.pending_nonce.to_le_bytes());
        data[323] = u8::from(self.pending_active);
        data[324..332].copy_from_slice(&self.recovery_cooldown_until.to_le_bytes());
        data[332] = self.target_kind;
        // Bit 1 advertises guardian-side approval invalidation support.
        // Old immutable deployments wrote only bit 0 and cannot safely use
        // reusable signed operating envelopes.
        data[333] = u8::from(self.target_pinned) | 2;
        data[334..342].copy_from_slice(&self.admin_recovery_expires_slot.to_le_bytes());
        data[342..350].copy_from_slice(&self.authorization_nonce.to_le_bytes());
        Ok(())
    }
}

fn key(data: &[u8], at: usize) -> Pubkey {
    Pubkey::new_from_array(data[at..at + 32].try_into().unwrap())
}
fn number(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}
fn require(yes: bool, reason: &'static str) -> ProgramResult {
    if yes {
        Ok(())
    } else {
        msg!("gf-config-guard: {}", reason);
        Err(ProgramError::InvalidArgument)
    }
}
fn admin_recovery_blocked(config: &Config, now: u64) -> bool {
    config.admin_recovery_expires_slot != 0 && now <= config.admin_recovery_expires_slot
}
fn immutable_demo_loader(owner: &Pubkey) -> bool {
    *owner == solana_program::bpf_loader::id()
        || *owner == solana_program::pubkey!("NativeLoader1111111111111111111111111111111")
}
fn validate_roles(admin: Pubkey, guardian: Pubkey, recovery: [Pubkey; 3]) -> ProgramResult {
    let roles = [admin, guardian, recovery[0], recovery[1], recovery[2]];
    for (index, role) in roles.iter().enumerate() {
        require(*role != Pubkey::default(), "zero role key")?;
        for other in &roles[..index] {
            require(role != other, "roles must be distinct")?;
        }
    }
    Ok(())
}
fn solend_market_owner(data: &[u8]) -> Result<Pubkey, ProgramError> {
    require(
        data.len() == 290 && data[0] == 1,
        "unsupported Solend market layout",
    )?;
    Ok(key(data, 2))
}
fn solend_onboarding_owner(data: &[u8], risk_authority: &Pubkey) -> Result<Pubkey, ProgramError> {
    let owner = solend_market_owner(data)?;
    require(number(data, 170) > 0, "Solend rate limiter is disabled")?;
    require(
        number(data, 162) > 0,
        "Solend market must start with a positive cap",
    )?;
    require(
        number(data, 170) <= MAX_SOLEND_WINDOW_SLOTS,
        "Solend limiter window exceeds guarded recovery bound",
    )?;
    require(
        key(data, 250) == *risk_authority,
        "Solend risk authority must be the guarded PDA",
    )?;
    Ok(owner)
}
fn solend_admin_snapshot(data: &[u8], prior_cap: u64) -> Result<[u8; 24], ProgramError> {
    solend_market_owner(data)?;
    // The cap's economic meaning depends on its time window and the market's
    // other privileged authorities. Bind these to the guardian approval too.
    let digest = hashv(&[
        b"gf-solend-admin-state-v2",
        &prior_cap.to_le_bytes(), // a risk-authority emergency freeze must not be overwritten
        &data[170..178],          // window_duration
        &data[218..250],          // whitelisted liquidator
        &data[250..282],          // risk_authority
    ]);
    Ok(digest.to_bytes()[..24].try_into().unwrap())
}
fn solend_limiter_reset_safe(
    data: &[u8],
    now: u64,
    proposed_cap: u64,
) -> Result<bool, ProgramError> {
    solend_market_owner(data)?;
    let prior_cap = number(data, 162);
    let window = number(data, 170);
    // Save treats a zero-length window as a disabled limiter. A zero cap with
    // window=0 is therefore not a freeze and must never bypass this check.
    require(window > 0, "Solend limiter window disabled")?;
    // The guarded owner path only admits positive caps. A separate, trusted
    // risk authority can emergency-freeze to zero without this proposal path.
    require(proposed_cap > 0, "zero cap is risk-authority-only")?;
    // An unchanged config does not reset Save's limiter.
    if proposed_cap == prior_cap {
        return Ok(true);
    }
    // Save/Solend replaces the entire RateLimiter when its config changes.
    // A new positive cap would otherwise erase prior-window and current-window
    // outflows, so execute only when there is nothing to erase or both stored
    // windows are fully outside the current rolling window.
    let empty = data[178..194].iter().all(|byte| *byte == 0)
        && data[202..218].iter().all(|byte| *byte == 0);
    let old_window_ended = number(data, 194)
        .checked_add(window)
        .and_then(|end| end.checked_add(window))
        .is_some_and(|end| now >= end);
    // A prior emergency zero also cleared counters. Do not treat its empty
    // values as proof that pre-freeze outflows are gone: require full cooldown
    // before any positive cap can be restored.
    Ok(old_window_ended || (prior_cap > 0 && empty))
}
fn solend_safe_resume_slot(data: &[u8], now: u64) -> Result<u64, ProgramError> {
    solend_market_owner(data)?;
    let window = number(data, 170);
    let old_window_start = number(data, 194);
    require(
        window > 0 && window <= MAX_SOLEND_WINDOW_SLOTS && old_window_start <= now,
        "Solend limiter window invalid before freeze",
    )?;
    let previous_used = data[178..194].iter().any(|byte| *byte != 0);
    let current_used = data[202..218].iter().any(|byte| *byte != 0);
    let safe = if current_used {
        old_window_start
            .checked_add(window)
            .and_then(|slot| slot.checked_add(window))
    } else if previous_used {
        old_window_start.checked_add(window)
    } else {
        Some(now)
    }
    .ok_or(ProgramError::ArithmeticOverflow)?;
    Ok(safe.max(now))
}
fn solend_owner_instruction(
    target: Pubkey,
    market: Pubkey,
    signer: Pubkey,
    new_owner: Pubkey,
    new_risk_authority: Pubkey,
    state: &[u8],
    max_outflow: u64,
) -> Result<Instruction, ProgramError> {
    solend_market_owner(state)?;
    let mut data = vec![1];
    data.extend_from_slice(new_owner.as_ref());
    data.extend_from_slice(&number(state, 170).to_le_bytes());
    data.extend_from_slice(&max_outflow.to_le_bytes());
    let whitelisted = &state[218..250];
    data.push(u8::from(whitelisted != [0; 32]));
    if whitelisted != [0; 32] {
        data.extend_from_slice(whitelisted);
    }
    data.extend_from_slice(new_risk_authority.as_ref());
    Ok(Instruction {
        program_id: target,
        accounts: vec![
            AccountMeta::new(market, false),
            AccountMeta::new_readonly(signer, true),
        ],
        data,
    })
}

pub fn config_pda(program_id: &Pubkey, state: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[CONFIG_SEED, state.as_ref()], program_id)
}
pub fn authority_pda(program_id: &Pubkey, state: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[AUTHORITY_SEED, state.as_ref()], program_id)
}
pub fn risk_authority_pda(program_id: &Pubkey, state: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[RISK_AUTHORITY_SEED, state.as_ref()], program_id)
}
pub fn freeze_record_pda(program_id: &Pubkey, state: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[FREEZE_RECORD_SEED, state.as_ref()], program_id)
}
fn load_freeze_record(
    program_id: &Pubkey,
    config_key: &Pubkey,
    state: &Pubkey,
    account: &AccountInfo,
) -> Result<FreezeRecord, ProgramError> {
    require(
        account.owner == program_id && account.is_writable,
        "freeze record account",
    )?;
    let record = FreezeRecord::unpack(&account.try_borrow_data()?)?;
    let (expected, bump) = freeze_record_pda(program_id, state);
    require(
        *account.key == expected && record.bump == bump && record.config == *config_key,
        "freeze record PDA",
    )?;
    Ok(record)
}
pub fn proposal_pda(program_id: &Pubkey, config: &Pubkey, id: u64) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[PROPOSAL_SEED, config.as_ref(), &id.to_le_bytes()],
        program_id,
    )
}
pub fn target_pin_pda(program_id: &Pubkey, config: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[TARGET_PIN_SEED, config.as_ref()], program_id)
}
pub fn admin_recovery_pda(program_id: &Pubkey, config: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[ADMIN_RECOVERY_SEED, config.as_ref()], program_id)
}

fn target_code_snapshot(
    target: &AccountInfo,
    programdata: &AccountInfo,
    code_len: u64,
) -> Result<(u64, Pubkey, [u8; 32]), ProgramError> {
    let code_len = usize::try_from(code_len).map_err(|_| ProgramError::InvalidArgument)?;
    require(
        code_len > 0 && code_len <= MAX_PINNED_CODE_LEN,
        "reviewed target ELF length unsupported",
    )?;
    require(
        target.owner == &loader::id() && target.executable,
        "target loader mismatch",
    )?;
    let target_data = target.try_borrow_data()?;
    require(
        target_data.len() >= 36 && target_data[..4] == [2, 0, 0, 0],
        "target program layout",
    )?;
    require(
        target_data[4..36] == programdata.key.to_bytes(),
        "target ProgramData mismatch",
    )?;
    drop(target_data);
    require(
        programdata.owner == &loader::id(),
        "ProgramData loader mismatch",
    )?;
    let data = programdata.try_borrow_data()?;
    require(
        data.len() >= 45 + code_len && data[..4] == [3, 0, 0, 0] && data[12] <= 1,
        "invalid target ProgramData layout",
    )?;
    let upgrade_authority = if data[12] == 1 {
        key(&data, 13)
    } else {
        Pubkey::default()
    };
    Ok((
        number(&data, 4),
        upgrade_authority,
        // Loader-v3 ExtendProgram can append account capacity without the
        // upgrade authority. Hash only the reviewed ELF bytes; the ELF's
        // existing segment offsets cannot be altered by appended padding.
        hashv(&[&data[45..45 + code_len]]).to_bytes(),
    ))
}

fn load_target_pin(
    program_id: &Pubkey,
    config: &Pubkey,
    pin_account: &AccountInfo,
) -> Result<TargetPin, ProgramError> {
    require(pin_account.owner == program_id, "target pin owner")?;
    let pin = TargetPin::unpack(&pin_account.try_borrow_data()?)?;
    let (expected, bump) = target_pin_pda(program_id, config);
    require(
        *pin_account.key == expected && pin.bump == bump && pin.config == *config,
        "target pin PDA mismatch",
    )?;
    Ok(pin)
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

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (&tag, rest) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let mut it = accounts.iter();
    match tag {
        0 => init(program_id, &mut it, rest),
        1 => propose(program_id, &mut it, rest),
        2 => ack(program_id, &mut it, rest),
        3 if rest.is_empty() => cancel(program_id, &mut it),
        4 if rest.is_empty() => execute(program_id, &mut it),
        5 => rotate_guardian(program_id, &mut it, rest),
        6 => start_recovery(program_id, &mut it, rest),
        7 => veto_recovery(program_id, &mut it, rest),
        8 => finalize_recovery(program_id, &mut it, rest),
        9 => repin_target(program_id, &mut it, rest),
        10 if rest.is_empty() => emergency_freeze(program_id, &mut it),
        11 => return_propose(program_id, &mut it, rest),
        12 if rest.is_empty() => return_execute(program_id, &mut it),
        13 => rotate_admin(program_id, &mut it, rest),
        14 => rotate_council(program_id, &mut it, rest),
        15 => start_admin_recovery(program_id, &mut it, rest),
        16 => veto_admin_recovery(program_id, &mut it, rest),
        17 => finalize_admin_recovery(program_id, &mut it, rest),
        18 => invalidate_operator_approvals(program_id, &mut it, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn load_config(program_id: &Pubkey, account: &AccountInfo) -> Result<Config, ProgramError> {
    require(account.owner == program_id, "config owner")?;
    let value = Config::unpack(&account.try_borrow_data()?)?;
    let (key, bump) = config_pda(program_id, &value.target_state);
    require(key == *account.key && bump == value.bump, "config PDA")?;
    Ok(value)
}

// Operator authorization has its own generation. It must not change recovery
// nonces or epochs: a compromised admin must not invalidate a signed recovery.
// min_executable_id retires every existing proposal, including already Acked.
fn invalidate_operator_approvals<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "expected authorization nonce")?;
    let config_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        guardian.is_signer && (*guardian.key == config.guardian || *guardian.key == config.admin),
        "current guardian or admin required",
    )?;
    let now = Clock::get()?.slot;
    require(!config.pending_active, "guardian recovery pending")?;
    require(
        !admin_recovery_blocked(&config, now),
        "admin recovery pending",
    )?;
    require(
        number(data, 0) == config.authorization_nonce,
        "authorization nonce changed",
    )?;
    config.revoke_operator_signatures()?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub bump: u8,
    pub status: u8,
    pub config: Pubkey,
    pub id: u64,
    pub kind: u8,
    pub value: [u8; 32],
    pub eta_slot: u64,
    pub ack_expiry_slot: u64,
    pub epoch: u64,
}
impl Proposal {
    pub fn unpack(data: &[u8]) -> Result<Self, ProgramError> {
        if data.len() != PROPOSAL_LEN || data[0] != PROPOSAL_TAG {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: data[1],
            status: data[2],
            config: key(data, 3),
            id: number(data, 35),
            kind: data[43],
            value: data[44..76].try_into().unwrap(),
            eta_slot: number(data, 76),
            ack_expiry_slot: number(data, 84),
            epoch: number(data, 92),
        })
    }
    pub fn pack(&self, data: &mut [u8]) -> ProgramResult {
        if data.len() != PROPOSAL_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        data[0] = PROPOSAL_TAG;
        data[1] = self.bump;
        data[2] = self.status;
        data[3..35].copy_from_slice(self.config.as_ref());
        data[35..43].copy_from_slice(&self.id.to_le_bytes());
        data[43] = self.kind;
        data[44..76].copy_from_slice(&self.value);
        data[76..84].copy_from_slice(&self.eta_slot.to_le_bytes());
        data[84..92].copy_from_slice(&self.ack_expiry_slot.to_le_bytes());
        data[92..100].copy_from_slice(&self.epoch.to_le_bytes());
        Ok(())
    }
}
fn load_proposal(
    program_id: &Pubkey,
    account: &AccountInfo,
    config: &Pubkey,
) -> Result<Proposal, ProgramError> {
    require(account.owner == program_id, "proposal owner")?;
    let value = Proposal::unpack(&account.try_borrow_data()?)?;
    let (key, bump) = proposal_pda(program_id, config, value.id);
    require(
        key == *account.key && bump == value.bump && value.config == *config,
        "proposal PDA",
    )?;
    Ok(value)
}
fn valid_value(target_kind: u8, kind: u8, value: &[u8; 32]) -> bool {
    if target_kind == TARGET_SOLEND_MARKET {
        return kind == WITHDRAW_CAP && number(value, 0) > 0;
    }
    match kind {
        COLLATERAL | ORACLE => *value != [0; 32],
        WITHDRAW_CAP => value[8..].iter().all(|x| *x == 0) && number(value, 0) > 0,
        _ => false,
    }
}

fn init<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 113 || data.len() == 193,
        "init delays, recovery keys, target kind and optional reviewed code snapshot",
    )?;
    let payer = next_account_info(it)?;
    let admin = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let authority_ai = next_account_info(it)?;
    let state = next_account_info(it)?;
    let target = next_account_info(it)?;
    let system = next_account_info(it)?;
    let delay_slots = number(data, 0);
    let recovery = [key(data, 8), key(data, 40), key(data, 72)];
    let recovery_delay_slots = number(data, 104);
    let target_kind = data[112];
    require(
        target_kind == TARGET_DEMO || target_kind == TARGET_SOLEND_MARKET,
        "unsupported target kind",
    )?;
    let pin_accounts = if target.owner == &loader::id() {
        require(data.len() == 193, "reviewed target snapshot required")?;
        Some((next_account_info(it)?, next_account_info(it)?))
    } else {
        require(
            target_kind == TARGET_DEMO && data.len() == 113 && immutable_demo_loader(target.owner),
            "only immutable demo target may omit reviewed snapshot",
        )?;
        None
    };
    let target_pinned = pin_accounts.is_some();
    require(delay_slots >= 300, "delay must be >= 300 slots")?;
    require(
        recovery_delay_slots >= 3000 && recovery_delay_slots >= delay_slots,
        "recovery delay must be >= 3000 slots and >= delay",
    )?;
    require(payer.is_signer && admin.is_signer, "bad initialization")?;
    validate_roles(*admin.key, *guardian.key, recovery)?;
    require(
        *system.key == system_program::id() && target.executable && state.owner == target.key,
        "bad target",
    )?;
    let state_data = state.try_borrow_data()?;
    let current_admin = if target_kind == TARGET_DEMO {
        require(
            state_data.len() == 138 && state_data[0] == 0xB1,
            "demo state layout",
        )?;
        key(&state_data, 1)
    } else {
        let (risk_key, _) = risk_authority_pda(program_id, state.key);
        solend_onboarding_owner(&state_data, &risk_key)?
    };
    require(current_admin == *admin.key, "target admin mismatch")?;
    drop(state_data);
    let (config_key, bump) = config_pda(program_id, state.key);
    let (authority_key, authority_bump) = authority_pda(program_id, state.key);
    require(
        *config_ai.key == config_key && *authority_ai.key == authority_key,
        "bad PDAs",
    )?;
    create_pda(
        payer,
        config_ai,
        system,
        program_id,
        CONFIG_LEN,
        &[CONFIG_SEED, state.key.as_ref(), &[bump]],
    )?;
    if let Some((programdata, pin_ai)) = pin_accounts {
        let code_len = number(data, 185);
        let (deploy_slot, upgrade_authority, code_hash) =
            target_code_snapshot(target, programdata, code_len)?;
        require(code_hash == data[113..145], "reviewed target hash changed")?;
        require(
            upgrade_authority.to_bytes() == data[145..177],
            "reviewed target upgrade authority changed",
        )?;
        require(
            deploy_slot == number(data, 177),
            "reviewed target deploy slot changed",
        )?;
        let (pin_key, pin_bump) = target_pin_pda(program_id, config_ai.key);
        require(*pin_ai.key == pin_key, "target pin PDA")?;
        create_pda(
            payer,
            pin_ai,
            system,
            program_id,
            TARGET_PIN_LEN,
            &[TARGET_PIN_SEED, config_ai.key.as_ref(), &[pin_bump]],
        )?;
        TargetPin {
            bump: pin_bump,
            config: *config_ai.key,
            code_hash,
            code_len,
            deploy_slot,
            upgrade_authority,
        }
        .pack(&mut pin_ai.try_borrow_mut_data()?)?;
    }
    if target_kind == TARGET_SOLEND_MARKET {
        let freeze_ai = next_account_info(it)?;
        let (freeze_key, freeze_bump) = freeze_record_pda(program_id, state.key);
        require(*freeze_ai.key == freeze_key, "freeze record PDA")?;
        create_pda(
            payer,
            freeze_ai,
            system,
            program_id,
            FREEZE_RECORD_LEN,
            &[FREEZE_RECORD_SEED, state.key.as_ref(), &[freeze_bump]],
        )?;
        FreezeRecord {
            bump: freeze_bump,
            config: *config_ai.key,
            active: false,
            frozen_slot: 0,
            safe_resume_slot: 0,
            prior_cap: 0,
            window: 0,
        }
        .pack(&mut freeze_ai.try_borrow_mut_data()?)?;
    }
    let ix = if target_kind == TARGET_DEMO {
        let mut ix_data = vec![1];
        ix_data.extend_from_slice(authority_key.as_ref());
        Instruction {
            program_id: *target.key,
            accounts: vec![
                AccountMeta::new(*state.key, false),
                AccountMeta::new_readonly(*admin.key, true),
            ],
            data: ix_data,
        }
    } else {
        let state_data = state.try_borrow_data()?;
        solend_owner_instruction(
            *target.key,
            *state.key,
            *admin.key,
            authority_key,
            risk_authority_pda(program_id, state.key).0,
            &state_data,
            number(&state_data, 162),
        )?
    };
    invoke(&ix, &[state.clone(), admin.clone(), target.clone()])?;
    let state_data = state.try_borrow_data()?;
    let handed_off = if target_kind == TARGET_DEMO {
        state_data[1..33] == authority_key.to_bytes()
    } else {
        solend_market_owner(&state_data)? == authority_key
    };
    require(handed_off, "authority handoff failed")?;
    Config {
        bump,
        authority_bump,
        admin: *admin.key,
        guardian: *guardian.key,
        target_program: *target.key,
        target_state: *state.key,
        delay_slots,
        next_id: 0,
        min_executable_id: 0,
        epoch: 0,
        recovery,
        recovery_delay_slots,
        next_recovery_nonce: 0,
        pending_guardian: Pubkey::default(),
        pending_ready_slot: 0,
        pending_nonce: 0,
        pending_active: false,
        recovery_cooldown_until: 0,
        target_kind,
        target_pinned,
        admin_recovery_expires_slot: 0,
        authorization_nonce: 0,
    }
    .pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn propose<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 33, "propose kind and value")?;
    let admin = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let system = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(!config.pending_active, "guardian recovery pending")?;
    require(
        admin.is_signer && *admin.key == config.admin && *system.key == system_program::id(),
        "admin signature",
    )?;
    let kind = data[0];
    let value: [u8; 32] = data[1..33].try_into().unwrap();
    require(
        valid_value(config.target_kind, kind, &value),
        "invalid operation value",
    )?;
    let id = config.next_id;
    let (proposal_key, bump) = proposal_pda(program_id, config_ai.key, id);
    require(*proposal_ai.key == proposal_key, "proposal PDA")?;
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
        status: PENDING,
        config: *config_ai.key,
        id,
        kind,
        value,
        eta_slot,
        ack_expiry_slot: 0,
        epoch: config.epoch,
    }
    .pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.next_id = id.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!("gf-config-guard: proposed id={} kind={}", id, kind);
    Ok(())
}

fn ack<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 49, "Ack id kind value deadline")?;
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(!config.pending_active, "guardian recovery pending")?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "guardian signature",
    )?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(
        proposal.status == PENDING && proposal.epoch == config.epoch,
        "stale proposal",
    )?;
    if proposal.kind == RETURN_AUTHORITY {
        require(
            !config.pending_active,
            "recovery pending; return is blocked",
        )?;
    }
    require(
        proposal.id == number(data, 0) && proposal.kind == data[8] && proposal.value == data[9..41],
        "Ack mismatch",
    )?;
    require(
        proposal.id >= config.min_executable_id,
        "newer proposal approved",
    )?;
    let now = Clock::get()?.slot;
    let deadline = number(data, 41);
    require(deadline >= now.max(proposal.eta_slot), "Ack expired")?;
    proposal.ack_expiry_slot = now
        .max(proposal.eta_slot)
        .checked_add(config.delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?
        .min(deadline);
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.min_executable_id = proposal.id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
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
        "guardian signature",
    )?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(proposal.status == PENDING, "not pending")?;
    proposal.status = CANCELLED;
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn execute<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let state = next_account_info(it)?;
    let target = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(!config.pending_active, "guardian recovery pending")?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    if config.target_pinned {
        require(
            target.owner == &loader::id(),
            "pinned target loader changed",
        )?;
        let programdata = next_account_info(it)?;
        let pin_ai = next_account_info(it)?;
        let pin = load_target_pin(program_id, config_ai.key, pin_ai)?;
        let (_, authority, code_hash) = target_code_snapshot(target, programdata, pin.code_len)?;
        require(
            pin.upgrade_authority == authority && pin.code_hash == code_hash,
            "target code changed since guardian review; repin required",
        )?;
    } else {
        require(
            config.target_kind == TARGET_DEMO && immutable_demo_loader(target.owner),
            "unpinned target loader changed",
        )?;
    }
    let (authority_key, bump) = authority_pda(program_id, &config.target_state);
    require(
        *authority.key == authority_key && bump == config.authority_bump,
        "authority PDA",
    )?;
    require(
        *state.key == config.target_state
            && state.owner == target.key
            && state.is_writable
            && *target.key == config.target_program
            && target.executable,
        "target mismatch",
    )?;
    let now = Clock::get()?.slot;
    require(
        proposal.status == PENDING
            && proposal.epoch == config.epoch
            && proposal.id >= config.min_executable_id,
        "stale proposal",
    )?;
    require(
        proposal.ack_expiry_slot > 0 && now >= proposal.eta_slot && now <= proposal.ack_expiry_slot,
        "delay or Ack window",
    )?;
    require(
        valid_value(config.target_kind, proposal.kind, &proposal.value),
        "invalid operation",
    )?;
    let state_data = state.try_borrow_data()?;
    let mut solend_prior_cap = 0;
    let mut restored_freeze_ai: Option<&AccountInfo> = None;
    let ix = if config.target_kind == TARGET_DEMO {
        require(
            state_data.len() == 138
                && state_data[0] == 0xB1
                && state_data[1..33] == authority_key.to_bytes(),
            "target authority changed",
        )?;
        let mut ix_data = vec![proposal.kind + 1];
        if proposal.kind == WITHDRAW_CAP {
            ix_data.extend_from_slice(&proposal.value[..8]);
        } else {
            ix_data.extend_from_slice(&proposal.value);
        }
        Instruction {
            program_id: config.target_program,
            accounts: vec![
                AccountMeta::new(config.target_state, false),
                AccountMeta::new_readonly(authority_key, true),
            ],
            data: ix_data,
        }
    } else {
        require(
            solend_market_owner(&state_data)? == authority_key,
            "market owner changed",
        )?;
        solend_prior_cap = number(&state_data, 162);
        require(
            proposal.value[8..32] == solend_admin_snapshot(&state_data, solend_prior_cap)?,
            "Solend cap, window or authority changed since approval",
        )?;
        let proposed_cap = number(&proposal.value, 0);
        if solend_prior_cap == 0 {
            let freeze_ai = next_account_info(it)?;
            let record =
                load_freeze_record(program_id, config_ai.key, &config.target_state, freeze_ai)?;
            require(
                record.active
                    && record.window == number(&state_data, 170)
                    && record.prior_cap >= proposed_cap
                    && now >= record.safe_resume_slot,
                "Solend freeze recovery is not safe yet",
            )?;
            restored_freeze_ai = Some(freeze_ai);
        } else {
            require(
                solend_limiter_reset_safe(&state_data, now, proposed_cap)?,
                "Solend limiter has recent outflow; wait before resetting it",
            )?;
        }
        solend_owner_instruction(
            config.target_program,
            config.target_state,
            authority_key,
            authority_key,
            risk_authority_pda(program_id, &config.target_state).0,
            &state_data,
            number(&proposal.value, 0),
        )?
    };
    drop(state_data);
    let bump_seed = [bump];
    invoke_signed(
        &ix,
        &[state.clone(), authority.clone(), target.clone()],
        &[&[AUTHORITY_SEED, state.key.as_ref(), &bump_seed]],
    )?;
    let result = state.try_borrow_data()?;
    let applied = if config.target_kind == TARGET_SOLEND_MARKET {
        solend_market_owner(&result)? == authority_key
            && result[162..170] == proposal.value[..8]
            && proposal.value[8..32] == solend_admin_snapshot(&result, solend_prior_cap)?
    } else {
        require(
            result.len() == 138 && result[1..33] == authority_key.to_bytes(),
            "target admin changed",
        )?;
        match proposal.kind {
            COLLATERAL => result[33] == 1 && result[34..66] == proposal.value,
            ORACLE => result[66..98] == proposal.value,
            WITHDRAW_CAP => result[98..106] == proposal.value[..8],
            _ => false,
        }
    };
    require(applied, "target did not apply exact value")?;
    drop(result);
    if let Some(freeze_ai) = restored_freeze_ai {
        let mut record =
            load_freeze_record(program_id, config_ai.key, &config.target_state, freeze_ai)?;
        record.active = false;
        record.pack(&mut freeze_ai.try_borrow_mut_data()?)?;
    }
    proposal.status = EXECUTED;
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn repin_target<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    expected_hash: &[u8],
) -> ProgramResult {
    require(
        expected_hash.len() == 80,
        "expected target hash, upgrade authority, deploy slot and ELF length",
    )?;
    let admin = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let target = next_account_info(it)?;
    let programdata = next_account_info(it)?;
    let pin_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(
        config.target_pinned
            && (config.target_kind == TARGET_DEMO || config.target_kind == TARGET_SOLEND_MARKET)
            && admin.is_signer
            && *admin.key == config.admin
            && guardian.is_signer
            && *guardian.key == config.guardian
            && *target.key == config.target_program,
        "target repin requires admin and guardian",
    )?;
    let mut pin = load_target_pin(program_id, config_ai.key, pin_ai)?;
    let code_len = number(expected_hash, 72);
    let (deploy_slot, authority, code_hash) = target_code_snapshot(target, programdata, code_len)?;
    require(
        code_hash == expected_hash[..32],
        "reviewed target hash mismatch",
    )?;
    require(
        authority.to_bytes() == expected_hash[32..64],
        "reviewed target upgrade authority mismatch",
    )?;
    require(
        deploy_slot == number(expected_hash, 64),
        "reviewed target deploy slot mismatch",
    )?;
    pin.code_hash = code_hash;
    pin.code_len = code_len;
    pin.deploy_slot = deploy_slot;
    pin.upgrade_authority = authority;
    pin.pack(&mut pin_ai.try_borrow_mut_data()?)?;
    // An Ack made for the old target ABI must never survive a code repin.
    config.revoke_operator_signatures()?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.next_recovery_nonce = config
        .next_recovery_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-config-guard: target code repinned at slot {}",
        deploy_slot
    );
    Ok(())
}

#[cfg(test)]
mod target_pin_tests {
    use super::*;

    #[test]
    fn target_pin_roundtrip_and_pda_are_exact() {
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let (address, bump) = target_pin_pda(&program, &config);
        assert_ne!(address, Pubkey::default());
        let pin = TargetPin {
            bump,
            config,
            code_hash: [7; 32],
            code_len: 4,
            deploy_slot: 42,
            upgrade_authority: Pubkey::new_unique(),
        };
        let mut bytes = vec![0; TARGET_PIN_LEN];
        pin.pack(&mut bytes).unwrap();
        assert_eq!(TargetPin::unpack(&bytes).unwrap(), pin);
        bytes[0] = 0;
        assert!(TargetPin::unpack(&bytes).is_err());
    }

    #[test]
    fn target_snapshot_detects_code_and_authority_changes() {
        let target_key = Pubkey::new_unique();
        let programdata_key = Pubkey::new_unique();
        let loader_id = loader::id();
        let mut target_lamports = 1;
        let mut programdata_lamports = 1;
        let mut target_data = vec![0; 36];
        target_data[0] = 2;
        target_data[4..36].copy_from_slice(programdata_key.as_ref());
        let mut programdata_data = vec![0; 53];
        programdata_data[0] = 3;
        programdata_data[4..12].copy_from_slice(&42u64.to_le_bytes());
        programdata_data[12] = 1;
        let authority = Pubkey::new_unique();
        programdata_data[13..45].copy_from_slice(authority.as_ref());
        programdata_data[45..49].copy_from_slice(b"code");
        let target = AccountInfo::new(
            &target_key,
            false,
            false,
            &mut target_lamports,
            &mut target_data,
            &loader_id,
            true,
            0,
        );
        let programdata = AccountInfo::new(
            &programdata_key,
            false,
            false,
            &mut programdata_lamports,
            &mut programdata_data,
            &loader_id,
            false,
            0,
        );
        let first = target_code_snapshot(&target, &programdata, 4).unwrap();
        assert_eq!(first.0, 42);
        assert_eq!(first.1, authority);
        // An unprivileged loader-v3 ExtendProgram changes allocation and the
        // ProgramData slot, but cannot rewrite the reviewed ELF prefix.
        programdata.try_borrow_mut_data().unwrap()[4..12].copy_from_slice(&43u64.to_le_bytes());
        let extended = target_code_snapshot(&target, &programdata, 4).unwrap();
        assert_eq!(extended.0, 43);
        assert_eq!(extended.2, first.2);
        programdata.try_borrow_mut_data().unwrap()[45] ^= 1;
        assert_ne!(
            target_code_snapshot(&target, &programdata, 4).unwrap().2,
            first.2
        );
        programdata.try_borrow_mut_data().unwrap()[12] = 0;
        assert_eq!(
            target_code_snapshot(&target, &programdata, 4).unwrap().1,
            Pubkey::default()
        );
        programdata.try_borrow_mut_data().unwrap()[12] = 2;
        assert!(target_code_snapshot(&target, &programdata, 4).is_err());
    }
}

fn rotate_guardian<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 32, "guardian key")?;
    let admin = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let new_guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(
        admin.is_signer
            && *admin.key == config.admin
            && guardian.is_signer
            && *guardian.key == config.guardian
            && new_guardian.is_signer
            && new_guardian.key.as_ref() == data,
        "guardian rotation signatures",
    )?;
    validate_roles(config.admin, *new_guardian.key, config.recovery)?;
    config.guardian = *new_guardian.key;
    config.pending_active = false;
    config.revoke_operator_signatures()?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.next_recovery_nonce = config
        .next_recovery_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn rotate_admin<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 48, "new admin, epoch and deadline required")?;
    let config_ai = next_account_info(it)?;
    let outgoing = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let incoming = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(!config.pending_active, "guardian recovery pending")?;
    require(
        outgoing.is_signer
            && *outgoing.key == config.admin
            && guardian.is_signer
            && *guardian.key == config.guardian
            && incoming.is_signer
            && incoming.key.as_ref() == &data[0..32],
        "planned admin rotation signatures",
    )?;
    require(number(data, 32) == config.epoch, "config epoch changed")?;
    let now = Clock::get()?.slot;
    require(
        now <= number(data, 40)
            && number(data, 40)
                <= now
                    .checked_add(config.recovery_delay_slots)
                    .ok_or(ProgramError::ArithmeticOverflow)?,
        "admin rotation signature expired or deadline too distant",
    )?;
    require(*incoming.key != config.admin, "admin unchanged")?;
    validate_roles(*incoming.key, config.guardian, config.recovery)?;
    config.admin = *incoming.key;
    config.revoke_operator_signatures()?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.next_recovery_nonce = config
        .next_recovery_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn rotate_council<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 112,
        "new council, epoch and deadline required",
    )?;
    let config_ai = next_account_info(it)?;
    let admin = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(!config.pending_active, "guardian recovery pending")?;
    require(
        admin.is_signer
            && *admin.key == config.admin
            && guardian.is_signer
            && *guardian.key == config.guardian,
        "admin and guardian must rotate council",
    )?;
    require(number(data, 96) == config.epoch, "config epoch changed")?;
    let now = Clock::get()?.slot;
    require(
        now <= number(data, 104)
            && number(data, 104)
                <= now
                    .checked_add(config.recovery_delay_slots)
                    .ok_or(ProgramError::ArithmeticOverflow)?,
        "council rotation signature expired or deadline too distant",
    )?;
    let replacement = [key(data, 0), key(data, 32), key(data, 64)];
    validate_roles(config.admin, config.guardian, replacement)?;
    require(replacement != config.recovery, "council unchanged")?;
    for (old, new) in config.recovery.iter().zip(replacement.iter()) {
        if old != new {
            require(
                it.as_slice()
                    .iter()
                    .any(|account| account.is_signer && account.key == new),
                "each incoming council key must accept by signing",
            )?;
        }
    }
    config.recovery = replacement;
    config.revoke_operator_signatures()?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.next_recovery_nonce = config
        .next_recovery_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn load_admin_recovery(
    program_id: &Pubkey,
    config: &Pubkey,
    plan_ai: &AccountInfo,
) -> Result<AdminRecovery, ProgramError> {
    require(plan_ai.owner == program_id, "admin recovery owner mismatch")?;
    let plan = AdminRecovery::unpack(&plan_ai.try_borrow_data()?)?;
    let (key, bump) = admin_recovery_pda(program_id, config);
    require(
        *plan_ai.key == key && plan.bump == bump && plan.config == *config,
        "admin recovery PDA mismatch",
    )?;
    Ok(plan)
}

// The outgoing administrator is deliberately not a vetoer. An adversary who
// stole that key must not be able to keep the protocol permanently unmanageable.
fn start_admin_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(
        data.len() == 56,
        "admin recovery expects replacement, nonce, deadline, epoch",
    )?;
    let config_ai = next_account_info(it)?;
    let plan_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let council_a = next_account_info(it)?;
    let council_b = next_account_info(it)?;
    let incoming = next_account_info(it)?;
    let system = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let replacement = key(data, 0);
    let nonce = number(data, 32);
    let deadline = number(data, 40);
    let expected_epoch = number(data, 48);
    let now = Clock::get()?.slot;
    require(!config.pending_active, "guardian recovery pending")?;
    require(now >= config.recovery_cooldown_until, "recovery cooldown")?;
    require(
        guardian.is_signer
            && guardian.is_writable
            && *guardian.key == config.guardian
            && council_a.is_signer
            && council_b.is_signer
            && council_a.key != council_b.key
            && config.recovery.contains(council_a.key)
            && config.recovery.contains(council_b.key)
            && incoming.is_signer
            && *incoming.key == replacement,
        "guardian, two current council members and incoming admin must sign",
    )?;
    require(*system.key == system_program::id(), "bad system program")?;
    require(replacement != config.admin, "admin unchanged")?;
    validate_roles(replacement, config.guardian, config.recovery)?;
    require(expected_epoch == config.epoch, "config epoch changed")?;
    require(
        nonce == config.next_recovery_nonce,
        "wrong admin recovery nonce",
    )?;
    require(
        now <= deadline
            && deadline
                <= now
                    .checked_add(config.recovery_delay_slots)
                    .ok_or(ProgramError::ArithmeticOverflow)?,
        "admin recovery signature expired or deadline too distant",
    )?;
    let (plan_key, bump) = admin_recovery_pda(program_id, config_ai.key);
    require(*plan_ai.key == plan_key, "admin recovery PDA mismatch")?;
    if plan_ai.owner == program_id {
        let old = load_admin_recovery(program_id, config_ai.key, plan_ai)?;
        require(
            old.status != PENDING
                || old.epoch != config.epoch
                || now
                    > old
                        .ready_slot
                        .checked_add(config.recovery_delay_slots)
                        .ok_or(ProgramError::ArithmeticOverflow)?,
            "admin recovery request still active",
        )?;
    } else {
        create_pda(
            guardian,
            plan_ai,
            system,
            program_id,
            ADMIN_RECOVERY_LEN,
            &[ADMIN_RECOVERY_SEED, config_ai.key.as_ref(), &[bump]],
        )?;
    }
    let ready_slot = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.admin_recovery_expires_slot = ready_slot
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    // Starting recovery is a safety event, not merely a timer: revoke every
    // previously acknowledged proposal before the lost admin can execute it.
    config.revoke_operator_signatures()?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    AdminRecovery {
        bump,
        status: PENDING,
        config: *config_ai.key,
        replacement,
        nonce,
        ready_slot,
        epoch: config.epoch,
    }
    .pack(&mut plan_ai.try_borrow_mut_data()?)?;
    config.next_recovery_nonce = nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-config-guard: admin recovery started nonce={} ready={}",
        nonce,
        ready_slot
    );
    Ok(())
}

fn veto_admin_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "admin recovery veto expects nonce")?;
    let config_ai = next_account_info(it)?;
    let plan_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let mut plan = load_admin_recovery(program_id, config_ai.key, plan_ai)?;
    require(
        plan.status == PENDING && plan.nonce == number(data, 0),
        "admin recovery not pending",
    )?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "current guardian must veto",
    )?;
    let now = Clock::get()?.slot;
    require(now < plan.ready_slot, "admin recovery veto window ended")?;
    plan.status = CANCELLED;
    plan.pack(&mut plan_ai.try_borrow_mut_data()?)?;
    config.admin_recovery_expires_slot = 0;
    config.recovery_cooldown_until = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn finalize_admin_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "admin recovery finalize expects nonce")?;
    let config_ai = next_account_info(it)?;
    let plan_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let mut plan = load_admin_recovery(program_id, config_ai.key, plan_ai)?;
    require(
        plan.status == PENDING
            && plan.nonce == number(data, 0)
            && plan.epoch == config.epoch
            && !config.pending_active,
        "admin recovery stale or not pending",
    )?;
    let now = Clock::get()?.slot;
    require(now >= plan.ready_slot, "admin recovery delay not elapsed")?;
    require(
        now <= plan
            .ready_slot
            .checked_add(config.recovery_delay_slots)
            .ok_or(ProgramError::ArithmeticOverflow)?,
        "admin recovery execution window expired",
    )?;
    validate_roles(plan.replacement, config.guardian, config.recovery)?;
    config.admin = plan.replacement;
    config.revoke_operator_signatures()?;
    config.next_recovery_nonce = config
        .next_recovery_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.admin_recovery_expires_slot = 0;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    plan.status = EXECUTED;
    plan.pack(&mut plan_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-config-guard: admin recovery finalized nonce={}",
        plan.nonce
    );
    Ok(())
}

fn start_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 48, "recovery guardian nonce deadline")?;
    let config_ai = next_account_info(it)?;
    let council_a = next_account_info(it)?;
    let council_b = next_account_info(it)?;
    let new_guardian = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    let candidate = key(data, 0);
    let nonce = number(data, 32);
    let deadline = number(data, 40);
    let now = Clock::get()?.slot;
    validate_roles(config.admin, candidate, config.recovery)?;
    require(candidate != config.guardian, "guardian unchanged")?;
    require(
        council_a.is_signer
            && council_b.is_signer
            && council_a.key != council_b.key
            && config.recovery.contains(council_a.key)
            && config.recovery.contains(council_b.key)
            && new_guardian.is_signer
            && *new_guardian.key == candidate,
        "recovery signatures",
    )?;
    require(!config.pending_active, "recovery already pending")?;
    require(now >= config.recovery_cooldown_until, "recovery cooldown")?;
    require(
        deadline >= now
            && deadline
                <= now
                    .checked_add(config.recovery_delay_slots)
                    .ok_or(ProgramError::ArithmeticOverflow)?,
        "recovery deadline",
    )?;
    require(nonce == config.next_recovery_nonce, "recovery nonce")?;
    config.pending_active = true;
    config.revoke_operator_signatures()?;
    config.min_executable_id = config.next_id;
    config.pending_guardian = candidate;
    config.pending_nonce = nonce;
    config.pending_ready_slot = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.next_recovery_nonce = nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn veto_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "recovery nonce")?;
    let config_ai = next_account_info(it)?;
    let guardian = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    let now = Clock::get()?.slot;
    require(
        config.pending_active && config.pending_nonce == number(data, 0),
        "matching recovery required",
    )?;
    require(
        guardian.is_signer && *guardian.key == config.guardian,
        "guardian veto signature",
    )?;
    require(now < config.pending_ready_slot, "veto window ended")?;
    config.pending_active = false;
    config.recovery_cooldown_until = now
        .checked_add(config.recovery_delay_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

fn finalize_recovery<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 8, "recovery nonce")?;
    let config_ai = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        config.pending_active && config.pending_nonce == number(data, 0),
        "matching recovery required",
    )?;
    require(
        Clock::get()?.slot >= config.pending_ready_slot,
        "recovery delay",
    )?;
    config.guardian = config.pending_guardian;
    config.pending_active = false;
    config.revoke_operator_signatures()?;
    config.next_recovery_nonce = config
        .next_recovery_nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.epoch = config
        .epoch
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    config.min_executable_id = config.next_id;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    Ok(())
}

// Only the guarded PDA can sign as Save's risk authority. The guardian cannot
// choose a new window or invoke arbitrary reserve-risk instructions directly.
fn emergency_freeze<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let guardian = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let risk = next_account_info(it)?;
    let state = next_account_info(it)?;
    let target = next_account_info(it)?;
    let programdata = next_account_info(it)?;
    let pin_ai = next_account_info(it)?;
    let freeze_ai = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    require(
        config.target_kind == TARGET_SOLEND_MARKET
            && guardian.is_signer
            && *guardian.key == config.guardian,
        "Solend emergency freeze requires current guardian",
    )?;
    require(config.target_pinned, "Solend target must be pinned")?;
    let (authority_key, _) = authority_pda(program_id, &config.target_state);
    let (risk_key, risk_bump) = risk_authority_pda(program_id, &config.target_state);
    require(*risk.key == risk_key, "Solend risk authority PDA")?;
    require(
        *state.key == config.target_state
            && state.owner == target.key
            && state.is_writable
            && *target.key == config.target_program
            && target.executable,
        "Solend target mismatch",
    )?;
    let pin = load_target_pin(program_id, config_ai.key, pin_ai)?;
    let (_, upgrade_authority, code_hash) =
        target_code_snapshot(target, programdata, pin.code_len)?;
    require(
        pin.upgrade_authority == upgrade_authority && pin.code_hash == code_hash,
        "target code changed since guardian review; repin required",
    )?;
    let before = state.try_borrow_data()?.to_vec();
    require(
        solend_market_owner(&before)? == authority_key && key(&before, 250) == risk_key,
        "Solend owner or risk authority changed",
    )?;
    let window = number(&before, 170);
    require(
        window > 0 && window <= MAX_SOLEND_WINDOW_SLOTS && number(&before, 162) > 0,
        "Solend already frozen or window exceeds recovery bound",
    )?;
    let now = Clock::get()?.slot;
    let safe_resume_slot = solend_safe_resume_slot(&before, now)?;
    let mut record = load_freeze_record(program_id, config_ai.key, state.key, freeze_ai)?;
    require(!record.active, "Solend freeze record is already active")?;
    let ix = solend_owner_instruction(
        config.target_program,
        config.target_state,
        risk_key,
        authority_key,
        risk_key,
        &before,
        0,
    )?;
    let bump_seed = [risk_bump];
    invoke_signed(
        &ix,
        &[state.clone(), risk.clone(), target.clone()],
        &[&[RISK_AUTHORITY_SEED, state.key.as_ref(), &bump_seed]],
    )?;
    let after = state.try_borrow_data()?;
    require(
        after.len() == before.len()
            && after[0..162] == before[0..162]
            && number(&after, 162) == 0
            && number(&after, 170) == window
            && after[178..194].iter().all(|byte| *byte == 0)
            && after[202..218].iter().all(|byte| *byte == 0)
            && after[218..290] == before[218..290],
        "Solend emergency freeze changed unexpected market state",
    )?;
    record.active = true;
    record.frozen_slot = now;
    record.safe_resume_slot = safe_resume_slot;
    record.prior_cap = number(&before, 162);
    record.window = window;
    record.pack(&mut freeze_ai.try_borrow_mut_data()?)?;
    Ok(())
}

// Exit uses the existing proposal/Ack/veto format but a separate instruction tag.
// The normal Execute path rejects RETURN_AUTHORITY via valid_value().
fn return_propose<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
    data: &[u8],
) -> ProgramResult {
    require(data.len() == 32, "return requires recipient pubkey")?;
    let recipient = key(data, 0);
    let admin = next_account_info(it)?;
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let system = next_account_info(it)?;
    let state = next_account_info(it)?;
    let target = next_account_info(it)?;
    let mut config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(
        !config.pending_active,
        "recovery pending; return is blocked",
    )?;
    let authority = authority_pda(program_id, &config.target_state).0;
    require(
        recipient != Pubkey::default()
            && recipient != authority
            && recipient != *config_ai.key
            && recipient != risk_authority_pda(program_id, &config.target_state).0,
        "unsafe return recipient",
    )?;
    require(
        admin.is_signer && *admin.key == config.admin && *system.key == system_program::id(),
        "admin signature",
    )?;
    require(
        *state.key == config.target_state
            && state.owner == target.key
            && *target.key == config.target_program
            && target.executable,
        "return target mismatch",
    )?;
    let state_data = state.try_borrow_data()?;
    if config.target_kind == TARGET_DEMO {
        require(
            state_data.len() == 138 && state_data[0] == 0xB1 && key(&state_data, 1) == authority,
            "demo authority not held by guard",
        )?;
    } else {
        require(
            solend_market_owner(&state_data)? == authority
                && key(&state_data, 250) == risk_authority_pda(program_id, state.key).0,
            "Solend authorities not held by guard",
        )?;
    }
    drop(state_data);
    let id = config.next_id;
    let (proposal_key, bump) = proposal_pda(program_id, config_ai.key, id);
    require(*proposal_ai.key == proposal_key, "return proposal PDA")?;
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
        status: PENDING,
        config: *config_ai.key,
        id,
        kind: RETURN_AUTHORITY,
        value: recipient.to_bytes(),
        eta_slot,
        ack_expiry_slot: 0,
        epoch: config.epoch,
    }
    .pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config.next_id = id.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    config.pack(&mut config_ai.try_borrow_mut_data()?)?;
    msg!(
        "gf-config-guard: return proposed id={} recipient={}",
        id,
        recipient
    );
    Ok(())
}

fn return_execute<'a, 'b>(
    program_id: &Pubkey,
    it: &mut std::slice::Iter<'b, AccountInfo<'a>>,
) -> ProgramResult {
    let config_ai = next_account_info(it)?;
    let proposal_ai = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let state = next_account_info(it)?;
    let target = next_account_info(it)?;
    let recipient_ai = next_account_info(it)?;
    let config = load_config(program_id, config_ai)?;
    require(
        !admin_recovery_blocked(&config, Clock::get()?.slot),
        "admin recovery pending",
    )?;
    require(
        !config.pending_active,
        "recovery pending; return is blocked",
    )?;
    let mut proposal = load_proposal(program_id, proposal_ai, config_ai.key)?;
    require(
        proposal.kind == RETURN_AUTHORITY
            && proposal.status == PENDING
            && proposal.epoch == config.epoch
            && proposal.id >= config.min_executable_id,
        "stale return proposal",
    )?;
    let recipient = Pubkey::new_from_array(proposal.value);
    require(*recipient_ai.key == recipient, "return recipient mismatch")?;
    require(
        recipient_ai.is_signer,
        "return recipient must accept authority",
    )?;
    let now = Clock::get()?.slot;
    require(
        proposal.ack_expiry_slot != 0
            && now >= proposal.eta_slot
            && now <= proposal.ack_expiry_slot,
        "return delay or Ack window",
    )?;
    let (authority_key, bump) = authority_pda(program_id, &config.target_state);
    require(
        *authority.key == authority_key && bump == config.authority_bump,
        "return authority PDA",
    )?;
    require(
        *state.key == config.target_state
            && state.owner == target.key
            && state.is_writable
            && *target.key == config.target_program
            && target.executable,
        "return target mismatch",
    )?;
    if config.target_pinned {
        require(
            target.owner == &loader::id(),
            "pinned target loader changed",
        )?;
        let programdata = next_account_info(it)?;
        let pin_ai = next_account_info(it)?;
        let pin = load_target_pin(program_id, config_ai.key, pin_ai)?;
        let (_, upgrade_authority, code_hash) =
            target_code_snapshot(target, programdata, pin.code_len)?;
        require(
            pin.upgrade_authority == upgrade_authority && pin.code_hash == code_hash,
            "target code changed since guardian review; repin required",
        )?;
    } else {
        require(
            config.target_kind == TARGET_DEMO && immutable_demo_loader(target.owner),
            "unpinned target loader changed",
        )?;
    }
    let before = state.try_borrow_data()?.to_vec();
    let ix = if config.target_kind == TARGET_DEMO {
        require(
            before.len() == 138 && before[0] == 0xB1 && before[1..33] == authority_key.to_bytes(),
            "target authority changed",
        )?;
        let mut data = vec![1];
        data.extend_from_slice(recipient.as_ref());
        Instruction {
            program_id: config.target_program,
            accounts: vec![
                AccountMeta::new(config.target_state, false),
                AccountMeta::new_readonly(authority_key, true),
            ],
            data,
        }
    } else {
        let risk_key = risk_authority_pda(program_id, &config.target_state).0;
        require(
            solend_market_owner(&before)? == authority_key && key(&before, 250) == risk_key,
            "Solend owner or risk authority changed",
        )?;
        require(
            number(&before, 162) > 0,
            "cannot return frozen Solend market",
        )?;
        let freeze_ai = next_account_info(it)?;
        let record = load_freeze_record(program_id, config_ai.key, state.key, freeze_ai)?;
        require(
            !record.active,
            "cannot return while emergency freeze active",
        )?;
        solend_owner_instruction(
            config.target_program,
            config.target_state,
            authority_key,
            recipient,
            recipient,
            &before,
            number(&before, 162),
        )?
    };
    invoke_signed(
        &ix,
        &[state.clone(), authority.clone(), target.clone()],
        &[&[AUTHORITY_SEED, state.key.as_ref(), &[bump]]],
    )?;
    let after = state.try_borrow_data()?;
    if config.target_kind == TARGET_DEMO {
        require(
            after.len() == before.len()
                && after[1..33] == recipient.to_bytes()
                && after[33..] == before[33..],
            "demo authority return did not preserve state",
        )?;
    } else {
        require(
            solend_market_owner(&after)? == recipient
                && key(&after, 250) == recipient
                && after[34..250] == before[34..250]
                && after[282..] == before[282..],
            "Solend authority return changed unexpected market state",
        )?;
    }
    drop(after);
    proposal.status = EXECUTED;
    proposal.pack(&mut proposal_ai.try_borrow_mut_data()?)?;
    config_ai.try_borrow_mut_data()?[0] = RELEASED_CONFIG_TAG;
    msg!("gf-config-guard: authority returned to {}", recipient);
    Ok(())
}

#[cfg(test)]
mod solend_snapshot_tests {
    use super::{
        number, solend_admin_snapshot, solend_limiter_reset_safe, solend_onboarding_owner,
        solend_safe_resume_slot, FreezeRecord, FREEZE_RECORD_LEN,
    };
    use solana_program::pubkey::Pubkey;

    #[test]
    fn onboarding_requires_guarded_risk_pda_and_bounded_window() {
        let mut market = vec![0u8; 290];
        market[0] = 1;
        let admin = Pubkey::new_unique();
        let risk_pda = Pubkey::new_unique();
        market[2..34].copy_from_slice(admin.as_ref());
        market[162..170].copy_from_slice(&10u64.to_le_bytes());
        market[170..178].copy_from_slice(&100u64.to_le_bytes());
        market[250..282].copy_from_slice(admin.as_ref());
        assert!(solend_onboarding_owner(&market, &risk_pda).is_err());
        market[250..282].copy_from_slice(risk_pda.as_ref());
        assert_eq!(solend_onboarding_owner(&market, &risk_pda).unwrap(), admin);
        market[170..178].copy_from_slice(&601u64.to_le_bytes());
        assert!(solend_onboarding_owner(&market, &risk_pda).is_err());
    }

    #[test]
    fn approval_binds_prior_cap_window_and_privileged_authorities() {
        let mut market = vec![0u8; 290];
        market[0] = 1;
        let baseline = solend_admin_snapshot(&market, 0).unwrap();
        market[162] = 42;
        assert_ne!(solend_admin_snapshot(&market, 42).unwrap(), baseline);
        assert_eq!(solend_admin_snapshot(&market, 0).unwrap(), baseline);
        for offset in [170, 218, 250] {
            market[offset] ^= 1;
            assert_ne!(solend_admin_snapshot(&market, 0).unwrap(), baseline);
            market[offset] ^= 1;
        }
    }

    #[test]
    fn cap_reset_waits_until_stored_outflow_is_outside_both_windows() {
        let mut market = vec![0u8; 290];
        market[0] = 1;
        market[162..170].copy_from_slice(&100u64.to_le_bytes());
        market[170..178].copy_from_slice(&100u64.to_le_bytes());
        market[194..202].copy_from_slice(&100u64.to_le_bytes());
        assert!(solend_limiter_reset_safe(&market, 150, 80).unwrap());
        market[178] = 1; // previous window Decimal
        market[202] = 1; // current window Decimal
        assert!(!solend_limiter_reset_safe(&market, 299, 80).unwrap());
        assert!(solend_limiter_reset_safe(&market, 300, 80).unwrap());
        assert!(solend_limiter_reset_safe(&market, 150, 0).is_err());
        market[162..170].copy_from_slice(&0u64.to_le_bytes());
        market[178] = 0;
        market[202] = 0;
        assert!(!solend_limiter_reset_safe(&market, 299, 80).unwrap());
        assert!(solend_limiter_reset_safe(&market, 300, 80).unwrap());
        market[170..178].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(!solend_limiter_reset_safe(&market, u64::MAX, 80).unwrap());
    }

    #[test]
    fn emergency_freeze_preserves_precise_safe_resume_deadline() {
        let mut market = vec![0u8; 290];
        market[0] = 1;
        market[170..178].copy_from_slice(&100u64.to_le_bytes());
        market[194..202].copy_from_slice(&100u64.to_le_bytes());
        assert_eq!(solend_safe_resume_slot(&market, 150).unwrap(), 150);
        market[178] = 1;
        assert_eq!(solend_safe_resume_slot(&market, 150).unwrap(), 200);
        market[202] = 1;
        assert_eq!(solend_safe_resume_slot(&market, 150).unwrap(), 300);
        assert_eq!(solend_safe_resume_slot(&market, 301).unwrap(), 301);
    }

    #[test]
    fn freeze_record_roundtrip() {
        let record = FreezeRecord {
            bump: 9,
            config: Pubkey::new_unique(),
            active: true,
            frozen_slot: 120,
            safe_resume_slot: 300,
            prior_cap: 50,
            window: 100,
        };
        let mut bytes = vec![0; FREEZE_RECORD_LEN];
        record.pack(&mut bytes).unwrap();
        assert_eq!(FreezeRecord::unpack(&bytes).unwrap(), record);
        bytes[34] = 2;
        assert!(FreezeRecord::unpack(&bytes).is_err());
    }

    #[test]
    fn zero_window_never_qualifies_as_a_freeze_or_noop() {
        let mut market = vec![0u8; 290];
        market[0] = 1;
        market[162..170].copy_from_slice(&100u64.to_le_bytes());
        // Save's zero-duration window disables the limiter regardless of cap.
        assert!(solend_limiter_reset_safe(&market, 200, 0).is_err());
        assert!(solend_limiter_reset_safe(&market, 200, 100).is_err());
    }

    #[test]
    fn save_source_real_borrow_populates_the_checked_limiter_bytes() {
        // Captured from Save/Solend d04ce00's native test_outflow_reserve
        // immediately after a successful 1 SOL borrow. The upstream test also
        // verifies that a second borrow in the same window is rate-limited.
        let source = include_str!("../fixtures/solend/market-after-outflow.hex").trim();
        let market: Vec<u8> = source
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(market.len(), 290);
        assert_eq!(number(&market, 170), 10);
        assert!(
            market[178..194].iter().any(|byte| *byte != 0)
                || market[202..218].iter().any(|byte| *byte != 0)
        );
        let start = number(&market, 194);
        assert!(!solend_limiter_reset_safe(&market, start + 1, 20).unwrap());
        assert!(solend_limiter_reset_safe(&market, start + 20, 20).unwrap());
    }
}
