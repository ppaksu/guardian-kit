//! Read-only discovery and guarded onboarding for loader-v3 programs.
//! Squads v4 proposals are staged, never auto-approved or auto-executed.
use super::{gf_config, gfctl, key_path, Context};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    account::Account,
    bpf_loader_upgradeable as loader,
    commitment_config::CommitmentConfig,
    instruction::{AccountMeta, Instruction},
    message::Message,
    pubkey::Pubkey,
    signature::{read_keypair_file, Signer},
    system_program,
    transaction::Transaction,
};
use std::{path::Path, str::FromStr};

// Squads v4 canonical program and PDA seeds (Squads-Protocol/v4, state/seeds.rs).
const SQUADS_V4: &str = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf";
const GUARD_RETURN_LEN: usize = 107;
const GUARD_PROPOSAL_LEN: usize = 211;
fn squads_program() -> Pubkey {
    Pubkey::from_str(SQUADS_V4).unwrap()
}

#[derive(Clone)]
struct SquadsState {
    create_key: Pubkey,
    config_authority: Pubkey,
    threshold: u16,
    time_lock: u32,
    transaction_index: u64,
    members: Vec<(Pubkey, u8)>,
}

fn read_squads_state(data: &[u8]) -> Result<SquadsState, String> {
    let disc = solana_sdk::hash::hash(b"account:Multisig").to_bytes();
    if data.len() < 105 || data[..8] != disc[..8] {
        return Err("invalid Squads v4 discriminator".into());
    }
    let key = |start| Pubkey::try_from(&data[start..start + 32]).map_err(|e| e.to_string());
    let create_key = key(8)?;
    let config_authority = key(40)?;
    let threshold = u16::from_le_bytes(data[72..74].try_into().unwrap());
    let time_lock = u32::from_le_bytes(data[74..78].try_into().unwrap());
    let transaction_index = u64::from_le_bytes(data[78..86].try_into().unwrap());
    let mut offset = 94; // after stale_transaction_index
    let rent_option = data[offset];
    offset += 1;
    // Borsh serializes None as one byte. The account reserves 32 extra bytes,
    // but those are trailing allocation space, not an inline field.
    if rent_option == 1 {
        if data.len() < offset + 32 {
            return Err("truncated Squads rent collector".into());
        }
        offset += 32;
    } else if rent_option != 0 {
        return Err("invalid Squads rent collector".into());
    }
    // bump + Borsh Vec<Member> length
    if data.len() < offset + 5 {
        return Err("truncated Squads account".into());
    }
    offset += 1;
    let count = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
    offset += 4;
    if count > 65535 || data.len() < offset + count.saturating_mul(33) {
        return Err("invalid Squads member list".into());
    }
    let mut members = Vec::with_capacity(count);
    for _ in 0..count {
        members.push((key(offset)?, data[offset + 32]));
        offset += 33;
    }
    if threshold == 0 || threshold as usize > members.len() {
        return Err("invalid Squads threshold".into());
    }
    Ok(SquadsState {
        create_key,
        config_authority,
        threshold,
        time_lock,
        transaction_index,
        members,
    })
}

fn squads_multisig_pda(create_key: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[b"multisig", b"multisig", create_key.as_ref()],
        &squads_program(),
    )
    .0
}
fn squads_vault_pda(multisig: &Pubkey, index: u8) -> Pubkey {
    Pubkey::find_program_address(
        &[b"multisig", multisig.as_ref(), b"vault", &[index]],
        &squads_program(),
    )
    .0
}
fn squads_tx_pda(multisig: &Pubkey, index: u64) -> Pubkey {
    Pubkey::find_program_address(
        &[
            b"multisig",
            multisig.as_ref(),
            b"transaction",
            &index.to_le_bytes(),
        ],
        &squads_program(),
    )
    .0
}
fn squads_proposal_pda(multisig: &Pubkey, index: u64) -> Pubkey {
    Pubkey::find_program_address(
        &[
            b"multisig",
            multisig.as_ref(),
            b"transaction",
            &index.to_le_bytes(),
            b"proposal",
        ],
        &squads_program(),
    )
    .0
}

fn squads_ix_discriminator(name: &str) -> [u8; 8] {
    let digest = solana_sdk::hash::hash(format!("global:{name}").as_bytes()).to_bytes();
    digest[..8].try_into().unwrap()
}

// Squads v4 TransactionMessage = 3 header bytes, SmallVec<u8, Pubkey>,
// SmallVec<u8, CompiledInstruction>, SmallVec<u8, ALT>. No ALTs are used here.
fn squads_inner_message(inner: Instruction, vault: Pubkey) -> Result<Vec<u8>, String> {
    let msg = Message::new(&[inner], Some(&vault));
    let key_count: u8 = msg
        .account_keys
        .len()
        .try_into()
        .map_err(|_| "too many Squads inner accounts")?;
    let ix_count: u8 = msg
        .instructions
        .len()
        .try_into()
        .map_err(|_| "too many Squads inner instructions")?;
    let writable_signers =
        msg.header.num_required_signatures - msg.header.num_readonly_signed_accounts;
    let writable_non_signers =
        key_count - msg.header.num_required_signatures - msg.header.num_readonly_unsigned_accounts;
    let mut out = vec![
        msg.header.num_required_signatures,
        writable_signers,
        writable_non_signers,
        key_count,
    ];
    for key in &msg.account_keys {
        out.extend_from_slice(key.as_ref());
    }
    out.push(ix_count);
    for ix in &msg.instructions {
        let account_count: u8 = ix
            .accounts
            .len()
            .try_into()
            .map_err(|_| "too many inner accounts")?;
        let data_len: u16 = ix
            .data
            .len()
            .try_into()
            .map_err(|_| "inner instruction too large")?;
        out.push(ix.program_id_index);
        out.push(account_count);
        out.extend_from_slice(&ix.accounts);
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&ix.data);
    }
    out.push(0); // zero address table lookups
    Ok(out)
}

const USAGE: &str = "guk connect inspect [--squads MULTISIG VAULT_INDEX]
  guk connect plan POLICY_FILE DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 [--squads MULTISIG VAULT_INDEX]
  guk connect propose-squads POLICY_FILE DELAY_SLOTS RECOVERY_DELAY_SLOTS R1 R2 R3 --squads MULTISIG VAULT_INDEX
  guk connect propose-upgrade-squads BUFFER --squads MULTISIG VAULT_INDEX
  guk connect propose-return-squads RECIPIENT --squads MULTISIG VAULT_INDEX
  guk connect propose-return-execute-squads --squads MULTISIG VAULT_INDEX
  guk connect verify POLICY_FILE [--squads MULTISIG VAULT_INDEX] [--expect DELAY RECOVERY_DELAY R1 R2 R3] [--write-policy]";

struct ChainView {
    rpc: RpcClient,
    timelock: Pubkey,
    target: Pubkey,
    programdata: Pubkey,
    config: Pubkey,
    authority: Pubkey,
    current_authority: Option<Pubkey>,
    config_tag: Option<u8>,
    config_data: Option<Vec<u8>>,
    return_account: Option<Account>,
}

fn read_chain(context: &Context) -> Result<ChainView, String> {
    let rpc = RpcClient::new_with_commitment(&context.rpc_url, CommitmentConfig::finalized());
    let timelock = Pubkey::from_str(&context.timelock).map_err(|e| e.to_string())?;
    let target = Pubkey::from_str(&context.target).map_err(|e| e.to_string())?;
    let program = rpc
        .get_account(&target)
        .map_err(|e| format!("target unavailable: {e}"))?;
    let confirmed_program = rpc
        .get_account_with_commitment(&target, CommitmentConfig::confirmed())
        .map_err(|e| format!("confirmed target unavailable: {e}"))?
        .value
        .ok_or("confirmed target missing")?;
    if confirmed_program.owner != program.owner || confirmed_program.data != program.data {
        return Err("target changed between confirmed and finalized; retry after finality".into());
    }
    let programdata = gfctl::programdata_of(&target, &program)?;
    let config = Pubkey::find_program_address(&[b"config", target.as_ref()], &timelock).0;
    let authority = Pubkey::find_program_address(&[b"authority", target.as_ref()], &timelock).0;
    let return_plan = Pubkey::find_program_address(&[b"return", config.as_ref()], &timelock).0;
    // One RPC response observes ProgramData, config, and the return request in
    // the same bank. Separate reads could falsely certify a connection across
    // a role rotation and a new return request.
    let keys = [programdata, config, return_plan];
    let finalized = rpc
        .get_multiple_accounts_with_commitment(&keys, CommitmentConfig::finalized())
        .map_err(|e| format!("finalized guard snapshot unavailable: {e}"))?;
    let confirmed = rpc
        .get_multiple_accounts_with_commitment(&keys, CommitmentConfig::confirmed())
        .map_err(|e| format!("confirmed guard snapshot unavailable: {e}"))?;
    if finalized.value.len() != keys.len() || confirmed.value.len() != keys.len() {
        return Err("incomplete guard account snapshot".into());
    }
    for (index, label) in ["ProgramData", "guard config", "return request"]
        .iter()
        .enumerate()
    {
        if finalized.value[index].as_ref().map(|a| (&a.owner, &a.data))
            != confirmed.value[index]
                .as_ref()
                .map(|a| (&a.owner, &a.data))
        {
            return Err(format!(
                "{label} changed between confirmed and finalized; retry after finality"
            ));
        }
    }
    let pd = finalized.value[0]
        .as_ref()
        .ok_or("ProgramData missing at finalized commitment")?;
    if pd.owner != loader::id() || pd.data.len() < 45 || pd.data[..4] != [3, 0, 0, 0] {
        return Err("invalid loader-v3 ProgramData".into());
    }
    let current_authority = match pd.data[12] {
        0 => None,
        1 => Some(Pubkey::try_from(&pd.data[13..45]).map_err(|e| e.to_string())?),
        _ => return Err("invalid ProgramData authority option".into()),
    };
    let final_config = finalized.value[1].as_ref();
    let config_tag = final_config.as_ref().map(|a| {
        if a.owner == timelock && a.data.len() == 452 {
            a.data[0]
        } else {
            0
        }
    });
    let config_data = final_config.map(|a| a.data.clone());
    let return_account = finalized.value[2].clone();
    Ok(ChainView {
        rpc,
        timelock,
        target,
        programdata,
        config,
        authority,
        current_authority,
        config_tag,
        config_data,
        return_account,
    })
}

fn squads_view(
    view: &ChainView,
    multisig: Pubkey,
    index: u8,
) -> Result<(SquadsState, Pubkey), String> {
    let account = view
        .rpc
        .get_account_with_commitment(&multisig, CommitmentConfig::confirmed())
        .map_err(|e| format!("Squads multisig unavailable: {e}"))?;
    let account = account
        .value
        .ok_or("Squads multisig missing at confirmed commitment")?;
    if account.owner != squads_program() {
        return Err("account is not owned by Squads v4".into());
    }
    let state = read_squads_state(&account.data)?;
    if squads_multisig_pda(&state.create_key) != multisig {
        return Err("Squads multisig PDA mismatch".into());
    }
    let vault = squads_vault_pda(&multisig, index);
    Ok((state, vault))
}

fn parse_squads(args: &[String]) -> Result<Option<(Pubkey, u8)>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    if args.len() != 3 || args[0] != "--squads" {
        return Err(USAGE.into());
    }
    let index: u8 = args[2].parse().map_err(|_| "VAULT_INDEX must be 0..255")?;
    Ok(Some((
        Pubkey::from_str(&args[1]).map_err(|e| e.to_string())?,
        index,
    )))
}

fn inspect(context: &Context, args: &[String]) -> Result<(), String> {
    let squads = parse_squads(args)?;
    let view = read_chain(context)?;
    println!("target={}\nprogramdata={}\ntimelock={}\nconfig={}\nguard_authority={}\ncurrent_authority={}\nconfig_state={}",
        view.target, view.programdata, view.timelock, view.config, view.authority,
        view.current_authority.map_or_else(|| "none/immutable".into(), |k| k.to_string()),
        match view.config_tag { None => "not_initialized", Some(0xC1) => "active", Some(0xC2) => "released", _ => "invalid" });
    if let Some((multisig, index)) = squads {
        let (state, vault) = squads_view(&view, multisig, index)?;
        println!("squads_multisig={multisig}\nsquads_vault_index={index}\nsquads_vault={vault}\nsquads_threshold={}\nsquads_time_lock_secs={}\nsquads_config_authority={}",
            state.threshold, state.time_lock, state.config_authority);
        if view.current_authority != Some(vault) {
            return Err("selected Squads vault is not current upgrade authority".into());
        }
    }
    Ok(())
}

struct SquadsPlan {
    view: ChainView,
    multisig: Pubkey,
    index: u8,
    state: SquadsState,
    vault: Pubkey,
    guardian: Pubkey,
    recovery: [Pubkey; 3],
    delay: u64,
    recovery_delay: u64,
    policy_path: String,
}

fn plan_squads(
    context: &Context,
    values: &[String],
    multisig: Pubkey,
    index: u8,
) -> Result<SquadsPlan, String> {
    if values.len() != 6 {
        return Err(USAGE.into());
    }
    let delay: u64 = values[1].parse().map_err(|_| "invalid DELAY_SLOTS")?;
    let recovery_delay: u64 = values[2]
        .parse()
        .map_err(|_| "invalid RECOVERY_DELAY_SLOTS")?;
    if delay == 0 || recovery_delay == 0 {
        return Err("delays must be positive".into());
    }
    let recovery = [
        Pubkey::from_str(&values[3]).map_err(|e| e.to_string())?,
        Pubkey::from_str(&values[4]).map_err(|e| e.to_string())?,
        Pubkey::from_str(&values[5]).map_err(|e| e.to_string())?,
    ];
    let guardian = read_keypair_file(key_path(&context.guardian, "guardian")?)
        .map_err(|e| e.to_string())?
        .pubkey();
    let view = read_chain(context)?;
    gfctl::run(&[
        "gfctl".into(),
        "timelock-check".into(),
        context.rpc_url.clone(),
        context.timelock.clone(),
    ])?;
    if view.config_tag.is_some() {
        return Err("guard config already exists or was released; use a fresh immutable guard program ID to reconnect".into());
    }
    let (state, vault) = squads_view(&view, multisig, index)?;
    if view.current_authority != Some(vault) {
        return Err("selected Squads vault is not current upgrade authority".into());
    }
    let roles = [vault, guardian, recovery[0], recovery[1], recovery[2]];
    for (i, key) in roles.iter().enumerate() {
        if *key == Pubkey::default() || roles[..i].contains(key) {
            return Err(
                "proposer, guardian and recovery addresses must be distinct and nonzero".into(),
            );
        }
    }
    let payer_path = key_path(&context.payer, "payer")?;
    let member = read_keypair_file(payer_path).map_err(|e| e.to_string())?;
    if !state
        .members
        .iter()
        .any(|(key, permissions)| *key == member.pubkey() && permissions & 1 != 0)
    {
        return Err("payer is not a Squads member with Initiate permission".into());
    }
    let rent = view
        .rpc
        .get_minimum_balance_for_rent_exemption(452)
        .map_err(|e| e.to_string())?;
    let vault_balance = view.rpc.get_balance(&vault).map_err(|e| e.to_string())?;
    if vault_balance < rent {
        return Err(format!("Squads vault needs at least {rent} lamports to fund guard config (has {vault_balance})"));
    }
    if state.config_authority != Pubkey::default() {
        eprintln!("warning: this Squads multisig has a separate config authority {}; review its control and ability to change membership/threshold", state.config_authority);
    }
    if recovery_delay < 3_000 {
        eprintln!("warning: recovery delay below 3000 slots leaves a short independent guardian veto window");
    }
    Ok(SquadsPlan {
        view,
        multisig,
        index,
        state,
        vault,
        guardian,
        recovery,
        delay,
        recovery_delay,
        policy_path: values[0].clone(),
    })
}

fn print_plan(plan: &SquadsPlan) {
    println!("mode=squads_v4\ntarget={}\ncurrent_upgrade_authority={}\nnew_upgrade_authority={}\nproposer={}\nguardian={}\nrecovery_1={}\nrecovery_2={}\nrecovery_3={}\ndelay_slots={}\nrecovery_delay_slots={}\nworker_policy={}\nmultisig={}\nvault_index={}\nthreshold={}\nmultisig_time_lock_secs={}\naction=Squads members must approve and execute the staged proposal; then run guk connect verify",
        plan.view.target, plan.vault, plan.view.authority, plan.vault, plan.guardian,
        plan.recovery[0], plan.recovery[1], plan.recovery[2], plan.delay,
        plan.recovery_delay, plan.policy_path, plan.multisig, plan.index,
        plan.state.threshold, plan.state.time_lock);
    println!(
        "verify_command=guk connect verify {} --squads {} {} --expect {} {} {} {} {} --write-policy",
        plan.policy_path,
        plan.multisig,
        plan.index,
        plan.delay,
        plan.recovery_delay,
        plan.recovery[0],
        plan.recovery[1],
        plan.recovery[2]
    );
}

fn propose_squads(context: &Context, plan: &SquadsPlan) -> Result<(), String> {
    let mut data = vec![0];
    data.extend_from_slice(plan.vault.as_ref());
    data.extend_from_slice(plan.guardian.as_ref());
    data.extend_from_slice(&plan.delay.to_le_bytes());
    for key in plan.recovery {
        data.extend_from_slice(key.as_ref());
    }
    data.extend_from_slice(&plan.recovery_delay.to_le_bytes());
    let inner = Instruction::new_with_bytes(
        plan.view.timelock,
        &data,
        vec![
            AccountMeta::new(plan.vault, true),
            AccountMeta::new_readonly(plan.vault, true),
            AccountMeta::new(plan.view.config, false),
            AccountMeta::new_readonly(plan.view.authority, false),
            AccountMeta::new_readonly(plan.view.target, false),
            AccountMeta::new(plan.view.programdata, false),
            AccountMeta::new_readonly(loader::id(), false),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
    );
    stage_squads(
        context,
        &plan.view,
        plan.multisig,
        plan.index,
        &plan.state,
        inner,
    )
}

fn stage_squads(
    context: &Context,
    view: &ChainView,
    multisig: Pubkey,
    vault_index: u8,
    state: &SquadsState,
    inner: Instruction,
) -> Result<(), String> {
    let member =
        read_keypair_file(key_path(&context.payer, "payer")?).map_err(|e| e.to_string())?;
    if !state
        .members
        .iter()
        .any(|(key, permissions)| *key == member.pubkey() && permissions & 1 != 0)
    {
        return Err("payer is not a Squads member with Initiate permission".into());
    }
    let vault = squads_vault_pda(&multisig, vault_index);
    let index = state
        .transaction_index
        .checked_add(1)
        .ok_or("Squads transaction index overflow")?;
    let transaction = squads_tx_pda(&multisig, index);
    let proposal = squads_proposal_pda(&multisig, index);
    let inner_message = squads_inner_message(inner, vault)?;
    // Match the rent footprint of Squads' VaultTransaction::size and Proposal::size.
    // The exact transaction account is allocated by Squads; preflight is still
    // authoritative, while this check prevents an avoidable insufficient-funds proposal.
    let transaction_space = 8 + 32 + 32 + 8 + 1 + 1 + 1 + 4 + inner_message.len() + 64;
    let proposal_space = 8 + 32 + 8 + 1 + 8 + 1 + 3 * (4 + state.members.len() * 32);
    let rent_needed = view
        .rpc
        .get_minimum_balance_for_rent_exemption(transaction_space)
        .and_then(|amount| {
            view.rpc
                .get_minimum_balance_for_rent_exemption(proposal_space)
                .map(|other| amount + other)
        })
        .map_err(|e| e.to_string())?;
    let available = view
        .rpc
        .get_balance(&member.pubkey())
        .map_err(|e| e.to_string())?;
    if available < rent_needed + 100_000 {
        return Err(format!("Squads proposal payer needs at least {} lamports for two rent-exempt accounts and fees (has {available})", rent_needed + 100_000));
    }
    let inner_len: u32 = inner_message
        .len()
        .try_into()
        .map_err(|_| "Squads message too large")?;
    let mut create_data = squads_ix_discriminator("vault_transaction_create").to_vec();
    create_data.extend_from_slice(&[vault_index, 0]); // vault index, zero ephemeral signers
    create_data.extend_from_slice(&inner_len.to_le_bytes());
    create_data.extend_from_slice(&inner_message);
    create_data.push(0); // no memo
    let create = Instruction::new_with_bytes(
        squads_program(),
        &create_data,
        vec![
            AccountMeta::new(multisig, false),
            AccountMeta::new(transaction, false),
            AccountMeta::new_readonly(member.pubkey(), true),
            AccountMeta::new(member.pubkey(), true),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
    );
    let mut proposal_data = squads_ix_discriminator("proposal_create").to_vec();
    proposal_data.extend_from_slice(&index.to_le_bytes());
    proposal_data.push(0); // active proposal, not draft
    let proposal_create = Instruction::new_with_bytes(
        squads_program(),
        &proposal_data,
        vec![
            AccountMeta::new_readonly(multisig, false),
            AccountMeta::new(proposal, false),
            AccountMeta::new_readonly(member.pubkey(), true),
            AccountMeta::new(member.pubkey(), true),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
    );
    let blockhash = view.rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let tx = Transaction::new_signed_with_payer(
        &[create, proposal_create],
        Some(&member.pubkey()),
        &[&member],
        blockhash,
    );
    if bincode::serialize(&tx).map_err(|e| e.to_string())?.len() > 1232 {
        return Err("Squads proposal exceeds Solana transaction size limit".into());
    }
    let signature = view
        .rpc
        .send_and_confirm_transaction(&tx)
        .map_err(|e| e.to_string())?;
    println!("squads_proposal_signature={signature}\nsquads_transaction={}\nsquads_proposal={}\nsquads_transaction_index={}\nstatus=awaiting_multisig_approval_and_execution",
        transaction, proposal, index);
    println!("warning=staged Guardian proposal IDs and return nonce are validated again on execution; if guard state changes before Squads approval, cancel and stage a fresh proposal");
    Ok(())
}

fn require_vault_rent(view: &ChainView, vault: Pubkey, spaces: &[usize]) -> Result<(), String> {
    let required = spaces.iter().try_fold(0u64, |total, space| {
        let rent = view
            .rpc
            .get_minimum_balance_for_rent_exemption(*space)
            .map_err(|e| e.to_string())?;
        total
            .checked_add(rent)
            .ok_or("vault rent requirement overflow".to_owned())
    })?;
    let available = view.rpc.get_balance(&vault).map_err(|e| e.to_string())?;
    if available < required {
        return Err(format!("Squads vault needs {required} lamports for Guardian PDA rent, has {available}; fund the vault before execution"));
    }
    Ok(())
}

fn verify(context: &Context, values: &[String]) -> Result<(), String> {
    if values.is_empty() {
        return Err(USAGE.into());
    }
    let mut squads = None;
    let mut expected = None;
    let mut write_policy = false;
    let mut index = 1;
    while index < values.len() {
        match values[index].as_str() {
            "--squads" if squads.is_none() && index + 2 < values.len() => {
                squads = parse_squads(&values[index..index + 3])?;
                index += 3;
            }
            "--expect" if expected.is_none() && index + 5 < values.len() => {
                let delay: u64 = values[index + 1]
                    .parse()
                    .map_err(|_| "invalid expected delay")?;
                let recovery_delay: u64 = values[index + 2]
                    .parse()
                    .map_err(|_| "invalid expected recovery delay")?;
                let recovery = [
                    Pubkey::from_str(&values[index + 3]).map_err(|e| e.to_string())?,
                    Pubkey::from_str(&values[index + 4]).map_err(|e| e.to_string())?,
                    Pubkey::from_str(&values[index + 5]).map_err(|e| e.to_string())?,
                ];
                expected = Some((delay, recovery_delay, recovery));
                index += 6;
            }
            "--write-policy" if !write_policy => {
                write_policy = true;
                index += 1;
            }
            _ => return Err(USAGE.into()),
        }
    }
    if write_policy && expected.is_none() {
        return Err("--write-policy requires --expect to bind delays and recovery roles".into());
    }
    let view = read_chain(context)?;
    gfctl::run(&[
        "gfctl".into(),
        "timelock-check".into(),
        context.rpc_url.clone(),
        context.timelock.clone(),
    ])?;
    if view.current_authority != Some(view.authority) || view.config_tag != Some(0xC1) {
        return Err("guard connection not active at finalized commitment".into());
    }
    let cfg = view
        .config_data
        .as_ref()
        .ok_or("guard config missing at finalized commitment")?;
    if cfg.len() != 452 || cfg[67..99] != view.target.to_bytes() {
        return Err("guard config target mismatch".into());
    }
    if cfg[443] == 1 {
        return Err("guardian recovery is pending; connection cannot be certified".into());
    }
    if let Some(plan) = view.return_account.as_ref() {
        if plan.owner != view.timelock
            || plan.data.len() != 107
            || plan.data[0] != 0xE1
            || plan.data[3..35] != view.config.to_bytes()
        {
            return Err("invalid return plan account".into());
        }
        if plan.data[2] == 0
            && plan.data[91..99] == cfg[211..219]
            && plan.data[99..107] == cfg[235..243]
        {
            return Err("authority return is pending; connection cannot be certified".into());
        }
    }
    let guardian = Pubkey::try_from(&cfg[35..67]).map_err(|e| e.to_string())?;
    let local_guardian = read_keypair_file(key_path(&context.guardian, "guardian")?)
        .map_err(|e| e.to_string())?
        .pubkey();
    if guardian != local_guardian {
        return Err("configured guardian does not match on-chain guardian".into());
    }
    let proposer = Pubkey::try_from(&cfg[3..35]).map_err(|e| e.to_string())?;
    let expected_proposer = if let Some((multisig, index)) = squads {
        let (state, vault) = squads_view(&view, multisig, index)?;
        if state.config_authority != Pubkey::default() {
            eprintln!(
                "warning: controlled Squads multisig; review config authority {}",
                state.config_authority
            );
        }
        vault
    } else {
        read_keypair_file(
            context
                .proposer
                .as_deref()
                .or(context.payer.as_deref())
                .ok_or("proposer or payer keypair missing; use --squads for a vault proposer")?,
        )
        .map_err(|e| e.to_string())?
        .pubkey()
    };
    if proposer != expected_proposer {
        return Err("configured proposer does not match selected local key or Squads vault".into());
    }
    let delay = u64::from_le_bytes(cfg[99..107].try_into().unwrap());
    let recovery_delay = u64::from_le_bytes(cfg[243..251].try_into().unwrap());
    let recovery = [
        Pubkey::try_from(&cfg[115..147]).map_err(|e| e.to_string())?,
        Pubkey::try_from(&cfg[147..179]).map_err(|e| e.to_string())?,
        Pubkey::try_from(&cfg[179..211]).map_err(|e| e.to_string())?,
    ];
    let roles = [proposer, guardian, recovery[0], recovery[1], recovery[2]];
    if delay == 0
        || recovery_delay == 0
        || roles
            .iter()
            .enumerate()
            .any(|(i, role)| *role == Pubkey::default() || roles[..i].contains(role))
    {
        return Err("on-chain guard role or delay invariant failed".into());
    }
    if let Some((expected_delay, expected_recovery_delay, expected_recovery)) = expected {
        if delay != expected_delay
            || recovery_delay != expected_recovery_delay
            || recovery != expected_recovery
        {
            return Err(
                "on-chain delays or recovery roles do not match reviewed onboarding plan".into(),
            );
        }
    }
    println!(
        "connected=true\ntarget={}\nguard_authority={}\nproposer={}\nguardian={}\nconfig={}",
        view.target, view.authority, proposer, guardian, view.config
    );
    if write_policy {
        let path = Path::new(&values[0]);
        let guardian_path = std::fs::canonicalize(key_path(&context.guardian, "guardian")?)
            .map_err(|e| e.to_string())?;
        let policy = serde_json::json!({
            "rpc_url": context.rpc_url, "timelock_program": context.timelock,
            "config_account": view.config.to_string(), "guardian_keypair": guardian_path,
            "alert_webhook_url": null, "feed_stale_after_secs": 30,
            "policy_revision": 1, "approved_proposals": []
        });
        gf_config::write_private_new(
            path,
            &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
        )?;
        println!("worker_policy={}", path.display());
    }
    Ok(())
}

fn propose_guard_action_squads(
    context: &Context,
    args: &[String],
    is_return: bool,
) -> Result<(), String> {
    if args.len() != 4 {
        return Err(USAGE.into());
    }
    let (multisig, vault_index) = parse_squads(&args[1..])?.ok_or(USAGE)?;
    let view = read_chain(context)?;
    gfctl::run(&[
        "gfctl".into(),
        "timelock-check".into(),
        context.rpc_url.clone(),
        context.timelock.clone(),
    ])?;
    if view.config_tag != Some(0xC1) || view.current_authority != Some(view.authority) {
        return Err("guard is not active at finalized commitment".into());
    }
    let cfg = view
        .config_data
        .as_ref()
        .ok_or("guard config missing at finalized commitment")?;
    let (squads_state, vault) = squads_view(&view, multisig, vault_index)?;
    if cfg.len() != 452 || cfg[3..35] != vault.to_bytes() || cfg[67..99] != view.target.to_bytes() {
        return Err("Squads vault is not configured as this guard's proposer".into());
    }
    let inner = if is_return {
        let recipient = Pubkey::from_str(&args[0]).map_err(|e| e.to_string())?;
        if recipient == Pubkey::default() || recipient == view.authority {
            return Err("unsafe return recipient".into());
        }
        let return_plan =
            Pubkey::find_program_address(&[b"return", view.config.as_ref()], &view.timelock).0;
        if view.return_account.is_none() {
            require_vault_rent(&view, vault, &[GUARD_RETURN_LEN])?;
        }
        let mut data = vec![9];
        data.extend_from_slice(recipient.as_ref());
        Instruction::new_with_bytes(
            view.timelock,
            &data,
            vec![
                AccountMeta::new(vault, true),
                AccountMeta::new_readonly(view.config, false),
                AccountMeta::new(return_plan, false),
                AccountMeta::new_readonly(view.target, false),
                AccountMeta::new_readonly(view.programdata, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ],
        )
    } else {
        let buffer = Pubkey::from_str(&args[0]).map_err(|e| e.to_string())?;
        let account = view
            .rpc
            .get_account(&buffer)
            .map_err(|e| format!("buffer unavailable: {e}"))?;
        if account.owner != loader::id()
            || account.data.len() <= 37
            || account.data[..4] != [1, 0, 0, 0]
            || account.data[4] != 1
            || account.data[5..37] != view.authority.to_bytes()
        {
            return Err("buffer must be a loader-v3 buffer frozen under guard authority".into());
        }
        let id = u64::from_le_bytes(cfg[107..115].try_into().unwrap());
        let proposal = Pubkey::find_program_address(
            &[b"proposal", view.config.as_ref(), &id.to_le_bytes()],
            &view.timelock,
        )
        .0;
        let marker = Pubkey::find_program_address(&[b"buffer", buffer.as_ref()], &view.timelock).0;
        require_vault_rent(&view, vault, &[GUARD_PROPOSAL_LEN, 1])?;
        Instruction::new_with_bytes(
            view.timelock,
            &[1],
            vec![
                AccountMeta::new(vault, true),
                AccountMeta::new(view.config, false),
                AccountMeta::new(proposal, false),
                AccountMeta::new(marker, false),
                AccountMeta::new_readonly(buffer, false),
                AccountMeta::new_readonly(system_program::id(), false),
            ],
        )
    };
    stage_squads(context, &view, multisig, vault_index, &squads_state, inner)
}

fn propose_return_execute_squads(context: &Context, args: &[String]) -> Result<(), String> {
    let (multisig, vault_index) = parse_squads(args)?.ok_or(USAGE)?;
    let view = read_chain(context)?;
    gfctl::run(&[
        "gfctl".into(),
        "timelock-check".into(),
        context.rpc_url.clone(),
        context.timelock.clone(),
    ])?;
    if view.config_tag != Some(0xC1) || view.current_authority != Some(view.authority) {
        return Err("guard is not active at finalized commitment".into());
    }
    let (state, vault) = squads_view(&view, multisig, vault_index)?;
    let cfg = view
        .config_data
        .as_ref()
        .ok_or("guard config missing at finalized commitment")?;
    if cfg.len() != 452 || cfg[443] == 1 {
        return Err("guardian recovery is pending or guard config is invalid".into());
    }
    let return_plan =
        Pubkey::find_program_address(&[b"return", view.config.as_ref()], &view.timelock).0;
    let account = view
        .return_account
        .as_ref()
        .ok_or("return request unavailable at finalized commitment")?;
    if account.owner != view.timelock
        || account.data.len() != GUARD_RETURN_LEN
        || account.data[0] != 0xE1
        || account.data[2] != 0
        || account.data[3..35] != view.config.to_bytes()
        || account.data[35..67] != vault.to_bytes()
    {
        return Err("pending return recipient is not the selected Squads vault".into());
    }
    let ack_expiry = u64::from_le_bytes(account.data[83..91].try_into().unwrap());
    if account.data[91..99] != cfg[211..219] || account.data[99..107] != cfg[235..243] {
        return Err("return request is stale after authority or execution epoch change".into());
    }
    let inner = Instruction::new_with_bytes(
        view.timelock,
        &[12],
        vec![
            AccountMeta::new(view.config, false),
            AccountMeta::new(return_plan, false),
            AccountMeta::new_readonly(view.authority, false),
            AccountMeta::new_readonly(view.target, false),
            AccountMeta::new(view.programdata, false),
            AccountMeta::new_readonly(vault, true),
            AccountMeta::new_readonly(loader::id(), false),
        ],
    );
    println!("return_recipient_vault={vault}\nreturn_ack_expiry_slot={ack_expiry}\nwarning=Stage and approve this Squads proposal first; the guardian should Ack the exact return immediately before Squads execution, which must land after ETA and before Ack expiry");
    stage_squads(context, &view, multisig, vault_index, &state, inner)
}

pub fn run(context: &Context, args: &[String]) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    match command {
        "inspect" => inspect(context, &args[1..]),
        "verify" => verify(context, &args[1..]),
        "propose-upgrade-squads" => propose_guard_action_squads(context, &args[1..], false),
        "propose-return-squads" => propose_guard_action_squads(context, &args[1..], true),
        "propose-return-execute-squads" => propose_return_execute_squads(context, &args[1..]),
        "plan" | "propose-squads" => {
            if args.len() < 7 {
                return Err(USAGE.into());
            }
            let squads = parse_squads(&args[7..])?;
            if let Some((multisig, index)) = squads {
                let plan = plan_squads(context, &args[1..7], multisig, index)?;
                print_plan(&plan);
                if command == "propose-squads" {
                    propose_squads(context, &plan)?;
                }
                Ok(())
            } else if command == "plan" {
                let (plan, _) = super::onboard_plan(context, &args[1..7])?;
                let view = read_chain(context)?;
                gfctl::run(&[
                    "gfctl".into(),
                    "timelock-check".into(),
                    context.rpc_url.clone(),
                    context.timelock.clone(),
                ])?;
                let local =
                    read_keypair_file(key_path(&context.upgrade_authority, "upgrade-authority")?)
                        .map_err(|e| e.to_string())?
                        .pubkey();
                if view.current_authority != Some(local) || view.config_tag.is_some() {
                    return Err("local onboarding preflight failed: authority changed or guard already exists".into());
                }
                println!("mode=local_keypair\ntarget={}\nconfig={}\nnew_upgrade_authority={}\nproposer={}\nguardian={}\nworker_policy={}\nnext=guk onboard ... --apply; then guk connect verify",
                    context.target, plan.config, plan.authority, plan.proposer, plan.guardian, plan.policy_path.display());
                Ok(())
            } else {
                Err("propose-squads requires --squads MULTISIG VAULT_INDEX".into())
            }
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_rent_layout_matches_program() {
        assert_eq!(GUARD_RETURN_LEN, gf_timelock::RETURN_LEN);
        assert_eq!(GUARD_PROPOSAL_LEN, gf_timelock::PROPOSAL_LEN);
    }

    #[test]
    fn squads_v4_account_parser_checks_discriminator_threshold_and_members() {
        let create = Pubkey::new_unique();
        let member = Pubkey::new_unique();
        let mut data = solana_sdk::hash::hash(b"account:Multisig").to_bytes()[..8].to_vec();
        data.extend_from_slice(create.as_ref());
        data.extend_from_slice(Pubkey::default().as_ref());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&30u32.to_le_bytes());
        data.extend_from_slice(&7u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.push(0); // no rent collector; reserved bytes are trailing padding
        data.push(1); // bump
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(member.as_ref());
        data.push(7); // Initiate + Vote + Execute
        data.extend_from_slice(&[0; 32]); // account allocation padding
        let parsed = read_squads_state(&data).unwrap();
        assert_eq!(parsed.transaction_index, 7);
        assert_eq!(parsed.threshold, 1);
        assert_eq!(parsed.time_lock, 30);
        assert_eq!(parsed.members, vec![(member, 7)]);
        assert_ne!(squads_multisig_pda(&create), squads_vault_pda(&create, 0));
        let mut zero_threshold = data.clone();
        zero_threshold[72..74].copy_from_slice(&0u16.to_le_bytes());
        assert!(read_squads_state(&zero_threshold).is_err());
        let mut truncated_members = data.clone();
        truncated_members[96..100].copy_from_slice(&2u32.to_le_bytes());
        assert!(read_squads_state(&truncated_members).is_err());
        let mut with_rent_collector = data.clone();
        with_rent_collector[94] = 1;
        with_rent_collector.splice(95..95, Pubkey::new_unique().to_bytes());
        assert_eq!(
            read_squads_state(&with_rent_collector).unwrap().members,
            vec![(member, 7)]
        );
        data[0] ^= 1;
        assert!(read_squads_state(&data).is_err());
    }

    #[test]
    fn squads_inner_message_keeps_vault_signer_and_exact_instruction() {
        let vault = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let program = Pubkey::new_unique();
        let ix = Instruction::new_with_bytes(
            program,
            &[9, 8, 7],
            vec![
                AccountMeta::new(vault, true),
                AccountMeta::new(config, false),
            ],
        );
        let bytes = squads_inner_message(ix.clone(), vault).unwrap();
        let solana = Message::new(&[ix], Some(&vault));
        assert_eq!(bytes[0], solana.header.num_required_signatures);
        assert_eq!(bytes[3] as usize, solana.account_keys.len());
        assert_eq!(&bytes[4..36], vault.as_ref());
        let instruction_start = 4 + 32 * solana.account_keys.len();
        assert_eq!(bytes[instruction_start], 1);
        assert_eq!(bytes.last(), Some(&0)); // no ALTs
        assert!(bytes.windows(3).any(|window| window == [9, 8, 7]));
    }
}
