//! Local/operator CLI for the Token-2022 fee guard adapter.
use solana_client::{rpc_client::RpcClient, rpc_config::RpcSendTransactionConfig};
use solana_sdk::{
    bpf_loader_upgradeable,
    commitment_config::CommitmentConfig,
    instruction::{AccountMeta, Instruction},
    message::Message,
    pubkey::Pubkey,
    sanitize::Sanitize,
    signature::{read_keypair_file, Keypair, Signer},
    system_program,
    transaction::Transaction,
};
use spl_token_2022::{
    extension::{transfer_fee::TransferFeeConfig, BaseStateWithExtensions, StateWithExtensions},
    state::Mint,
};
use std::{collections::HashSet, fs, path::Path, str::FromStr};

#[path = "common/secure_file.rs"]
mod secure_file;

fn parse(value: &str) -> Result<Pubkey, String> {
    Pubkey::from_str(value).map_err(|e| e.to_string())
}
fn keypair(value: &str) -> Result<Keypair, String> {
    read_keypair_file(value).map_err(|e| e.to_string())
}
fn config(program: Pubkey, mint: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0
}
fn authority(program: Pubkey, mint: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"fee-authority", mint.as_ref()], &program).0
}
fn return_plan(program: Pubkey, config: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"fee-return", config.as_ref()], &program).0
}
fn proposal(program: Pubkey, config: Pubkey, id: u64) -> Pubkey {
    Pubkey::find_program_address(
        &[b"fee-proposal", config.as_ref(), &id.to_le_bytes()],
        &program,
    )
    .0
}
fn propose_instruction(
    program: Pubkey,
    cfg: Pubkey,
    admin: Pubkey,
    id: u64,
    bps: u16,
    max: u64,
) -> Instruction {
    Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta::new(admin, true),
            AccountMeta::new(cfg, false),
            AccountMeta::new(proposal(program, cfg, id), false),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data: [&[1], &bps.to_le_bytes()[..], &max.to_le_bytes()[..]].concat(),
    }
}
fn send(
    rpc: &RpcClient,
    payer: &Keypair,
    other: Option<&Keypair>,
    ix: Instruction,
) -> Result<(), String> {
    send_many(rpc, payer, &other.into_iter().collect::<Vec<_>>(), ix)
}
fn send_many(
    rpc: &RpcClient,
    payer: &Keypair,
    others: &[&Keypair],
    ix: Instruction,
) -> Result<(), String> {
    let hash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let mut signers = vec![payer];
    for other in others {
        if !signers
            .iter()
            .any(|signer| signer.pubkey() == other.pubkey())
        {
            signers.push(other);
        }
    }
    let mut tx = Transaction::new_with_payer(&[ix], Some(&payer.pubkey()));
    tx.try_sign(&signers, hash)
        .map_err(|error| error.to_string())?;
    let signature = rpc
        .send_and_confirm_transaction(&tx)
        .map_err(|e| e.to_string())?;
    println!("signature={signature}");
    Ok(())
}
fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}
fn fee_config_data(rpc: &RpcClient, program: Pubkey, cfg: Pubkey) -> Result<Vec<u8>, String> {
    let account = rpc
        .get_account_with_commitment(&cfg, CommitmentConfig::confirmed())
        .map_err(|e| e.to_string())?
        .value
        .ok_or("fee config not yet confirmed")?;
    if account.owner != program || account.data.len() != 412 || account.data[0] != 0xE1 {
        return Err("invalid fee config or old account layout; redeploy required".into());
    }
    Ok(account.data)
}

fn write_transaction(path: &str, transaction: &Transaction) -> Result<(), String> {
    secure_file::replace_existing(
        Path::new(path),
        &serde_json::to_vec_pretty(transaction).map_err(|e| e.to_string())?,
    )
}

fn prepare_transaction(
    rpc: &RpcClient,
    payer: Pubkey,
    ix: Instruction,
    path: &str,
    program: Pubkey,
    mint: Pubkey,
    current: &[u8],
) -> Result<(), String> {
    let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let mut message = Message::new(&[ix], Some(&payer));
    message.recent_blockhash = blockhash;
    let tx = Transaction::new_unsigned(message);
    inspect_role_transaction(&tx, program, mint, current)?;
    require_live_role_window(rpc, &tx, current)?;
    secure_file::write_new(
        Path::new(path),
        &serde_json::to_vec_pretty(&tx).map_err(|e| e.to_string())?,
    )?;
    println!("unsigned_transaction={path}\nrecent_blockhash={blockhash}");
    Ok(())
}

fn read_transaction(path: &str) -> Result<Transaction, String> {
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn pubkey_at(data: &[u8], offset: usize) -> Result<Pubkey, String> {
    Pubkey::try_from(&data[offset..offset + 32]).map_err(|e| e.to_string())
}

fn inspect_admin_rotation(
    tx: &Transaction,
    program: Pubkey,
    mint: Pubkey,
    current: &[u8],
) -> Result<(), String> {
    tx.sanitize().map_err(|e| e.to_string())?;
    let message = &tx.message;
    if message.instructions.len() != 1 {
        return Err("expected one admin-rotation instruction".into());
    }
    let ix = &message.instructions[0];
    if ix.data.len() != 49
        || ix.data[0] != 9
        || message.account_keys.get(ix.program_id_index as usize) != Some(&program)
    {
        return Err("not a fee admin-rotation transaction".into());
    }
    let cfg = config(program, mint);
    let current_admin = pubkey_at(current, 3)?;
    let guardian = pubkey_at(current, 35)?;
    let recovery = [
        pubkey_at(current, 131)?,
        pubkey_at(current, 163)?,
        pubkey_at(current, 195)?,
    ];
    let incoming = pubkey_at(&ix.data, 1)?;
    let epoch = u64_at(&ix.data, 33);
    let deadline = u64_at(&ix.data, 41);
    if deadline == 0 {
        return Err("admin-rotation deadline is zero".into());
    }
    if current[243] != 0 || epoch != u64_at(current, 388) {
        return Err("recovery pending or authority epoch changed; prepare again".into());
    }
    let roles = [incoming, guardian, recovery[0], recovery[1], recovery[2]];
    if incoming == current_admin
        || roles.iter().any(|key| *key == Pubkey::default())
        || roles
            .iter()
            .enumerate()
            .any(|(i, key)| roles[..i].contains(key))
    {
        return Err("incoming admin must be distinct from all current roles".into());
    }
    let key_at = |index: usize| -> Result<Pubkey, String> {
        ix.accounts
            .get(index)
            .and_then(|i| message.account_keys.get(*i as usize))
            .copied()
            .ok_or_else(|| "missing admin-rotation account".into())
    };
    let authorizer_a = key_at(3)?;
    let mut expected = vec![
        AccountMeta::new(cfg, false),
        AccountMeta::new_readonly(guardian, true),
        AccountMeta::new_readonly(incoming, true),
        AccountMeta::new_readonly(authorizer_a, true),
    ];
    if ix.accounts.len() == 4 {
        if authorizer_a != current_admin {
            return Err("planned rotation needs outgoing admin".into());
        }
    } else if ix.accounts.len() == 5 {
        let authorizer_b = key_at(4)?;
        if authorizer_a == authorizer_b
            || !recovery.contains(&authorizer_a)
            || !recovery.contains(&authorizer_b)
        {
            return Err("lost-admin recovery needs two distinct current council members".into());
        }
        expected.push(AccountMeta::new_readonly(authorizer_b, true));
    } else {
        return Err("unexpected admin-rotation account count".into());
    }
    let required = message.header.num_required_signatures as usize;
    if tx.signatures.len() != required {
        return Err("incomplete admin-rotation signature vector".into());
    }
    let payer = *message.account_keys.first().ok_or("payer missing")?;
    for (index, meta) in expected.iter().enumerate() {
        let key_index = ix.accounts[index] as usize;
        if message.account_keys.get(key_index) != Some(&meta.pubkey)
            || (meta.is_signer && key_index >= required)
            || (meta.is_writable && !message.is_maybe_writable(key_index, None))
            || (!meta.is_writable
                && message.is_maybe_writable(key_index, None)
                && meta.pubkey != payer)
        {
            return Err("admin-rotation account or signer flags differ".into());
        }
    }
    let allowed: HashSet<Pubkey> = expected
        .iter()
        .map(|meta| meta.pubkey)
        .chain([payer, program])
        .collect();
    if message
        .account_keys
        .iter()
        .any(|key| !allowed.contains(key))
    {
        return Err("unexpected admin-rotation account".into());
    }
    let expected_signers: HashSet<Pubkey> = expected
        .iter()
        .filter(|meta| meta.is_signer)
        .map(|meta| meta.pubkey)
        .chain([payer])
        .collect();
    let actual_signers: HashSet<Pubkey> =
        message.account_keys[..required].iter().copied().collect();
    if actual_signers != expected_signers {
        return Err("unexpected admin-rotation signer".into());
    }
    let serialized = message.serialize();
    for (key, signature) in message.account_keys[..required].iter().zip(&tx.signatures) {
        if *signature != solana_sdk::signature::Signature::default()
            && !signature.verify(key.as_ref(), &serialized)
        {
            return Err(format!("invalid existing signature from {key}"));
        }
    }
    println!("program={program}\nmint={mint}\naction=admin-rotation\nold_admin={current_admin}\nnew_admin={incoming}\nauthority_epoch={epoch}\ndeadline_slot={deadline}\nrequired_signers={}",
        message.account_keys[..required].iter().map(ToString::to_string).collect::<Vec<_>>().join(","));
    Ok(())
}

/// Validate every instruction/account before accepting a signature from another device.
fn inspect_role_transaction(
    tx: &Transaction,
    program: Pubkey,
    mint: Pubkey,
    current: &[u8],
) -> Result<(), String> {
    if tx.message.instructions.len() == 1 && tx.message.instructions[0].data.first() == Some(&9) {
        return inspect_admin_rotation(tx, program, mint, current);
    }
    tx.sanitize().map_err(|e| e.to_string())?;
    let message = &tx.message;
    let required = message.header.num_required_signatures as usize;
    if tx.signatures.len() != required || message.instructions.len() != 1 {
        return Err("expected one complete role-change transaction".into());
    }
    let ix = &message.instructions[0];
    if message.account_keys.get(ix.program_id_index as usize) != Some(&program) {
        return Err("transaction uses another fee guard program".into());
    }
    let cfg = config(program, mint);
    if ix
        .accounts
        .first()
        .and_then(|i| message.account_keys.get(*i as usize))
        != Some(&cfg)
    {
        return Err("transaction uses another mint config".into());
    }
    let action = match (ix.data.first(), ix.data.len()) {
        (Some(5), 129) => "guardian-rotation",
        (Some(6), 145) => "delayed-recovery",
        _ => return Err("transaction is not a supported guardian role change".into()),
    };
    let guardian = pubkey_at(&ix.data, 1)?;
    let recovery = [
        pubkey_at(&ix.data, 33)?,
        pubkey_at(&ix.data, 65)?,
        pubkey_at(&ix.data, 97)?,
    ];
    let admin = pubkey_at(current, 3)?;
    let roles = [admin, guardian, recovery[0], recovery[1], recovery[2]];
    if roles.iter().any(|key| *key == Pubkey::default())
        || roles
            .iter()
            .enumerate()
            .any(|(i, key)| roles[..i].contains(key))
    {
        return Err("new role keys must be distinct and nonzero".into());
    }
    let old_guardian = pubkey_at(current, 35)?;
    let old_recovery = [
        pubkey_at(current, 131)?,
        pubkey_at(current, 163)?,
        pubkey_at(current, 195)?,
    ];
    let first = if ix.data[0] == 5 {
        old_guardian
    } else {
        let key = ix
            .accounts
            .get(1)
            .and_then(|i| message.account_keys.get(*i as usize))
            .ok_or("missing council signer A")?;
        *key
    };
    let second = *ix
        .accounts
        .get(2)
        .and_then(|i| message.account_keys.get(*i as usize))
        .ok_or("missing council signer B")?;
    if ix.data[0] == 5 {
        if !old_recovery.contains(&second) {
            return Err("rotation signer is not a current recovery key".into());
        }
    } else {
        if first == second || !old_recovery.contains(&first) || !old_recovery.contains(&second) {
            return Err("recovery needs two distinct current recovery keys".into());
        }
        if guardian == old_guardian {
            return Err("recovery must replace guardian".into());
        }
        let nonce = u64_at(&ix.data, 129);
        if nonce != u64_at(current, 235) {
            return Err("recovery nonce changed; prepare a new transaction".into());
        }
        println!(
            "recovery_nonce={nonce}\nnot_after_slot={}",
            u64_at(&ix.data, 137)
        );
    }
    let mut expected = vec![
        AccountMeta::new(cfg, false),
        AccountMeta::new_readonly(first, true),
        AccountMeta::new_readonly(second, true),
    ];
    expected.extend(if ix.data[0] == 5 {
        let consent = if recovery != old_recovery {
            let key = ix
                .accounts
                .last()
                .and_then(|i| message.account_keys.get(*i as usize))
                .ok_or("missing rotation consent signer")?;
            if *key != admin && (*key == second || !old_recovery.contains(key)) {
                return Err("rotation consent must be admin or second current council key".into());
            }
            Some(*key)
        } else {
            None
        };
        validate_rotation_request(current, second, recovery, consent)?;
        rotation_role_accounts(current, guardian, recovery, consent)
    } else {
        changed_role_accounts(current, guardian, recovery)
    });
    if ix.accounts.len() != expected.len() {
        return Err("role-change account list differs from expected".into());
    }
    let payer = *message
        .account_keys
        .first()
        .ok_or("transaction payer missing")?;
    for (index, meta) in expected.iter().enumerate() {
        let key_index = ix.accounts[index] as usize;
        if message.account_keys.get(key_index) != Some(&meta.pubkey)
            || (meta.is_signer && key_index >= required)
            || (meta.is_writable && !message.is_maybe_writable(key_index, None))
            || (!meta.is_writable
                && message.is_maybe_writable(key_index, None)
                && meta.pubkey != payer)
        {
            return Err("role-change account or signer flags differ from expected".into());
        }
    }
    let allowed: HashSet<Pubkey> = expected
        .iter()
        .map(|meta| meta.pubkey)
        .chain([payer, program])
        .collect();
    if message
        .account_keys
        .iter()
        .any(|key| !allowed.contains(key))
    {
        return Err("transaction contains an unexpected account".into());
    }
    let expected_signers: HashSet<Pubkey> = expected
        .iter()
        .filter(|meta| meta.is_signer)
        .map(|meta| meta.pubkey)
        .chain([payer])
        .collect();
    let actual_signers: HashSet<Pubkey> =
        message.account_keys[..required].iter().copied().collect();
    if actual_signers != expected_signers {
        return Err("transaction has unexpected required signers".into());
    }
    let message_bytes = message.serialize();
    for (key, signature) in message.account_keys[..required].iter().zip(&tx.signatures) {
        if *signature != solana_sdk::signature::Signature::default()
            && !signature.verify(key.as_ref(), &message_bytes)
        {
            return Err(format!("invalid existing signature from {key}"));
        }
    }
    println!("program={program}\nmint={mint}\naction={action}\nold_guardian={old_guardian}\nnew_guardian={guardian}\nnew_recovery_1={}\nnew_recovery_2={}\nnew_recovery_3={}\nrequired_signers={}",
        recovery[0], recovery[1], recovery[2], message.account_keys[..required].iter().map(ToString::to_string).collect::<Vec<_>>().join(","));
    Ok(())
}

fn require_live_blockhash(rpc: &RpcClient, tx: &Transaction) -> Result<(), String> {
    if !rpc
        .is_blockhash_valid(&tx.message.recent_blockhash, CommitmentConfig::confirmed())
        .map_err(|e| e.to_string())?
    {
        return Err(
            "transaction blockhash expired; prepare again and collect every signature again".into(),
        );
    }
    Ok(())
}

fn require_live_role_window(
    rpc: &RpcClient,
    tx: &Transaction,
    current: &[u8],
) -> Result<(), String> {
    let data = &tx.message.instructions[0].data;
    if data[0] == 5 && current[243] != 0 {
        return Err("recovery pending; veto or finalize before rotation".into());
    }
    if data[0] == 6 {
        if current[243] != 0 {
            return Err("another recovery is already pending".into());
        }
        let slot = rpc
            .get_slot_with_commitment(CommitmentConfig::confirmed())
            .map_err(|e| e.to_string())?;
        let deadline = u64_at(data, 137);
        let max_deadline = slot
            .checked_add(u64_at(current, 227))
            .ok_or("recovery deadline overflow")?;
        if deadline < slot || deadline > max_deadline {
            return Err("recovery deadline is outside the onchain window; prepare again".into());
        }
    }
    Ok(())
}
fn roles_data(guardian: Pubkey, recovery: [Pubkey; 3]) -> Vec<u8> {
    let mut data = guardian.to_bytes().to_vec();
    for key in recovery {
        data.extend_from_slice(key.as_ref());
    }
    data
}
fn changed_role_accounts(
    current: &[u8],
    guardian: Pubkey,
    recovery: [Pubkey; 3],
) -> Vec<AccountMeta> {
    let old =
        [35, 131, 163, 195].map(|offset| Pubkey::try_from(&current[offset..offset + 32]).unwrap());
    [guardian, recovery[0], recovery[1], recovery[2]]
        .into_iter()
        .zip(old)
        .filter_map(|(new, old)| (new != old).then_some(AccountMeta::new_readonly(new, true)))
        .collect()
}

fn rotation_role_accounts(
    current: &[u8],
    guardian: Pubkey,
    recovery: [Pubkey; 3],
    consent: Option<Pubkey>,
) -> Vec<AccountMeta> {
    let mut accounts = changed_role_accounts(current, guardian, recovery);
    let previous =
        [131, 163, 195].map(|offset| Pubkey::try_from(&current[offset..offset + 32]).unwrap());
    if recovery != previous {
        let admin = Pubkey::try_from(&current[3..35]).unwrap();
        accounts.push(AccountMeta::new_readonly(consent.unwrap_or(admin), true));
    }
    accounts
}

fn validate_rotation_request(
    current: &[u8],
    first_council: Pubkey,
    recovery: [Pubkey; 3],
    consent: Option<Pubkey>,
) -> Result<(), String> {
    if current[243] != 0 {
        return Err("recovery pending; veto or finalize before rotation".into());
    }
    let previous = [
        pubkey_at(current, 131)?,
        pubkey_at(current, 163)?,
        pubkey_at(current, 195)?,
    ];
    if !previous.contains(&first_council) {
        return Err("rotation signer is not a current recovery key".into());
    }
    if recovery == previous {
        if consent.is_some() {
            return Err("consent signer is unnecessary when council is unchanged".into());
        }
        return Ok(());
    }
    let admin = pubkey_at(current, 3)?;
    let selected = consent.unwrap_or(admin);
    if selected != admin && (selected == first_council || !previous.contains(&selected)) {
        return Err("rotation consent must be admin or second current council key".into());
    }
    Ok(())
}

fn require_program_final(rpc: &RpcClient, program: Pubkey) -> Result<(), String> {
    let get = |key: Pubkey| {
        rpc.get_account_with_commitment(&key, CommitmentConfig::finalized())
            .map_err(|e| e.to_string())?
            .value
            .ok_or_else(|| format!("{key} not found at finalized commitment"))
    };
    let account = get(program)?;
    let d = &account.data;
    if account.owner != bpf_loader_upgradeable::id()
        || !account.executable
        || d.len() != 36
        || d[..4] != [2, 0, 0, 0]
    {
        return Err("fee guard is not a loader-v3 program".into());
    }
    let programdata = Pubkey::try_from(&d[4..36]).map_err(|e| e.to_string())?;
    if programdata
        != Pubkey::find_program_address(&[program.as_ref()], &bpf_loader_upgradeable::id()).0
    {
        return Err("fee guard ProgramData PDA mismatch".into());
    }
    let account = get(programdata)?;
    let d = &account.data;
    if account.owner != bpf_loader_upgradeable::id()
        || d.len() < 45
        || d[..4] != [3, 0, 0, 0]
        || d[12] != 0
    {
        return Err("fee guard upgrade authority must be removed before init".into());
    }
    println!("fee_guard_upgrade_authority=none");
    Ok(())
}

pub(crate) fn run_args(args: &[String]) -> Result<(), String> {
    if args.len() < 5 {
        return Err("usage: gf-fee RPC PROGRAM MINT check|addresses|roles|status ID|init PAYER ADMIN GUARDIAN DELAY REC1 REC2 REC3 RECOVERY_DELAY|propose ADMIN BPS MAX|propose-confirmed ADMIN BPS MAX|propose-batch ADMIN COUNT START_BPS MAX|propose-batch-send ADMIN COUNT START_BPS MAX [FIRST_ID]|prepare-admin-rotate PAYER_ADDRESS GUARDIAN_ADDRESS NEW_ADMIN_ADDRESS OUTGOING_ADMIN_ADDRESS FILE|prepare-admin-rotate PAYER_ADDRESS GUARDIAN_ADDRESS NEW_ADMIN_ADDRESS COUNCIL_A_ADDRESS COUNCIL_B_ADDRESS FILE|admin-recover-veto PAYER VETOER NONCE|admin-recover-finalize PAYER NONCE|rotate PAYER GUARDIAN COUNCIL NEW_GUARDIAN REC1 REC2 REC3 [NEW_KEYPAIR...]|prepare-rotate PAYER_ADDRESS COUNCIL_ADDRESS NEW_GUARDIAN REC1 REC2 REC3 FILE [SECOND_COUNCIL_ADDRESS]|recover-start PAYER COUNCIL_A COUNCIL_B NEW_GUARDIAN REC1 REC2 REC3 NOT_AFTER [NEW_KEYPAIR...]|prepare-recover-start PAYER_ADDRESS COUNCIL_A_ADDRESS COUNCIL_B NEW_GUARDIAN REC1 REC2 REC3 NOT_AFTER FILE|sign-tx FILE KEYPAIR|submit-tx FILE|recover-veto PAYER GUARDIAN NONCE|recover-finalize PAYER NONCE|execute PAYER ID|return-propose ADMIN RECIPIENT|return-status|return-ack GUARDIAN NONCE RECIPIENT DEADLINE|return-cancel VETOER|return-execute PAYER RECIPIENT".into());
    }
    let rpc = RpcClient::new(&args[1]);
    let program = parse(&args[2])?;
    let mint = parse(&args[3])?;
    let cfg = config(program, mint);
    let auth = authority(program, mint);
    match args[4].as_str() {
        "check" if args.len() == 5 => require_program_final(&rpc, program)?,
        "addresses" if args.len() == 5 => {
            println!("config={cfg}\nauthority={auth}");
        }
        "mint-fee-authority" if args.len() == 5 => {
            let account = rpc
                .get_account_with_commitment(&mint, CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?
                .value
                .ok_or("mint not yet confirmed")?;
            if account.owner != spl_token_2022_id() {
                return Err("mint is not Token-2022".into());
            }
            let state =
                StateWithExtensions::<Mint>::unpack(&account.data).map_err(|e| e.to_string())?;
            let fee = state
                .get_extension::<TransferFeeConfig>()
                .map_err(|e| e.to_string())?;
            match Option::<Pubkey>::from(fee.transfer_fee_config_authority) {
                Some(key) => println!("fee_authority={key}"),
                None => println!("fee_authority=none"),
            }
        }
        "roles" | "roles-confirmed" if args.len() == 5 => {
            let d = if args[4] == "roles-confirmed" {
                let account = rpc
                    .get_account_with_commitment(&cfg, CommitmentConfig::confirmed())
                    .map_err(|e| e.to_string())?
                    .value
                    .ok_or("fee config not yet confirmed")?;
                if account.owner != program || account.data.len() != 412 || account.data[0] != 0xE1
                {
                    return Err("invalid fee config".into());
                }
                account.data
            } else {
                fee_config_data(&rpc, program, cfg)?
            };
            let key = |offset| Pubkey::try_from(&d[offset..offset + 32]).unwrap();
            println!("admin={}\nguardian={}\nrecovery_1={}\nrecovery_2={}\nrecovery_3={}\nauthority_epoch={}\nexecution_epoch={}\nnext_recovery_nonce={}\npending_active={}\npending_nonce={}\npending_ready_slot={}\npending_guardian={}",
                key(3), key(35), key(131), key(163), key(195), u64_at(&d,388), u64_at(&d,123), u64_at(&d,235), d[243] != 0, u64_at(&d,244), u64_at(&d,252), key(260));
        }
        "status" | "status-confirmed" if args.len() == 6 => {
            let id: u64 = args[5].parse::<u64>().map_err(|e| e.to_string())?;
            let commitment = if args[4] == "status-confirmed" {
                CommitmentConfig::confirmed()
            } else {
                CommitmentConfig::finalized()
            };
            let account = rpc
                .get_account_with_commitment(&proposal(program, cfg, id), commitment)
                .map_err(|e| e.to_string())?
                .value
                .ok_or("fee proposal not yet visible at requested commitment")?;
            if account.owner != program || account.data.len() != 77 || account.data[0] != 0xE2 {
                return Err("invalid fee proposal".into());
            }
            let d = account.data;
            println!("status={}\nid={}\nbasis_points={}\nmaximum_fee={}\neta_slot={}\nack_expiry_slot={}\nexpected_execution_epoch={}", d[2], u64_at(&d,35), u16::from_le_bytes(d[43..45].try_into().unwrap()), u64_at(&d,45), u64_at(&d,53), u64_at(&d,61), u64_at(&d,69));
        }
        "init" if args.len() == 13 => {
            require_program_final(&rpc, program)?;
            let payer = keypair(&args[5])?;
            let admin = keypair(&args[6])?;
            let guardian = parse(&args[7])?;
            let delay: u64 = args[8].parse::<u64>().map_err(|e| e.to_string())?;
            let recovery = [parse(&args[9])?, parse(&args[10])?, parse(&args[11])?];
            let recovery_delay: u64 = args[12].parse::<u64>().map_err(|e| e.to_string())?;
            if delay < 300 || recovery_delay < 3000 || recovery_delay < delay {
                return Err(
                    "delay must be >=300 slots; recovery delay must be >=3000 slots and >= delay"
                        .into(),
                );
            }
            let mut data = vec![0];
            data.extend_from_slice(&delay.to_le_bytes());
            for key in recovery {
                data.extend_from_slice(key.as_ref());
            }
            data.extend_from_slice(&recovery_delay.to_le_bytes());
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new_readonly(guardian, false),
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(auth, false),
                    AccountMeta::new(mint, false),
                    AccountMeta::new_readonly(spl_token_2022_id(), false),
                    AccountMeta::new_readonly(system_program::id(), false),
                ],
                data,
            };
            send(&rpc, &payer, Some(&admin), ix)?;
        }
        "propose" | "propose-confirmed" if args.len() == 8 => {
            let admin = keypair(&args[5])?;
            let bps: u16 = args[6].parse::<u16>().map_err(|e| e.to_string())?;
            let max: u64 = args[7].parse::<u64>().map_err(|e| e.to_string())?;
            let data = fee_config_data(&rpc, program, cfg)?;
            let id = u64_at(&data, 107);
            let ix = propose_instruction(program, cfg, admin.pubkey(), id, bps, max);
            if args[4] == "propose-confirmed" {
                let confirmed_rpc =
                    RpcClient::new_with_commitment(&args[1], CommitmentConfig::confirmed());
                send(&confirmed_rpc, &admin, None, ix)?;
            } else {
                send(&rpc, &admin, None, ix)?;
            }
            println!("proposal_id={id}");
        }
        // Benchmark helper: create several real proposals in a single localnet
        // transaction so the guardian receives account events as a burst.
        "propose-batch" | "propose-batch-send"
            if args.len() == 9 || (args[4] == "propose-batch-send" && args.len() == 10) =>
        {
            let admin = keypair(&args[5])?;
            let count: u64 = args[6]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            if !(1..=6).contains(&count) {
                return Err("batch count must be between 1 and 6".into());
            }
            let start_bps: u16 = args[7]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            let max: u64 = args[8]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            if u64::from(start_bps) + count - 1 > 10_000 {
                return Err("batch basis points exceed 10000".into());
            }
            let first = if args.len() == 10 {
                args[9]
                    .parse()
                    .map_err(|e: std::num::ParseIntError| e.to_string())?
            } else {
                let data = fee_config_data(&rpc, program, cfg)?;
                u64_at(&data, 107)
            };
            let mut instructions = Vec::with_capacity(count as usize);
            for offset in 0..count {
                let id = first.checked_add(offset).ok_or("proposal ID overflow")?;
                instructions.push(propose_instruction(
                    program,
                    cfg,
                    admin.pubkey(),
                    id,
                    start_bps + offset as u16,
                    max,
                ));
            }
            let hash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &instructions,
                Some(&admin.pubkey()),
                &[&admin],
                hash,
            );
            let signature = if args[4] == "propose-batch-send" {
                rpc.send_transaction_with_config(
                    &tx,
                    RpcSendTransactionConfig {
                        preflight_commitment: Some(CommitmentConfig::confirmed().commitment),
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())?
            } else {
                rpc.send_and_confirm_transaction(&tx)
                    .map_err(|e| e.to_string())?
            };
            println!("signature={signature}\nfirst_proposal_id={first}\ncount={count}");
        }
        "prepare-admin-rotate" if args.len() == 10 || args.len() == 11 => {
            let current = fee_config_data(&rpc, program, cfg)?;
            let payer = parse(&args[5])?;
            let guardian = parse(&args[6])?;
            let incoming = parse(&args[7])?;
            let authorizer_a = parse(&args[8])?;
            let (authorizer_b, path) = if args.len() == 11 {
                (Some(parse(&args[9])?), args[10].as_str())
            } else {
                (None, args[9].as_str())
            };
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(guardian, true),
                AccountMeta::new_readonly(incoming, true),
                AccountMeta::new_readonly(authorizer_a, true),
            ];
            if let Some(second) = authorizer_b {
                accounts.push(AccountMeta::new_readonly(second, true));
            }
            let mut data = vec![9];
            data.extend_from_slice(incoming.as_ref());
            data.extend_from_slice(&u64_at(&current, 388).to_le_bytes());
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            let deadline = now
                .checked_add(u64_at(&current, 227).min(600))
                .ok_or("deadline overflow")?;
            data.extend_from_slice(&deadline.to_le_bytes());
            prepare_transaction(
                &rpc,
                payer,
                Instruction {
                    program_id: program,
                    accounts,
                    data,
                },
                path,
                program,
                mint,
                &current,
            )?;
        }
        "prepare-rotate" if args.len() == 12 || args.len() == 13 => {
            let current = fee_config_data(&rpc, program, cfg)?;
            let payer = parse(&args[5])?;
            let guardian = pubkey_at(&current, 35)?;
            let council = parse(&args[6])?;
            let new_guardian = parse(&args[7])?;
            let recovery = [parse(&args[8])?, parse(&args[9])?, parse(&args[10])?];
            let consent = args.get(12).map(|value| parse(value)).transpose()?;
            validate_rotation_request(&current, council, recovery, consent)?;
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(guardian, true),
                AccountMeta::new_readonly(council, true),
            ];
            accounts.extend(rotation_role_accounts(
                &current,
                new_guardian,
                recovery,
                consent,
            ));
            let data = [&[5][..], &roles_data(new_guardian, recovery)].concat();
            prepare_transaction(
                &rpc,
                payer,
                Instruction {
                    program_id: program,
                    accounts,
                    data,
                },
                &args[11],
                program,
                mint,
                &current,
            )?;
        }
        "prepare-recover-start" if args.len() == 14 => {
            let current = fee_config_data(&rpc, program, cfg)?;
            let payer = parse(&args[5])?;
            let council_a = parse(&args[6])?;
            let council_b = parse(&args[7])?;
            let new_guardian = parse(&args[8])?;
            let recovery = [parse(&args[9])?, parse(&args[10])?, parse(&args[11])?];
            let deadline: u64 = args[12].parse::<u64>().map_err(|e| e.to_string())?;
            let nonce = u64_at(&current, 235);
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(council_a, true),
                AccountMeta::new_readonly(council_b, true),
            ];
            accounts.extend(changed_role_accounts(&current, new_guardian, recovery));
            let mut data = vec![6];
            data.extend_from_slice(&roles_data(new_guardian, recovery));
            data.extend_from_slice(&nonce.to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            prepare_transaction(
                &rpc,
                payer,
                Instruction {
                    program_id: program,
                    accounts,
                    data,
                },
                &args[13],
                program,
                mint,
                &current,
            )?;
        }
        "sign-tx" if args.len() == 7 => {
            let mut tx = read_transaction(&args[5])?;
            let current = fee_config_data(&rpc, program, cfg)?;
            inspect_role_transaction(&tx, program, mint, &current)?;
            require_live_blockhash(&rpc, &tx)?;
            require_live_role_window(&rpc, &tx, &current)?;
            let signer = keypair(&args[6])?;
            let required = tx.message.header.num_required_signatures as usize;
            if !tx.message.account_keys[..required].contains(&signer.pubkey()) {
                return Err("keypair is not a required signer for this transaction".into());
            }
            let blockhash = tx.message.recent_blockhash;
            tx.try_partial_sign(&[&signer], blockhash)
                .map_err(|e| e.to_string())?;
            write_transaction(&args[5], &tx)?;
            println!("signed_by={}\nfile={}", signer.pubkey(), args[5]);
        }
        "submit-tx" if args.len() == 6 => {
            let tx = read_transaction(&args[5])?;
            let current = fee_config_data(&rpc, program, cfg)?;
            inspect_role_transaction(&tx, program, mint, &current)?;
            tx.verify()
                .map_err(|e| format!("missing or invalid signature: {e}"))?;
            require_live_blockhash(&rpc, &tx)?;
            require_live_role_window(&rpc, &tx, &current)?;
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}");
        }
        "rotate" if args.len() >= 12 => {
            let payer = keypair(&args[5])?;
            let guardian = keypair(&args[6])?;
            let council = keypair(&args[7])?;
            let new_guardian = parse(&args[8])?;
            let recovery = [parse(&args[9])?, parse(&args[10])?, parse(&args[11])?];
            let accepted = args[12..]
                .iter()
                .map(|path| keypair(path))
                .collect::<Result<Vec<_>, _>>()?;
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(guardian.pubkey(), true),
                AccountMeta::new_readonly(council.pubkey(), true),
            ];
            let current = fee_config_data(&rpc, program, cfg)?;
            let admin = pubkey_at(&current, 3)?;
            let old_recovery = [
                pubkey_at(&current, 131)?,
                pubkey_at(&current, 163)?,
                pubkey_at(&current, 195)?,
            ];
            let consent = if recovery != old_recovery {
                accepted
                    .iter()
                    .map(|signer| signer.pubkey())
                    .find(|key| *key == admin)
                    .or_else(|| {
                        accepted
                            .iter()
                            .map(|signer| signer.pubkey())
                            .find(|key| *key != council.pubkey() && old_recovery.contains(key))
                    })
                    .or_else(|| (payer.pubkey() == admin).then_some(admin))
            } else {
                None
            };
            if recovery != old_recovery && consent.is_none() {
                return Err("council change needs admin or second current council keypair".into());
            }
            validate_rotation_request(&current, council.pubkey(), recovery, consent)?;
            accounts.extend(rotation_role_accounts(
                &current,
                new_guardian,
                recovery,
                consent,
            ));
            let data = [&[5][..], &roles_data(new_guardian, recovery)].concat();
            let required: HashSet<Pubkey> = accounts
                .iter()
                .filter(|account| account.is_signer)
                .map(|account| account.pubkey)
                .collect();
            let mut signers = vec![&guardian, &council];
            signers.extend(
                accepted
                    .iter()
                    .filter(|signer| required.contains(&signer.pubkey())),
            );
            send_many(
                &rpc,
                &payer,
                &signers,
                Instruction {
                    program_id: program,
                    accounts,
                    data,
                },
            )?;
        }
        "recover-start" if args.len() >= 13 => {
            let payer = keypair(&args[5])?;
            let council_a = keypair(&args[6])?;
            let council_b = keypair(&args[7])?;
            let new_guardian = parse(&args[8])?;
            let recovery = [parse(&args[9])?, parse(&args[10])?, parse(&args[11])?];
            let deadline: u64 = args[12].parse::<u64>().map_err(|e| e.to_string())?;
            let current = fee_config_data(&rpc, program, cfg)?;
            let nonce = u64_at(&current, 235);
            let accepted = args[13..]
                .iter()
                .map(|path| keypair(path))
                .collect::<Result<Vec<_>, _>>()?;
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(council_a.pubkey(), true),
                AccountMeta::new_readonly(council_b.pubkey(), true),
            ];
            accounts.extend(changed_role_accounts(&current, new_guardian, recovery));
            let mut data = vec![6];
            data.extend_from_slice(&roles_data(new_guardian, recovery));
            data.extend_from_slice(&nonce.to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            let mut signers = vec![&council_a, &council_b];
            signers.extend(accepted.iter());
            send_many(
                &rpc,
                &payer,
                &signers,
                Instruction {
                    program_id: program,
                    accounts,
                    data,
                },
            )?;
            println!("recovery_nonce={nonce}");
        }
        "recover-veto" if args.len() == 8 => {
            let payer = keypair(&args[5])?;
            let guardian = keypair(&args[6])?;
            let nonce: u64 = args[7].parse::<u64>().map_err(|e| e.to_string())?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(guardian.pubkey(), true),
                ],
                data: [&[7][..], &nonce.to_le_bytes()].concat(),
            };
            send(&rpc, &payer, Some(&guardian), ix)?;
        }
        "recover-finalize" if args.len() == 7 => {
            let payer = keypair(&args[5])?;
            let nonce: u64 = args[6].parse::<u64>().map_err(|e| e.to_string())?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![AccountMeta::new(cfg, false)],
                data: [&[8][..], &nonce.to_le_bytes()].concat(),
            };
            send(&rpc, &payer, None, ix)?;
        }
        "admin-recover-veto" if args.len() == 8 => {
            let payer = keypair(&args[5])?;
            let vetoer = keypair(&args[6])?;
            let nonce: u64 = args[7].parse::<u64>().map_err(|e| e.to_string())?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(vetoer.pubkey(), true),
                ],
                data: [&[10][..], &nonce.to_le_bytes()].concat(),
            };
            send(&rpc, &payer, Some(&vetoer), ix)?;
        }
        "admin-recover-finalize" if args.len() == 7 => {
            let payer = keypair(&args[5])?;
            let nonce: u64 = args[6].parse::<u64>().map_err(|e| e.to_string())?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![AccountMeta::new(cfg, false)],
                data: [&[11][..], &nonce.to_le_bytes()].concat(),
            };
            send(&rpc, &payer, None, ix)?;
        }
        "execute" if args.len() == 7 => {
            let payer = keypair(&args[5])?;
            let id: u64 = args[6].parse::<u64>().map_err(|e| e.to_string())?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new(proposal(program, cfg, id), false),
                    AccountMeta::new_readonly(auth, false),
                    AccountMeta::new(mint, false),
                    AccountMeta::new_readonly(spl_token_2022_id(), false),
                ],
                data: vec![4],
            };
            // The default client preflights against a finalized bank. Near the
            // ETA this can be dozens of slots behind the confirmed state, even
            // though execution is already valid. The program still checks the
            // live Clock and Ack expiry on chain.
            let execution_rpc =
                RpcClient::new_with_commitment(&args[1], CommitmentConfig::confirmed());
            send(&execution_rpc, &payer, None, ix)?;
        }
        "return-propose" if args.len() == 7 => {
            let admin = keypair(&args[5])?;
            let recipient = parse(&args[6])?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new_readonly(cfg, false),
                    AccountMeta::new(return_plan(program, cfg), false),
                    AccountMeta::new_readonly(auth, false),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new_readonly(system_program::id(), false),
                ],
                data: [&[12][..], recipient.as_ref()].concat(),
            };
            send(&rpc, &admin, None, ix)?;
        }
        "return-status" if args.len() == 5 => {
            let account = rpc
                .get_account_with_commitment(
                    &return_plan(program, cfg),
                    CommitmentConfig::confirmed(),
                )
                .map_err(|e| e.to_string())?
                .value
                .ok_or("fee return plan not yet visible")?;
            let d = account.data;
            if account.owner != program || d.len() != 107 || d[0] != 0xE3 {
                return Err("invalid fee return plan".into());
            }
            println!("status={}\nrecipient={}\nnonce={}\neta_slot={}\nack_expiry_slot={}\nauthority_epoch={}\nexecution_epoch={}",
                d[2], Pubkey::try_from(&d[35..67]).unwrap(), u64_at(&d,67), u64_at(&d,75), u64_at(&d,83), u64_at(&d,91), u64_at(&d,99));
        }
        "return-ack" if args.len() == 9 => {
            let guardian = keypair(&args[5])?;
            let nonce: u64 = args[6].parse::<u64>().map_err(|e| e.to_string())?;
            let recipient = parse(&args[7])?;
            let deadline: u64 = args[8].parse::<u64>().map_err(|e| e.to_string())?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new_readonly(guardian.pubkey(), true),
                    AccountMeta::new_readonly(cfg, false),
                    AccountMeta::new(return_plan(program, cfg), false),
                ],
                data: [
                    &[13][..],
                    &nonce.to_le_bytes(),
                    recipient.as_ref(),
                    &deadline.to_le_bytes(),
                ]
                .concat(),
            };
            send(&rpc, &guardian, None, ix)?;
        }
        "return-cancel" if args.len() == 6 => {
            let vetoer = keypair(&args[5])?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new_readonly(vetoer.pubkey(), true),
                    AccountMeta::new_readonly(cfg, false),
                    AccountMeta::new(return_plan(program, cfg), false),
                ],
                data: vec![14],
            };
            send(&rpc, &vetoer, None, ix)?;
        }
        "return-execute" if args.len() == 7 => {
            let payer = keypair(&args[5])?;
            let recipient = keypair(&args[6])?;
            let ix = Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new(return_plan(program, cfg), false),
                    AccountMeta::new_readonly(auth, false),
                    AccountMeta::new(mint, false),
                    AccountMeta::new_readonly(recipient.pubkey(), true),
                    AccountMeta::new_readonly(spl_token_2022_id(), false),
                ],
                data: vec![15],
            };
            let confirmed_rpc =
                RpcClient::new_with_commitment(&args[1], CommitmentConfig::confirmed());
            send(&confirmed_rpc, &payer, Some(&recipient), ix)?;
        }
        _ => return Err("unknown gf-fee command or incorrect arguments".into()),
    }
    Ok(())
}

fn spl_token_2022_id() -> Pubkey {
    solana_sdk::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
}

fn main() {
    if let Err(error) = run_args(&std::env::args().collect::<Vec<_>>()) {
        eprintln!("gf-fee: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_data(admin: Pubkey, guardian: Pubkey, recovery: [Pubkey; 3]) -> Vec<u8> {
        let mut data = vec![0; 412];
        data[0] = 0xe1;
        data[3..35].copy_from_slice(admin.as_ref());
        data[35..67].copy_from_slice(guardian.as_ref());
        for (index, key) in recovery.iter().enumerate() {
            data[131 + index * 32..163 + index * 32].copy_from_slice(key.as_ref());
        }
        data
    }

    #[test]
    fn council_rotation_accepts_admin_or_second_council_member() {
        let admin = Pubkey::new_unique();
        let guardian = Pubkey::new_unique();
        let old = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let current = config_data(admin, guardian, old);
        let new = [old[0], Pubkey::new_unique(), Pubkey::new_unique()];
        let rotate = rotation_role_accounts(&current, guardian, new, None);
        assert!(rotate
            .iter()
            .any(|account| account.pubkey == admin && account.is_signer));
        assert!(rotate
            .iter()
            .any(|account| account.pubkey == new[1] && account.is_signer));
        assert!(rotate
            .iter()
            .any(|account| account.pubkey == new[2] && account.is_signer));
        let majority = rotation_role_accounts(&current, guardian, new, Some(old[1]));
        assert!(majority
            .iter()
            .any(|account| account.pubkey == old[1] && account.is_signer));
        assert!(!majority.iter().any(|account| account.pubkey == admin));
        assert!(validate_rotation_request(&current, old[0], new, Some(old[1])).is_ok());
        assert!(validate_rotation_request(&current, old[0], new, Some(old[0])).is_err());
        assert!(
            validate_rotation_request(&current, old[0], new, Some(Pubkey::new_unique())).is_err()
        );
        assert!(validate_rotation_request(&current, old[0], old, Some(admin)).is_err());
        let mut pending = current.clone();
        pending[243] = 1;
        assert!(validate_rotation_request(&pending, old[0], new, Some(admin)).is_err());
        let recovery = changed_role_accounts(&current, guardian, new);
        assert!(!recovery.iter().any(|account| account.pubkey == admin));
        assert!(
            !rotation_role_accounts(&current, Pubkey::new_unique(), old, None)
                .iter()
                .any(|account| account.pubkey == admin)
        );
    }

    #[test]
    fn rotate_file_accepts_independent_signatures_and_rejects_tampering() {
        let program = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let cfg = config(program, mint);
        let payer = Keypair::new();
        let guardian = Keypair::new();
        let council = Keypair::new();
        let new_guardian = Keypair::new();
        let rec = [council.pubkey(), Pubkey::new_unique(), Pubkey::new_unique()];
        let current = config_data(Pubkey::new_unique(), guardian.pubkey(), rec);
        let mut accounts = vec![
            AccountMeta::new(cfg, false),
            AccountMeta::new_readonly(guardian.pubkey(), true),
            AccountMeta::new_readonly(council.pubkey(), true),
        ];
        accounts.extend(changed_role_accounts(&current, new_guardian.pubkey(), rec));
        let ix = Instruction {
            program_id: program,
            accounts,
            data: [&[5][..], &roles_data(new_guardian.pubkey(), rec)].concat(),
        };
        let mut message = Message::new(&[ix], Some(&payer.pubkey()));
        message.recent_blockhash = solana_sdk::hash::Hash::new_unique();
        let mut tx = Transaction::new_unsigned(message);
        inspect_role_transaction(&tx, program, mint, &current).unwrap();
        assert!(inspect_role_transaction(&tx, program, Pubkey::new_unique(), &current).is_err());
        for signer in [&payer, &guardian, &council, &new_guardian] {
            tx = serde_json::from_slice(&serde_json::to_vec(&tx).unwrap()).unwrap();
            let hash = tx.message.recent_blockhash;
            tx.try_partial_sign(&[signer], hash).unwrap();
            inspect_role_transaction(&tx, program, mint, &current).unwrap();
        }
        tx.verify().unwrap();
        let mut tampered = tx.clone();
        tampered.message.instructions[0].data[1] ^= 1;
        assert!(inspect_role_transaction(&tampered, program, mint, &current).is_err());
        let extra =
            solana_sdk::system_instruction::transfer(&payer.pubkey(), &Pubkey::new_unique(), 1);
        let ix = Instruction {
            program_id: program,
            accounts: vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(guardian.pubkey(), true),
                AccountMeta::new_readonly(council.pubkey(), true),
                AccountMeta::new_readonly(new_guardian.pubkey(), true),
            ],
            data: [&[5][..], &roles_data(new_guardian.pubkey(), rec)].concat(),
        };
        let extra_tx = Transaction::new_unsigned(Message::new(&[ix, extra], Some(&payer.pubkey())));
        assert!(inspect_role_transaction(&extra_tx, program, mint, &current).is_err());

        let new_recovery = [rec[0], Pubkey::new_unique(), Pubkey::new_unique()];
        let mut majority_accounts = vec![
            AccountMeta::new(cfg, false),
            AccountMeta::new_readonly(guardian.pubkey(), true),
            AccountMeta::new_readonly(council.pubkey(), true),
        ];
        majority_accounts.extend(rotation_role_accounts(
            &current,
            guardian.pubkey(),
            new_recovery,
            Some(rec[1]),
        ));
        let majority_ix = Instruction {
            program_id: program,
            accounts: majority_accounts.clone(),
            data: [&[5][..], &roles_data(guardian.pubkey(), new_recovery)].concat(),
        };
        let majority_tx =
            Transaction::new_unsigned(Message::new(&[majority_ix], Some(&payer.pubkey())));
        inspect_role_transaction(&majority_tx, program, mint, &current).unwrap();
        *majority_accounts.last_mut().unwrap() =
            AccountMeta::new_readonly(Pubkey::new_unique(), true);
        let rogue_ix = Instruction {
            program_id: program,
            accounts: majority_accounts,
            data: [&[5][..], &roles_data(guardian.pubkey(), new_recovery)].concat(),
        };
        let rogue_tx = Transaction::new_unsigned(Message::new(&[rogue_ix], Some(&payer.pubkey())));
        assert!(inspect_role_transaction(&rogue_tx, program, mint, &current).is_err());
    }

    #[test]
    fn recovery_file_binds_current_nonce_and_two_council_signers() {
        let program = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let cfg = config(program, mint);
        let payer = Keypair::new();
        let rec = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let guardian = Pubkey::new_unique();
        let new_guardian = Pubkey::new_unique();
        let current = config_data(Pubkey::new_unique(), guardian, rec);
        let mut accounts = vec![
            AccountMeta::new(cfg, false),
            AccountMeta::new_readonly(rec[0], true),
            AccountMeta::new_readonly(rec[1], true),
        ];
        accounts.extend(changed_role_accounts(&current, new_guardian, rec));
        let mut data = vec![6];
        data.extend_from_slice(&roles_data(new_guardian, rec));
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&100u64.to_le_bytes());
        let tx = Transaction::new_unsigned(Message::new(
            &[Instruction {
                program_id: program,
                accounts,
                data,
            }],
            Some(&payer.pubkey()),
        ));
        inspect_role_transaction(&tx, program, mint, &current).unwrap();
        let mut changed = current.clone();
        changed[235..243].copy_from_slice(&1u64.to_le_bytes());
        assert!(inspect_role_transaction(&tx, program, mint, &changed).is_err());
        let mut wrong = tx.clone();
        wrong.message.instructions[0].accounts[2] = wrong.message.instructions[0].accounts[1];
        assert!(inspect_role_transaction(&wrong, program, mint, &current).is_err());
    }

    #[test]
    fn admin_rotation_file_binds_epoch_roles_and_exact_signers() {
        let program = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let cfg = config(program, mint);
        let payer = Keypair::new();
        let admin = Pubkey::new_unique();
        let guardian = Pubkey::new_unique();
        let incoming = Pubkey::new_unique();
        let council = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let mut current = config_data(admin, guardian, council);
        current[388..396].copy_from_slice(&7u64.to_le_bytes());
        let transaction = |authorizers: &[Pubkey], epoch: u64| {
            let mut data = vec![9];
            data.extend_from_slice(incoming.as_ref());
            data.extend_from_slice(&epoch.to_le_bytes());
            data.extend_from_slice(&600u64.to_le_bytes());
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new_readonly(guardian, true),
                AccountMeta::new_readonly(incoming, true),
            ];
            accounts.extend(
                authorizers
                    .iter()
                    .map(|key| AccountMeta::new_readonly(*key, true)),
            );
            Transaction::new_unsigned(Message::new(
                &[Instruction {
                    program_id: program,
                    accounts,
                    data,
                }],
                Some(&payer.pubkey()),
            ))
        };
        inspect_role_transaction(&transaction(&[admin], 7), program, mint, &current).unwrap();
        inspect_role_transaction(&transaction(&council[..2], 7), program, mint, &current).unwrap();
        assert!(
            inspect_role_transaction(&transaction(&[council[0]], 7), program, mint, &current)
                .is_err()
        );
        assert!(
            inspect_role_transaction(&transaction(&[admin], 6), program, mint, &current).is_err()
        );
        assert!(inspect_role_transaction(
            &transaction(&[council[0], council[0]], 7),
            program,
            mint,
            &current
        )
        .is_err());
        current[243] = 1;
        assert!(
            inspect_role_transaction(&transaction(&[admin], 7), program, mint, &current).is_err()
        );
    }
}
