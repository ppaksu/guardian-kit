use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    account::Account,
    bpf_loader_upgradeable,
    commitment_config::CommitmentConfig,
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    message::Message,
    pubkey::Pubkey,
    sanitize::Sanitize,
    signature::{read_keypair_file, Keypair, Signer},
    system_program, sysvar,
    transaction::Transaction,
};
use std::{fs, path::Path, str::FromStr};

#[path = "common/secure_file.rs"]
mod secure_file;

const CONFIG_LEN: usize = 452;
const PROPOSAL_LEN: usize = 211;
const RETURN_LEN: usize = 107;

fn parse_key(value: &str) -> Result<Pubkey, String> {
    Pubkey::from_str(value).map_err(|error| error.to_string())
}

fn load_keypair(path: &str) -> Result<Keypair, String> {
    read_keypair_file(path).map_err(|error| error.to_string())
}

fn send(
    rpc: &RpcClient,
    payer: &Keypair,
    other: Option<&Keypair>,
    instruction: Instruction,
) -> Result<(), String> {
    send_with_budget(rpc, payer, other, instruction, false)
}

fn send_with_budget(
    rpc: &RpcClient,
    payer: &Keypair,
    other: Option<&Keypair>,
    instruction: Instruction,
    large_buffer: bool,
) -> Result<(), String> {
    let blockhash = rpc
        .get_latest_blockhash()
        .map_err(|error| error.to_string())?;
    let signers: Vec<&Keypair> = if let Some(other) = other {
        vec![payer, other]
    } else {
        vec![payer]
    };
    let mut instructions = Vec::with_capacity(2);
    if large_buffer {
        // Buffer hashing and the loader-v3 CPI can exceed the default 200k CU.
        instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(1_400_000));
    }
    instructions.push(instruction);
    let transaction = Transaction::new_signed_with_payer(
        &instructions,
        Some(&payer.pubkey()),
        &signers,
        blockhash,
    );
    let signature = rpc
        .send_and_confirm_transaction(&transaction)
        .map_err(|error| error.to_string())?;
    println!("signature={signature}");
    Ok(())
}

fn send_many(
    rpc: &RpcClient,
    payer: &Keypair,
    others: &[&Keypair],
    instruction: Instruction,
) -> Result<(), String> {
    let blockhash = rpc
        .get_latest_blockhash()
        .map_err(|error| error.to_string())?;
    let mut signers = vec![payer];
    for signer in others {
        if !signers
            .iter()
            .any(|existing| existing.pubkey() == signer.pubkey())
        {
            signers.push(*signer);
        }
    }
    let transaction = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &signers,
        blockhash,
    );
    let signature = rpc
        .send_and_confirm_transaction(&transaction)
        .map_err(|error| error.to_string())?;
    println!("signature={signature}");
    Ok(())
}

fn prepare_tx(
    rpc: &RpcClient,
    payer: Pubkey,
    instruction: Instruction,
    path: &str,
) -> Result<(), String> {
    let blockhash = rpc
        .get_latest_blockhash()
        .map_err(|error| error.to_string())?;
    let mut message = Message::new(&[instruction], Some(&payer));
    message.recent_blockhash = blockhash;
    let transaction = Transaction::new_unsigned(message);
    secure_file::write_new(
        Path::new(path),
        &serde_json::to_vec_pretty(&transaction).map_err(|e| e.to_string())?,
    )?;
    println!("unsigned_transaction={path}\nrecent_blockhash={blockhash}");
    Ok(())
}

fn write_signed_transaction(path: &str, transaction: &Transaction) -> Result<(), String> {
    secure_file::replace_existing(
        Path::new(path),
        &serde_json::to_vec_pretty(transaction).map_err(|error| error.to_string())?,
    )
}

fn inspect_rotation_tx(
    transaction: &Transaction,
    program: Pubkey,
    target: Pubkey,
) -> Result<(), String> {
    transaction.sanitize().map_err(|error| error.to_string())?;
    let message = &transaction.message;
    if transaction.signatures.len() != message.header.num_required_signatures as usize {
        return Err("transaction signature count does not match required signers".into());
    }
    if message.instructions.len() != 1 {
        return Err("expected exactly one timelock instruction".into());
    }
    let ix = &message.instructions[0];
    if message.account_keys.get(ix.program_id_index as usize) != Some(&program) {
        return Err("transaction has a different timelock program".into());
    }
    let config = Pubkey::find_program_address(&[b"config", target.as_ref()], &program).0;
    if ix
        .accounts
        .first()
        .and_then(|i| message.account_keys.get(*i as usize))
        != Some(&config)
    {
        return Err("transaction has a different target config".into());
    }
    if !matches!(
        (ix.data.first(), ix.data.len()),
        (Some(5), 161) | (Some(6), 177)
    ) {
        return Err("transaction is not a supported role change".into());
    }
    println!(
        "timelock={program}\ntarget={target}\naction={}",
        if ix.data[0] == 5 {
            "normal-rotation"
        } else {
            "delayed-recovery"
        }
    );
    let roles = &ix.data[1..161];
    for (label, offset) in [
        ("new_proposer", 0),
        ("new_guardian", 32),
        ("new_recovery_1", 64),
        ("new_recovery_2", 96),
        ("new_recovery_3", 128),
    ] {
        println!(
            "{label}={}",
            Pubkey::try_from(&roles[offset..offset + 32]).map_err(|e| e.to_string())?
        );
    }
    if ix.data[0] == 6 {
        println!(
            "recovery_nonce={}\nnot_after_slot={}",
            u64::from_le_bytes(ix.data[161..169].try_into().unwrap()),
            u64::from_le_bytes(ix.data[169..177].try_into().unwrap())
        );
    }
    println!(
        "required_signers={}",
        message.account_keys[..message.header.num_required_signatures as usize]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(())
}

fn changed_role_metas(current: &[u8], new_roles: &[Pubkey; 5]) -> Result<Vec<AccountMeta>, String> {
    if current.len() != CONFIG_LEN || current[0] != 0xC1 {
        return Err("invalid timelock config".into());
    }
    let offsets = [3, 35, 115, 147, 179];
    let mut metas = Vec::new();
    for (new, offset) in new_roles.iter().zip(offsets) {
        let old = Pubkey::try_from(&current[offset..offset + 32]).map_err(|e| e.to_string())?;
        if old != *new && !metas.iter().any(|meta: &AccountMeta| meta.pubkey == *new) {
            metas.push(AccountMeta::new_readonly(*new, true));
        }
    }
    Ok(metas)
}

fn rotate_role_metas(current: &[u8], new_roles: &[Pubkey; 5]) -> Result<Vec<AccountMeta>, String> {
    let mut metas = changed_role_metas(current, new_roles)?;
    let old_proposer = Pubkey::try_from(&current[3..35]).map_err(|e| e.to_string())?;
    let proposer_or_recovery_changes = [0, 2, 3, 4].into_iter().any(|index| {
        let offset = [3, 35, 115, 147, 179][index];
        &current[offset..offset + 32] != new_roles[index].as_ref()
    });
    if proposer_or_recovery_changes && !metas.iter().any(|meta| meta.pubkey == old_proposer) {
        metas.push(AccountMeta::new_readonly(old_proposer, true));
    }
    Ok(metas)
}

fn account_bytes(rpc: &RpcClient, key: &Pubkey) -> Result<Vec<u8>, String> {
    rpc.get_account_data(key).map_err(|error| error.to_string())
}

/// Loader-v3 `Program` account -> its ProgramData address. Rejects anything that is not an
/// executable loader-v3 program pointing at the canonical ProgramData PDA, so the caller never
/// inspects a guessed or attacker-supplied account.
pub(crate) fn programdata_of(program_id: &Pubkey, program: &Account) -> Result<Pubkey, String> {
    let d = &program.data;
    if program.owner != bpf_loader_upgradeable::id()
        || !program.executable
        || d.len() != 36
        || d[0..4] != [2, 0, 0, 0]
    {
        return Err(format!("{program_id} is not a loader-v3 program account"));
    }
    let programdata = Pubkey::try_from(&d[4..36]).unwrap();
    let (canonical, _) =
        Pubkey::find_program_address(&[program_id.as_ref()], &bpf_loader_upgradeable::id());
    if programdata != canonical {
        return Err(format!(
            "{program_id} points at non-canonical programdata {programdata}"
        ));
    }
    Ok(programdata)
}

/// Loader-v3 `ProgramData` -> deploy slot, only if the upgrade authority is None (final).
fn final_deploy_slot(programdata: &Account) -> Result<u64, String> {
    let d = &programdata.data;
    if programdata.owner != bpf_loader_upgradeable::id() || d.len() < 45 || d[0..4] != [3, 0, 0, 0]
    {
        return Err("not a loader-v3 programdata account".into());
    }
    let slot = u64::from_le_bytes(d[4..12].try_into().unwrap());
    match d[12] {
        0 => Ok(slot),
        1 => Err(format!(
            "upgrade authority is still {}",
            Pubkey::try_from(&d[13..45]).unwrap()
        )),
        _ => Err("bad programdata authority tag".into()),
    }
}

/// Reads the timelock's own Program/ProgramData at finalized commitment and fails unless its
/// loader-v3 upgrade authority is None. An upgradeable timelock lets that key bypass every policy.
fn require_timelock_final(rpc: &RpcClient, timelock: &Pubkey) -> Result<(), String> {
    let get = |key: &Pubkey| {
        rpc.get_account_with_commitment(key, CommitmentConfig::finalized())
            .map_err(|error| error.to_string())?
            .value
            .ok_or_else(|| format!("{key} not found at finalized commitment"))
    };
    let programdata = programdata_of(timelock, &get(timelock)?)?;
    let slot = final_deploy_slot(&get(&programdata)?)
        .map_err(|error| format!("timelock {timelock} is upgradeable: {error}"))?;
    println!("timelock={timelock}\nprogramdata={programdata}\ndeploy_slot={slot}\nupgrade_authority=none");
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.get(1).map(String::as_str) == Some("sign-tx") {
        if args.len() != 6 {
            return Err("sign-tx requires FILE KEYPAIR EXPECTED_TIMELOCK EXPECTED_TARGET".into());
        }
        let mut tx: Transaction =
            serde_json::from_slice(&fs::read(&args[2]).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        inspect_rotation_tx(&tx, parse_key(&args[4])?, parse_key(&args[5])?)?;
        let signer = load_keypair(&args[3])?;
        if !tx.message.account_keys[..tx.message.header.num_required_signatures as usize]
            .contains(&signer.pubkey())
        {
            return Err("keypair is not a required signer".into());
        }
        let blockhash = tx.message.recent_blockhash;
        tx.try_partial_sign(&[&signer], blockhash)
            .map_err(|e| e.to_string())?;
        write_signed_transaction(&args[2], &tx)?;
        println!("signed_by={}\nfile={}", signer.pubkey(), args[2]);
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("submit-tx") {
        if args.len() != 6 {
            return Err("submit-tx requires RPC_URL FILE EXPECTED_TIMELOCK EXPECTED_TARGET".into());
        }
        let tx: Transaction =
            serde_json::from_slice(&fs::read(&args[3]).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        inspect_rotation_tx(&tx, parse_key(&args[4])?, parse_key(&args[5])?)?;
        tx.verify().map_err(|e| e.to_string())?;
        let rpc = RpcClient::new_with_commitment(&args[2], CommitmentConfig::confirmed());
        let signature = rpc
            .send_and_confirm_transaction(&tx)
            .map_err(|e| e.to_string())?;
        println!("signature={signature}");
        return Ok(());
    }
    if args.len() == 4 && args[1] == "timelock-check" {
        return require_timelock_final(&RpcClient::new(&args[2]), &parse_key(&args[3])?);
    }
    if args.len() < 5 {
        return Err("usage: gfctl <timelock-check|addresses|roles|init|rotate|prepare-rotate|recover-start|prepare-recover-start|recover-veto|recover-finalize|propose|ack|cancel|execute|status|return-propose|return-ack|return-cancel|return-execute|return-status|cleanup-buffer|buffer-hash> RPC_URL TIMELOCK_PROGRAM TARGET_PROGRAM [args...]\n       gfctl sign-tx FILE KEYPAIR EXPECTED_TIMELOCK EXPECTED_TARGET\n       gfctl submit-tx RPC_URL FILE EXPECTED_TIMELOCK EXPECTED_TARGET".into());
    }
    let command = args[1].as_str();
    let rpc = RpcClient::new_with_commitment(&args[2], CommitmentConfig::confirmed());
    let timelock = parse_key(&args[3])?;
    let target = parse_key(&args[4])?;
    let (config, _) = Pubkey::find_program_address(&[b"config", target.as_ref()], &timelock);
    let (authority, _) = Pubkey::find_program_address(&[b"authority", target.as_ref()], &timelock);
    let (programdata, _) =
        Pubkey::find_program_address(&[target.as_ref()], &bpf_loader_upgradeable::id());
    let (return_plan, _) = Pubkey::find_program_address(&[b"return", config.as_ref()], &timelock);

    match command {
        "cleanup-buffer" => {
            if args.len() != 7 {
                return Err("cleanup-buffer requires PAYER_KEYPAIR PROPOSAL_ID".into());
            }
            let payer = load_keypair(&args[5])?;
            let id: u64 = args[6].parse().map_err(|_| "invalid proposal ID")?;
            let config_data = account_bytes(&rpc, &config)?;
            if config_data.len() != CONFIG_LEN || config_data[0] != 0xC2 {
                return Err("guard has not returned authority".into());
            }
            let proposal = Pubkey::find_program_address(
                &[b"proposal", config.as_ref(), &id.to_le_bytes()],
                &timelock,
            )
            .0;
            let p = account_bytes(&rpc, &proposal)?;
            if p.len() != PROPOSAL_LEN
                || p[0] != 0xD1
                || p[2] == 2
                || p[3..35] != config.to_bytes()
                || p[35..43] != id.to_le_bytes()
            {
                return Err("invalid unexecuted proposal".into());
            }
            let buffer = Pubkey::try_from(&p[43..75]).map_err(|e| e.to_string())?;
            let spill = Pubkey::try_from(&p[75..107]).map_err(|e| e.to_string())?;
            send(
                &rpc,
                &payer,
                None,
                Instruction::new_with_bytes(
                    timelock,
                    &[13],
                    vec![
                        AccountMeta::new_readonly(config, false),
                        AccountMeta::new(proposal, false),
                        AccountMeta::new_readonly(authority, false),
                        AccountMeta::new(buffer, false),
                        AccountMeta::new(spill, false),
                        AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
                    ],
                ),
            )?;
            println!("closed_buffer={buffer}\nrefund_spill={spill}");
        }
        "return-propose" => {
            if args.len() != 7 {
                return Err("return-propose requires PROPOSER_KEYPAIR RECIPIENT_ADDRESS".into());
            }
            require_timelock_final(&rpc, &timelock)?;
            let proposer = load_keypair(&args[5])?;
            let recipient = parse_key(&args[6])?;
            if recipient == Pubkey::default() || recipient == authority {
                return Err("unsafe return recipient".into());
            }
            let mut data = vec![9];
            data.extend_from_slice(recipient.as_ref());
            send(
                &rpc,
                &proposer,
                None,
                Instruction::new_with_bytes(
                    timelock,
                    &data,
                    vec![
                        AccountMeta::new(proposer.pubkey(), true),
                        AccountMeta::new_readonly(config, false),
                        AccountMeta::new(return_plan, false),
                        AccountMeta::new_readonly(target, false),
                        AccountMeta::new_readonly(programdata, false),
                        AccountMeta::new_readonly(system_program::id(), false),
                    ],
                ),
            )?;
            println!("return_plan={return_plan}\nrecipient={recipient}");
        }
        "return-status" | "return-ack" | "return-cancel" | "return-execute" => {
            let data = account_bytes(&rpc, &return_plan)?;
            if data.len() != RETURN_LEN || data[0] != 0xE1 || data[3..35] != config.to_bytes() {
                return Err("invalid return plan".into());
            }
            let recipient = Pubkey::try_from(&data[35..67]).map_err(|e| e.to_string())?;
            let nonce = u64::from_le_bytes(data[67..75].try_into().unwrap());
            let eta = u64::from_le_bytes(data[75..83].try_into().unwrap());
            let ack_expiry = u64::from_le_bytes(data[83..91].try_into().unwrap());
            let ack_epoch = u64::from_le_bytes(data[91..99].try_into().unwrap());
            let expected_execution_epoch = u64::from_le_bytes(data[99..107].try_into().unwrap());
            println!("return_plan={return_plan}\nstatus={}\nrecipient={recipient}\nnonce={nonce}\neta_slot={eta}\nack_expiry_slot={ack_expiry}\nack_epoch={ack_epoch}\nexpected_execution_epoch={expected_execution_epoch}", data[2]);
            match command {
                "return-status" if args.len() == 5 => {}
                "return-ack" if args.len() == 9 => {
                    let guardian = load_keypair(&args[5])?;
                    let expected_nonce: u64 =
                        args[6].parse().map_err(|_| "invalid return nonce")?;
                    let expected_recipient = parse_key(&args[7])?;
                    let deadline: u64 = args[8].parse().map_err(|_| "invalid deadline")?;
                    if expected_nonce != nonce || expected_recipient != recipient {
                        return Err("return plan changed; inspect again".into());
                    }
                    let mut ix_data = vec![10];
                    ix_data.extend_from_slice(&nonce.to_le_bytes());
                    ix_data.extend_from_slice(recipient.as_ref());
                    ix_data.extend_from_slice(&deadline.to_le_bytes());
                    send(
                        &rpc,
                        &guardian,
                        None,
                        Instruction::new_with_bytes(
                            timelock,
                            &ix_data,
                            vec![
                                AccountMeta::new_readonly(guardian.pubkey(), true),
                                AccountMeta::new_readonly(config, false),
                                AccountMeta::new(return_plan, false),
                            ],
                        ),
                    )?;
                }
                "return-cancel" if args.len() == 6 => {
                    let guardian = load_keypair(&args[5])?;
                    send(
                        &rpc,
                        &guardian,
                        None,
                        Instruction::new_with_bytes(
                            timelock,
                            &[11],
                            vec![
                                AccountMeta::new_readonly(guardian.pubkey(), true),
                                AccountMeta::new_readonly(config, false),
                                AccountMeta::new(return_plan, false),
                            ],
                        ),
                    )?;
                }
                "return-execute" if args.len() == 6 || args.len() == 7 => {
                    let payer = load_keypair(&args[5])?;
                    let recipient_keypair = match args.get(6) {
                        Some(path) => {
                            let signer = load_keypair(path)?;
                            if signer.pubkey() != recipient {
                                return Err(
                                    "recipient keypair does not match approved address".into()
                                );
                            }
                            Some(signer)
                        }
                        None if recipient == payer.pubkey() => None,
                        None => return Err("recipient must sign; pass RECIPIENT_KEYPAIR".into()),
                    };
                    send(
                        &rpc,
                        &payer,
                        recipient_keypair
                            .as_ref()
                            .filter(|keypair| keypair.pubkey() != payer.pubkey()),
                        Instruction::new_with_bytes(
                            timelock,
                            &[12],
                            vec![
                                AccountMeta::new(config, false),
                                AccountMeta::new(return_plan, false),
                                AccountMeta::new_readonly(authority, false),
                                AccountMeta::new_readonly(target, false),
                                AccountMeta::new(programdata, false),
                                AccountMeta::new_readonly(recipient, true),
                                AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
                            ],
                        ),
                    )?;
                    let actual = rpc.get_account(&programdata).map_err(|e| e.to_string())?;
                    if actual.data.len() < 45
                        || actual.data[12] != 1
                        || actual.data[13..45] != recipient.to_bytes()
                    {
                        return Err("return transaction submitted but recipient was not observed; inspect on-chain state".into());
                    }
                    println!("returned_authority={recipient}");
                }
                _ => return Err(format!("invalid {command} arguments")),
            }
        }
        "addresses" => {
            println!("config={config}\nauthority={authority}\nprogramdata={programdata}\nreturn_plan={return_plan}");
        }
        "roles" => {
            let data = account_bytes(&rpc, &config)?;
            if data.len() != CONFIG_LEN || data[0] != 0xC1 {
                return Err("invalid timelock config".into());
            }
            let epoch = u64::from_le_bytes(data[211..219].try_into().unwrap());
            let rotation_slot = u64::from_le_bytes(data[219..227].try_into().unwrap());
            let min_executable_id = u64::from_le_bytes(data[227..235].try_into().unwrap());
            let execution_epoch = u64::from_le_bytes(data[235..243].try_into().unwrap());
            let next_proposal_id = u64::from_le_bytes(data[107..115].try_into().unwrap());
            let delay_slots = u64::from_le_bytes(data[99..107].try_into().unwrap());
            let recovery_delay_slots = u64::from_le_bytes(data[243..251].try_into().unwrap());
            let next_recovery_nonce = u64::from_le_bytes(data[251..259].try_into().unwrap());
            let pending_nonce = u64::from_le_bytes(data[259..267].try_into().unwrap());
            let pending_ready_slot = u64::from_le_bytes(data[267..275].try_into().unwrap());
            let recovery_cooldown_until = u64::from_le_bytes(data[444..452].try_into().unwrap());
            let pending_guardian = Pubkey::try_from(&data[315..347]).map_err(|e| e.to_string())?;
            let current_slot = rpc.get_slot().map_err(|e| e.to_string())?;
            let target_data = rpc.get_account(&programdata).map_err(|e| e.to_string())?;
            if target_data.owner != bpf_loader_upgradeable::id()
                || target_data.data.len() < 45
                || target_data.data[0..4] != [3, 0, 0, 0]
            {
                return Err("invalid target programdata".into());
            }
            let current_deploy_slot =
                u64::from_le_bytes(target_data.data[4..12].try_into().unwrap());
            println!(
                "proposer={}\nguardian={}\nrecovery_1={}\nrecovery_2={}\nrecovery_3={}\nauthority_epoch={epoch}\nlast_rotation_slot={rotation_slot}\nmin_executable_id={min_executable_id}\nexecution_epoch={execution_epoch}\nnext_proposal_id={next_proposal_id}\ncurrent_deploy_slot={current_deploy_slot}\ncurrent_slot={current_slot}\ndelay_slots={delay_slots}\nrecovery_delay_slots={recovery_delay_slots}\nnext_recovery_nonce={next_recovery_nonce}\nrecovery_pending={}\npending_recovery_nonce={pending_nonce}\npending_recovery_ready_slot={pending_ready_slot}\npending_guardian={pending_guardian}\nrecovery_cooldown_until={recovery_cooldown_until}",
                Pubkey::try_from(&data[3..35]).map_err(|e| e.to_string())?,
                Pubkey::try_from(&data[35..67]).map_err(|e| e.to_string())?,
                Pubkey::try_from(&data[115..147]).map_err(|e| e.to_string())?,
                Pubkey::try_from(&data[147..179]).map_err(|e| e.to_string())?,
                Pubkey::try_from(&data[179..211]).map_err(|e| e.to_string())?,
                data[443] == 1,
            );
        }
        "init" => {
            if args.len() != 13 && args.len() != 14 {
                return Err("init requires PAYER_KEYPAIR CURRENT_UPGRADE_AUTHORITY_KEYPAIR GUARDIAN_ADDRESS DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3 [PROPOSER_ADDRESS]".into());
            }
            // Preflight: never hand a target's upgrade authority to a timelock that can itself be
            // upgraded. No override flag on purpose.
            require_timelock_final(&rpc, &timelock)?;
            let payer = load_keypair(&args[5])?;
            let upgrade_authority = load_keypair(&args[6])?;
            let guardian = parse_key(&args[7])?;
            let delay: u64 = args[8]
                .parse()
                .map_err(|error: std::num::ParseIntError| error.to_string())?;
            let recovery_delay: u64 = args[9]
                .parse()
                .map_err(|error: std::num::ParseIntError| error.to_string())?;
            if delay < 300 || recovery_delay < 3000 || recovery_delay < delay {
                return Err(
                    "delay must be >=300 slots; recovery delay must be >=3000 slots and >= delay"
                        .into(),
                );
            }
            let mut data = vec![0];
            let proposer = if args.len() == 14 {
                parse_key(&args[13])?
            } else {
                payer.pubkey()
            };
            data.extend_from_slice(proposer.as_ref());
            data.extend_from_slice(guardian.as_ref());
            data.extend_from_slice(&delay.to_le_bytes());
            for value in &args[10..13] {
                data.extend_from_slice(parse_key(value)?.as_ref());
            }
            data.extend_from_slice(&recovery_delay.to_le_bytes());
            let instruction = Instruction::new_with_bytes(
                timelock,
                &data,
                vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(upgrade_authority.pubkey(), true),
                    AccountMeta::new(config, false),
                    AccountMeta::new_readonly(authority, false),
                    AccountMeta::new_readonly(target, false),
                    AccountMeta::new(programdata, false),
                    AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
                    AccountMeta::new_readonly(system_program::id(), false),
                ],
            );
            send(&rpc, &payer, Some(&upgrade_authority), instruction)?;
        }
        "rotate" => {
            if args.len() < 12 {
                return Err("rotate requires CURRENT_GUARDIAN_KEYPAIR CURRENT_RECOVERY_KEYPAIR NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 [NEW_ROLE_KEYPAIR ...]; changing the proposer or recovery set also requires CURRENT_PROPOSER_KEYPAIR among the extra signers".into());
            }
            let guardian = load_keypair(&args[5])?;
            let recovery_signer = load_keypair(&args[6])?;
            let acceptances: Vec<Keypair> = args[12..]
                .iter()
                .map(|path| load_keypair(path))
                .collect::<Result<_, _>>()?;
            let mut data = vec![5];
            for value in &args[7..12] {
                data.extend_from_slice(parse_key(value)?.as_ref());
            }
            let mut accounts = vec![
                AccountMeta::new(config, false),
                AccountMeta::new_readonly(guardian.pubkey(), true),
                AccountMeta::new_readonly(recovery_signer.pubkey(), true),
            ];
            accounts.extend(
                acceptances
                    .iter()
                    .map(|key| AccountMeta::new_readonly(key.pubkey(), true)),
            );
            let instruction = Instruction::new_with_bytes(timelock, &data, accounts);
            let mut others = vec![&recovery_signer];
            others.extend(acceptances.iter());
            send_many(&rpc, &guardian, &others, instruction)?;
            println!("roles_rotated=true");
        }
        "prepare-rotate" => {
            if args.len() != 13 {
                return Err("prepare-rotate requires PAYER_ADDRESS CURRENT_RECOVERY_ADDRESS NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 OUTPUT_FILE".into());
            }
            let cfg = account_bytes(&rpc, &config)?;
            if cfg.len() != CONFIG_LEN || cfg[0] != 0xC1 {
                return Err("invalid timelock config".into());
            }
            let payer = parse_key(&args[5])?;
            let guardian = Pubkey::try_from(&cfg[35..67]).map_err(|e| e.to_string())?;
            let recovery_signer = parse_key(&args[6])?;
            let new_roles: [Pubkey; 5] = args[7..12]
                .iter()
                .map(|v| parse_key(v))
                .collect::<Result<Vec<_>, _>>()?
                .try_into()
                .map_err(|_| "expected five roles")?;
            let mut data = vec![5];
            for key in &new_roles {
                data.extend_from_slice(key.as_ref());
            }
            let mut accounts = vec![
                AccountMeta::new(config, false),
                AccountMeta::new_readonly(guardian, true),
                AccountMeta::new_readonly(recovery_signer, true),
            ];
            accounts.extend(rotate_role_metas(&cfg, &new_roles)?);
            prepare_tx(
                &rpc,
                payer,
                Instruction::new_with_bytes(timelock, &data, accounts),
                &args[12],
            )?;
            let tx: Transaction =
                serde_json::from_slice(&fs::read(&args[12]).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            inspect_rotation_tx(&tx, timelock, target)?;
        }
        "recover-start" => {
            if args.len() < 13 {
                return Err("recover-start requires RECOVERY_A_KEYPAIR RECOVERY_B_KEYPAIR NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 NOT_AFTER_SLOT [NEW_ROLE_KEYPAIR ...]".into());
            }
            let signer_a = load_keypair(&args[5])?;
            let signer_b = load_keypair(&args[6])?;
            let acceptances: Vec<Keypair> = args[13..]
                .iter()
                .map(|path| load_keypair(path))
                .collect::<Result<_, _>>()?;
            let config_data = account_bytes(&rpc, &config)?;
            if config_data.len() != CONFIG_LEN || config_data[0] != 0xC1 {
                return Err("invalid timelock config".into());
            }
            let nonce = u64::from_le_bytes(config_data[251..259].try_into().unwrap());
            let deadline: u64 = args[12]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            let mut data = vec![6];
            for value in &args[7..12] {
                data.extend_from_slice(parse_key(value)?.as_ref());
            }
            data.extend_from_slice(&nonce.to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            let mut accounts = vec![
                AccountMeta::new(config, false),
                AccountMeta::new_readonly(signer_a.pubkey(), true),
                AccountMeta::new_readonly(signer_b.pubkey(), true),
            ];
            accounts.extend(
                acceptances
                    .iter()
                    .map(|key| AccountMeta::new_readonly(key.pubkey(), true)),
            );
            let instruction = Instruction::new_with_bytes(timelock, &data, accounts);
            let mut others = vec![&signer_b];
            others.extend(acceptances.iter());
            send_many(&rpc, &signer_a, &others, instruction)?;
            println!("recovery_started_nonce={nonce}");
        }
        "prepare-recover-start" => {
            if args.len() != 15 {
                return Err("prepare-recover-start requires PAYER_ADDRESS RECOVERY_A_ADDRESS RECOVERY_B_ADDRESS NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 NOT_AFTER_SLOT OUTPUT_FILE".into());
            }
            let cfg = account_bytes(&rpc, &config)?;
            if cfg.len() != CONFIG_LEN || cfg[0] != 0xC1 {
                return Err("invalid timelock config".into());
            }
            let payer = parse_key(&args[5])?;
            let signer_a = parse_key(&args[6])?;
            let signer_b = parse_key(&args[7])?;
            let new_roles: [Pubkey; 5] = args[8..13]
                .iter()
                .map(|v| parse_key(v))
                .collect::<Result<Vec<_>, _>>()?
                .try_into()
                .map_err(|_| "expected five roles")?;
            let nonce = u64::from_le_bytes(cfg[251..259].try_into().unwrap());
            let deadline: u64 = args[13]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            let mut data = vec![6];
            for key in &new_roles {
                data.extend_from_slice(key.as_ref());
            }
            data.extend_from_slice(&nonce.to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            let mut accounts = vec![
                AccountMeta::new(config, false),
                AccountMeta::new_readonly(signer_a, true),
                AccountMeta::new_readonly(signer_b, true),
            ];
            accounts.extend(changed_role_metas(&cfg, &new_roles)?);
            prepare_tx(
                &rpc,
                payer,
                Instruction::new_with_bytes(timelock, &data, accounts),
                &args[14],
            )?;
            let tx: Transaction =
                serde_json::from_slice(&fs::read(&args[14]).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            inspect_rotation_tx(&tx, timelock, target)?;
        }
        "recover-veto" | "recover-finalize" => {
            if args.len() != 7 {
                return Err(format!("{command} requires KEYPAIR NONCE"));
            }
            let signer = load_keypair(&args[5])?;
            let nonce: u64 = args[6]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            let mut data = vec![if command == "recover-veto" { 7 } else { 8 }];
            data.extend_from_slice(&nonce.to_le_bytes());
            let mut accounts = vec![AccountMeta::new(config, false)];
            if command == "recover-veto" {
                accounts.push(AccountMeta::new_readonly(signer.pubkey(), true));
            }
            send(
                &rpc,
                &signer,
                None,
                Instruction::new_with_bytes(timelock, &data, accounts),
            )?;
        }
        "propose" => {
            if args.len() != 7 {
                return Err("propose requires PROPOSER_KEYPAIR BUFFER_ADDRESS".into());
            }
            let proposer = load_keypair(&args[5])?;
            let buffer = parse_key(&args[6])?;
            let config_data = account_bytes(&rpc, &config)?;
            if config_data.len() != CONFIG_LEN || config_data[0] != 0xC1 {
                return Err("invalid timelock config".into());
            }
            let id = u64::from_le_bytes(config_data[107..115].try_into().unwrap());
            let (proposal, _) = Pubkey::find_program_address(
                &[b"proposal", config.as_ref(), &id.to_le_bytes()],
                &timelock,
            );
            let (buffer_marker, _) =
                Pubkey::find_program_address(&[b"buffer", buffer.as_ref()], &timelock);
            let instruction = Instruction::new_with_bytes(
                timelock,
                &[1],
                vec![
                    AccountMeta::new(proposer.pubkey(), true),
                    AccountMeta::new(config, false),
                    AccountMeta::new(proposal, false),
                    AccountMeta::new(buffer_marker, false),
                    AccountMeta::new_readonly(buffer, false),
                    AccountMeta::new_readonly(system_program::id(), false),
                ],
            );
            send_with_budget(&rpc, &proposer, None, instruction, true)?;
            println!("proposal_id={id}\nproposal={proposal}");
        }
        "ack" | "cancel" | "execute" | "status" => {
            let id_index = if command == "status" { 5 } else { 6 };
            let expected_len = if command == "ack" {
                id_index + 3
            } else {
                id_index + 1
            };
            if args.len() != expected_len {
                return Err(format!(
                    "{command} requires {}PROPOSAL_ID{}",
                    match command {
                        "ack" | "cancel" => "GUARDIAN_KEYPAIR ",
                        "execute" => "PAYER_KEYPAIR ",
                        _ => "",
                    },
                    if command == "ack" {
                        " EXPECTED_SHA256 NOT_AFTER_SLOT"
                    } else {
                        ""
                    }
                ));
            }
            let id: u64 = args[id_index]
                .parse()
                .map_err(|error: std::num::ParseIntError| error.to_string())?;
            let (proposal, _) = Pubkey::find_program_address(
                &[b"proposal", config.as_ref(), &id.to_le_bytes()],
                &timelock,
            );
            let data = account_bytes(&rpc, &proposal)?;
            if data.len() != PROPOSAL_LEN || data[0] != 0xD1 {
                return Err("invalid proposal".into());
            }
            let buffer = Pubkey::try_from(&data[43..75]).map_err(|error| error.to_string())?;
            let spill = Pubkey::try_from(&data[75..107]).map_err(|error| error.to_string())?;
            let eta = u64::from_le_bytes(data[107..115].try_into().unwrap());
            let ack_expiry = u64::from_le_bytes(data[187..195].try_into().unwrap());
            let ack_epoch = u64::from_le_bytes(data[195..203].try_into().unwrap());
            let expected_execution_epoch = u64::from_le_bytes(data[203..211].try_into().unwrap());
            let config_data = account_bytes(&rpc, &config)?;
            if config_data.len() != CONFIG_LEN || config_data[0] != 0xC1 {
                return Err("invalid timelock config".into());
            }
            let current_epoch = u64::from_le_bytes(config_data[211..219].try_into().unwrap());
            let min_executable_id = u64::from_le_bytes(config_data[227..235].try_into().unwrap());
            let execution_epoch = u64::from_le_bytes(config_data[235..243].try_into().unwrap());
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|error| error.to_string())?;
            let acked = data[2] == 0
                && ack_expiry != 0
                && data[123..155] == data[155..187]
                && ack_epoch == current_epoch
                && id >= min_executable_id
                && expected_execution_epoch == execution_epoch
                && now <= ack_expiry;
            println!(
                "proposal={proposal}\nstatus={}\neta_slot={eta}\nbuffer={buffer}\nsha256={}\nexpected_execution_epoch={expected_execution_epoch}\ncurrent_execution_epoch={execution_epoch}\nmin_executable_id={min_executable_id}\nacked={acked}\nack_expiry_slot={ack_expiry}\nack_epoch={ack_epoch}\ncurrent_authority_epoch={current_epoch}",
                data[2],
                hex::encode(&data[123..155])
            );
            if command == "ack" {
                let expected_hash = hex::decode(&args[7]).map_err(|error| error.to_string())?;
                if expected_hash.as_slice() != &data[123..155] {
                    return Err("expected SHA-256 does not match proposal".into());
                }
                let not_after_slot: u64 = args[8]
                    .parse()
                    .map_err(|e: std::num::ParseIntError| e.to_string())?;
                // Manual guardian approval of this proposal's frozen hash (same check as worker:
                // the chain rejects a non-guardian signer, wrong id/hash, or non-pending proposal).
                let guardian = load_keypair(&args[5])?;
                let mut ack_data = vec![4];
                ack_data.extend_from_slice(&id.to_le_bytes());
                ack_data.extend_from_slice(&data[123..155]);
                ack_data.extend_from_slice(&not_after_slot.to_le_bytes());
                let instruction = Instruction::new_with_bytes(
                    timelock,
                    &ack_data,
                    vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new(config, false),
                        AccountMeta::new(proposal, false),
                    ],
                );
                send(&rpc, &guardian, None, instruction)?;
            }
            if command == "cancel" {
                if data[2] != 0 {
                    return Err("proposal is not pending".into());
                }
                let guardian = load_keypair(&args[5])?;
                let instruction = Instruction::new_with_bytes(
                    timelock,
                    &[2],
                    vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new_readonly(config, false),
                        AccountMeta::new(proposal, false),
                        AccountMeta::new(buffer, false),
                        AccountMeta::new(spill, false),
                        AccountMeta::new_readonly(authority, false),
                        AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
                    ],
                );
                send(&rpc, &guardian, None, instruction)?;
            }
            if command == "execute" {
                let payer = load_keypair(&args[5])?;
                let instruction = Instruction::new_with_bytes(
                    timelock,
                    &[3],
                    vec![
                        AccountMeta::new(config, false),
                        AccountMeta::new(proposal, false),
                        AccountMeta::new_readonly(authority, false),
                        AccountMeta::new(target, false),
                        AccountMeta::new(programdata, false),
                        AccountMeta::new(buffer, false),
                        AccountMeta::new(spill, false),
                        AccountMeta::new_readonly(sysvar::rent::id(), false),
                        AccountMeta::new_readonly(sysvar::clock::id(), false),
                        AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
                    ],
                );
                send_with_budget(&rpc, &payer, None, instruction, true)?;
            }
        }
        "buffer-hash" => {
            if args.len() != 6 {
                return Err("buffer-hash requires BUFFER_ADDRESS".into());
            }
            let buffer = parse_key(&args[5])?;
            let account = rpc
                .get_account_with_commitment(&buffer, CommitmentConfig::finalized())
                .map_err(|error| error.to_string())?
                .value
                .ok_or("buffer not finalized yet")?;
            let bytes = &account.data;
            if account.owner != bpf_loader_upgradeable::id()
                || bytes.len() <= 37
                || bytes[0..4] != [1, 0, 0, 0]
                || bytes[4] != 1
                || bytes[5..37] != authority.to_bytes()
            {
                return Err("buffer is not finalized under timelock authority".into());
            }
            println!(
                "sha256={}",
                hex::encode(solana_sdk::hash::hashv(&[&bytes[37..]]).as_ref())
            );
        }
        _ => return Err(format!("unknown command: {command}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposer_change_requires_both_outgoing_and_incoming_signers() {
        let old_roles = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let mut config = vec![0; CONFIG_LEN];
        config[0] = 0xC1;
        for (role, offset) in old_roles.iter().zip([3, 35, 115, 147, 179]) {
            config[offset..offset + 32].copy_from_slice(role.as_ref());
        }
        let mut new_roles = old_roles;
        new_roles[0] = Pubkey::new_unique();
        let metas = rotate_role_metas(&config, &new_roles).unwrap();
        assert_eq!(metas.len(), 2);
        assert!(metas
            .iter()
            .any(|meta| meta.pubkey == old_roles[0] && meta.is_signer));
        assert!(metas
            .iter()
            .any(|meta| meta.pubkey == new_roles[0] && meta.is_signer));

        // Delayed recovery is the path used when the old proposer is lost.
        // Its prepared transaction must never require that unavailable key.
        let recovery_metas = changed_role_metas(&config, &new_roles).unwrap();
        assert_eq!(recovery_metas.len(), 1);
        assert_eq!(recovery_metas[0].pubkey, new_roles[0]);
        new_roles = old_roles;
        new_roles[3] = Pubkey::new_unique();
        let rotation_metas = rotate_role_metas(&config, &new_roles).unwrap();
        assert!(rotation_metas
            .iter()
            .any(|meta| meta.pubkey == old_roles[0]));
    }

    #[test]
    fn prepared_role_change_accepts_separate_partial_signatures() {
        let program = Pubkey::new_unique();
        let target = Pubkey::new_unique();
        let config = Pubkey::find_program_address(&[b"config", target.as_ref()], &program).0;
        let payer = Keypair::new();
        let guardian = Keypair::new();
        let recovery = Keypair::new();
        let new_guardian = Keypair::new();
        let mut data = vec![5];
        for key in [
            Pubkey::new_unique(),
            new_guardian.pubkey(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ] {
            data.extend_from_slice(key.as_ref());
        }
        let ix = Instruction::new_with_bytes(
            program,
            &data,
            vec![
                AccountMeta::new(config, false),
                AccountMeta::new_readonly(guardian.pubkey(), true),
                AccountMeta::new_readonly(recovery.pubkey(), true),
                AccountMeta::new_readonly(new_guardian.pubkey(), true),
            ],
        );
        let mut message = Message::new(&[ix], Some(&payer.pubkey()));
        message.recent_blockhash = solana_sdk::hash::Hash::new_unique();
        let mut tx = Transaction::new_unsigned(message);
        inspect_rotation_tx(&tx, program, target).unwrap();
        assert!(inspect_rotation_tx(&tx, program, Pubkey::new_unique()).is_err());
        let mut malformed = tx.clone();
        malformed.message.header.num_required_signatures = u8::MAX;
        assert!(inspect_rotation_tx(&malformed, program, target).is_err());
        malformed = tx.clone();
        malformed.signatures.pop();
        assert!(inspect_rotation_tx(&malformed, program, target).is_err());
        malformed = tx.clone();
        malformed
            .signatures
            .push(solana_sdk::signature::Signature::default());
        assert!(inspect_rotation_tx(&malformed, program, target).is_err());
        for signer in [&payer, &guardian, &recovery, &new_guardian] {
            let serialized = serde_json::to_vec(&tx).unwrap();
            tx = serde_json::from_slice(&serialized).unwrap();
            let blockhash = tx.message.recent_blockhash;
            tx.try_partial_sign(&[signer], blockhash).unwrap();
        }
        tx.verify().unwrap();
    }

    #[test]
    fn largest_role_change_fits_a_solana_transaction() {
        let program = Pubkey::new_unique();
        let target = Pubkey::new_unique();
        let config = Pubkey::find_program_address(&[b"config", target.as_ref()], &program).0;
        let payer = Pubkey::new_unique();
        let guardian = Pubkey::new_unique();
        let recovery = Pubkey::new_unique();
        let new_roles = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let mut data = vec![5];
        for key in new_roles {
            data.extend_from_slice(key.as_ref());
        }
        let mut accounts = vec![
            AccountMeta::new(config, false),
            AccountMeta::new_readonly(guardian, true),
            AccountMeta::new_readonly(recovery, true),
        ];
        accounts.extend(
            new_roles
                .into_iter()
                .map(|key| AccountMeta::new_readonly(key, true)),
        );
        let message = Message::new(
            &[Instruction::new_with_bytes(program, &data, accounts)],
            Some(&payer),
        );
        let tx = Transaction::new_unsigned(message);
        let wire_size = 1 + tx.signatures.len() * 64 + tx.message_data().len();
        assert!(
            wire_size <= 1232,
            "rotation transaction is {wire_size} bytes"
        );

        let mut recovery_data = vec![6];
        for key in new_roles {
            recovery_data.extend_from_slice(key.as_ref());
        }
        recovery_data.extend_from_slice(&0_u64.to_le_bytes());
        recovery_data.extend_from_slice(&100_u64.to_le_bytes());
        let recovery_message = Message::new(
            &[Instruction::new_with_bytes(
                program,
                &recovery_data,
                vec![
                    AccountMeta::new(config, false),
                    AccountMeta::new_readonly(guardian, true),
                    AccountMeta::new_readonly(recovery, true),
                    AccountMeta::new_readonly(new_roles[0], true),
                    AccountMeta::new_readonly(new_roles[1], true),
                    AccountMeta::new_readonly(new_roles[2], true),
                    AccountMeta::new_readonly(new_roles[3], true),
                    AccountMeta::new_readonly(new_roles[4], true),
                ],
            )],
            Some(&payer),
        );
        let recovery_tx = Transaction::new_unsigned(recovery_message);
        let recovery_wire_size =
            1 + recovery_tx.signatures.len() * 64 + recovery_tx.message_data().len();
        assert!(
            recovery_wire_size <= 1232,
            "recovery transaction is {recovery_wire_size} bytes"
        );
    }

    #[test]
    fn account_sizes_match_onchain_program() {
        assert_eq!(CONFIG_LEN, gf_timelock::CONFIG_LEN);
        assert_eq!(PROPOSAL_LEN, gf_timelock::PROPOSAL_LEN);
    }

    fn loader_account(data: Vec<u8>, executable: bool) -> Account {
        Account {
            lamports: 1,
            data,
            owner: bpf_loader_upgradeable::id(),
            executable,
            rent_epoch: 0,
        }
    }

    fn programdata(authority: Option<Pubkey>) -> Account {
        let mut d = vec![3, 0, 0, 0];
        d.extend_from_slice(&7u64.to_le_bytes());
        match authority {
            Some(key) => {
                d.push(1);
                d.extend_from_slice(key.as_ref());
            }
            None => d.extend_from_slice(&[0; 33]),
        }
        d.extend_from_slice(b"\x7fELF");
        loader_account(d, false)
    }

    #[test]
    fn programdata_must_be_canonical_loader_v3() {
        let id = Pubkey::new_unique();
        let (canonical, _) =
            Pubkey::find_program_address(&[id.as_ref()], &bpf_loader_upgradeable::id());
        let program = |pd: Pubkey| loader_account([&[2, 0, 0, 0][..], pd.as_ref()].concat(), true);
        assert_eq!(programdata_of(&id, &program(canonical)), Ok(canonical));
        assert!(programdata_of(&id, &program(Pubkey::new_unique())).is_err());
        let mut not_exec = program(canonical);
        not_exec.executable = false;
        assert!(programdata_of(&id, &not_exec).is_err());
        let mut wrong_owner = program(canonical);
        wrong_owner.owner = Pubkey::new_unique();
        assert!(programdata_of(&id, &wrong_owner).is_err());
    }

    #[test]
    fn only_authority_none_passes() {
        assert_eq!(final_deploy_slot(&programdata(None)), Ok(7));
        assert!(final_deploy_slot(&programdata(Some(Pubkey::new_unique())))
            .unwrap_err()
            .contains("still"));
        let mut forged = programdata(None);
        forged.owner = Pubkey::new_unique();
        assert!(final_deploy_slot(&forged).is_err());
        let mut buffer = programdata(None);
        buffer.data[0] = 1; // loader-v3 Buffer, not ProgramData
        assert!(final_deploy_slot(&buffer).is_err());
    }
}

fn main() {
    if let Err(error) = run(&std::env::args().collect::<Vec<_>>()) {
        eprintln!("gfctl: {error}");
        std::process::exit(1);
    }
}
