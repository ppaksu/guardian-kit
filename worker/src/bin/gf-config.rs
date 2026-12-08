//! Operator commands for the reviewed three-operation DeFi administration ABI.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    bpf_loader_upgradeable,
    commitment_config::CommitmentConfig,
    compute_budget::ComputeBudgetInstruction,
    hash::{hash, hashv, Hash},
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{read_keypair_file, Keypair, Signer},
    system_instruction, system_program,
    transaction::Transaction,
};
use std::{
    env, fs,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    str::FromStr,
    thread,
    time::Duration,
};

#[path = "../local_file.rs"]
mod local_file;
#[path = "../operator_approval.rs"]
mod operator_approval;
#[path = "../policy_lock.rs"]
mod policy_lock;

const HELP: &str = "guk config onboard RPC GUARD_PROGRAM TARGET_PROGRAM STATE ADMIN_KEYPAIR GUARDIAN_KEYPAIR_OR_PUBKEY DELAY_SLOTS WORKER_POLICY RECOVERY_PUBKEY_1 RECOVERY_PUBKEY_2 RECOVERY_PUBKEY_3 RECOVERY_DELAY_SLOTS [--worker-guardian-keypair ABSOLUTE_PATH] [--target-kind demo|solend] [--target-elf REVIEWED_TARGET_ELF --guard-elf REVIEWED_GUARD_ELF --apply] [--solend-fixture-only]
guk config demo-init RPC TARGET_PROGRAM STATE_KEYPAIR ADMIN_KEYPAIR
guk config demo-set RPC TARGET_PROGRAM STATE ADMIN_KEYPAIR collateral|oracle|withdraw-cap VALUE
guk config solend-init RPC TARGET_PROGRAM STATE_KEYPAIR ADMIN_KEYPAIR
guk config solend-set RPC TARGET_PROGRAM STATE ADMIN_KEYPAIR WINDOW_SLOTS MAX_OUTFLOW [RISK_AUTHORITY]
guk config solend-test-raw-set LOCAL_RPC TARGET_PROGRAM STATE ADMIN_KEYPAIR WINDOW_SLOTS MAX_OUTFLOW
guk config solend-risk-address GUARD_PROGRAM STATE
guk config emergency-freeze  # current guardian; Solend fixture-only market adapter
guk config status [ID]
guk config state
guk config propose collateral|oracle|withdraw-cap VALUE
guk config propose-batch collateral|oracle|withdraw-cap VALUE COUNT  # localnet burst benchmark, 1..6
guk config approval-request collateral|oracle|withdraw-cap|return VALUE UNTIL_SLOT OUTPUT_JSON [REVIEW_SECONDS]
guk config approval-review INPUT_JSON  # inspect exact fields before signing
guk config approval-sign INPUT_JSON OPERATOR_KEYPAIR OUTPUT_JSON  # repeat with independent team keys
guk config allow-next SIGNED_APPROVAL_JSON  # import quorum-signed operator approval
guk config envelope-request MIN_CAP MAX_CAP MAX_STEP_BPS USES UNTIL_SLOT OUTPUT_JSON [REVIEW_SECONDS]  # Solend fixture only, max 8 epochs / 3600 slots
guk config envelope-review INPUT_JSON
guk config envelope-sign INPUT_JSON OPERATOR_KEYPAIR OUTPUT_JSON
guk config envelope-import SIGNED_JSON  # replaces no existing envelope
guk config revoke ID [--policy-only]  # both modes invalidate on-chain; policy-only skips separate guardian Cancel
guk config quarantine-protocol UNTIL_SLOT INCIDENT_ID  # bounded hold and on-chain invalidation
guk config quarantine-status
guk config ack ID UNTIL_SLOT
guk config veto ID
guk config execute ID
guk config return-propose RECIPIENT  # first obtain and import a signed return approval
guk config return-ack ID RECIPIENT UNTIL_SLOT
guk config return-veto ID
guk config return-execute ID [RECIPIENT_KEYPAIR]  # recipient signs; Solend fixture returns owner and risk authority together
guk config repin REVIEWED_TARGET_ELF  # admin + guardian reapprove the target code and upgrade authority
guk config rotate-guardian NEW_GUARDIAN_KEYPAIR  # admin + old + new guardian sign
guk config rotate-admin NEW_ADMIN_KEYPAIR  # old admin + guardian + new admin sign
guk config adopt-admin NEW_ADMIN_KEYPAIR  # update local context after finalized rotation
guk config rotate-council INDEX_1_TO_3 NEW_COUNCIL_KEYPAIR  # admin + guardian + new key sign
guk config recover-admin-start COUNCIL_A_KEYPAIR COUNCIL_B_KEYPAIR NEW_ADMIN_KEYPAIR DEADLINE_SLOT
guk config recover-admin-status
guk config recover-admin-veto NONCE
guk config recover-admin-finalize NONCE  # then adopt-admin after finality
guk config recover-start COUNCIL_KEYPAIR_1 COUNCIL_KEYPAIR_2 NEW_GUARDIAN_KEYPAIR DEADLINE_SLOT
guk config recover-veto NONCE
guk config recover-finalize NONCE
guk config recover-adopt NEW_GUARDIAN_KEYPAIR
Context is stored in .gf-config.local.json (Git ignored). Solend mode is localnet fixture-only and only supports the market outflow cap.";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Context {
    rpc: String,
    guard: String,
    target: String,
    state: String,
    admin_keypair: String,
    guardian_keypair: String,
    policy_path: String,
    #[serde(default)]
    target_kind: u8,
}

fn context_path() -> PathBuf {
    env::var_os("GF_CONFIG_CONTEXT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".gf-config.local.json"))
}
pub(crate) fn lock_policy(path: &Path) -> Result<fs::File, String> {
    policy_lock::try_lock_policy(path)
}
pub(crate) fn lock_policy_wait(path: &Path) -> Result<fs::File, String> {
    policy_lock::lock_policy_with_wait(path, Duration::from_secs(5))
}
pub(crate) fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("cannot create private file {}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("cannot write private file {}: {e}", path.display()))
}
pub(crate) fn durable_rename(source: &Path, destination: &Path) -> Result<(), String> {
    fs::rename(source, destination).map_err(|e| e.to_string())?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| {
            format!(
                "renamed {}, but parent directory sync failed: {e}; verify state before retrying",
                destination.display()
            )
        })
}
fn parse_key(raw: &str) -> Result<Pubkey, String> {
    Pubkey::from_str(raw).map_err(|e| e.to_string())
}
fn signer(path: &str) -> Result<Keypair, String> {
    read_keypair_file(path).map_err(|e| format!("cannot read {path}: {e}"))
}
fn approval_summary(bundle: &operator_approval::Bundle) -> Result<String, String> {
    let genesis = Hash::from_str(&bundle.approval.genesis_hash).map_err(|e| e.to_string())?;
    let digest = hash(&bundle.message(&genesis)?);
    let bytes = hex::decode(&bundle.approval.value_hex).map_err(|e| e.to_string())?;
    let (kind, value) = match bundle.approval.kind {
        1 => (
            "collateral",
            Pubkey::new_from_array(
                bytes
                    .clone()
                    .try_into()
                    .map_err(|_| "invalid collateral value")?,
            )
            .to_string(),
        ),
        2 => (
            "oracle",
            Pubkey::new_from_array(
                bytes
                    .clone()
                    .try_into()
                    .map_err(|_| "invalid oracle value")?,
            )
            .to_string(),
        ),
        3 => ("withdraw-cap", number(&bytes, 0).to_string()),
        4 => (
            "return",
            Pubkey::new_from_array(
                bytes
                    .clone()
                    .try_into()
                    .map_err(|_| "invalid return value")?,
            )
            .to_string(),
        ),
        _ => return Err("invalid approval kind".into()),
    };
    let snapshot_note = if bundle.approval.kind == 3 && bytes[8..].iter().any(|byte| *byte != 0) {
        format!("\nmarket_snapshot_hex={}", hex::encode(&bytes[8..]))
    } else {
        String::new()
    };
    Ok(format!("cluster_genesis={genesis}\nprogram={}\nconfig_account={}\nstate={}\nproposal_id={}\nexecution_epoch={}\nauthorization_nonce={}\nkind={kind}\nvalue={value}{snapshot_note}\nexpires_at_slot={}\nreview_seconds={}\nrequest_hash={digest}\noperator_signatures={}",
        bundle.program, bundle.config_account, bundle.state, bundle.approval.id, bundle.approval.execution_epoch, bundle.approval.authorization_nonce,
        bundle.approval.expires_at_slot, bundle.approval.review_seconds,
        bundle.approval.operator_signatures.len()))
}
fn envelope_summary(bundle: &operator_approval::EnvelopeBundle) -> String {
    let e = &bundle.envelope;
    format!("program={}\nconfig={}\nstate={}\ngenesis={}\nauthorization_nonce={}\ncreated_at_slot={}\nepoch_range={}..={}\ncap_range={}..={}\nmax_step_bps={}\nexpires_at_slot={}\nreview_seconds={}\noperator_signatures={}",
        bundle.program, bundle.config_account, bundle.state, e.genesis_hash,
        e.authorization_nonce, e.created_at_slot, e.epoch_start, e.epoch_end, e.min_cap, e.max_cap, e.max_step_bps,
        e.expires_at_slot, e.review_seconds, e.operator_signatures.len())
}
fn config_pda(guard: Pubkey, state: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"op-config", state.as_ref()], &guard).0
}
fn authority_pda(guard: Pubkey, state: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"op-authority", state.as_ref()], &guard).0
}
fn risk_authority_pda(guard: Pubkey, state: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"op-risk-authority", state.as_ref()], &guard).0
}
fn freeze_record_pda(guard: Pubkey, state: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"freeze-record", state.as_ref()], &guard).0
}
fn proposal_pda(guard: Pubkey, config: Pubkey, id: u64) -> Pubkey {
    Pubkey::find_program_address(
        &[b"op-proposal", config.as_ref(), &id.to_le_bytes()],
        &guard,
    )
    .0
}
fn target_pin_pda(guard: Pubkey, config: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"target-pin", config.as_ref()], &guard).0
}
fn programdata_pda(target: Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[target.as_ref()], &bpf_loader_upgradeable::id()).0
}
fn number(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn guard_config(rpc: &RpcClient, guard: Pubkey, cfg: Pubkey) -> Result<Vec<u8>, String> {
    let account = rpc.get_account(&cfg).map_err(|e| e.to_string())?;
    if account.owner != guard
        || account.data.len() != 350
        || !matches!(account.data[0], 0xC7 | 0xC8)
    {
        return Err("invalid DeFi config guard account".into());
    }
    Ok(account.data)
}
fn send(rpc: &RpcClient, payer: &Keypair, ix: Instruction) -> Result<(), String> {
    send_with_budget(rpc, payer, ix, false)
}
fn send_with_budget(
    rpc: &RpcClient,
    payer: &Keypair,
    ix: Instruction,
    large_target: bool,
) -> Result<(), String> {
    send_with_budget_signer(rpc, payer, None, ix, large_target)
}
fn send_with_budget_signer(
    rpc: &RpcClient,
    payer: &Keypair,
    other: Option<&Keypair>,
    ix: Instruction,
    large_target: bool,
) -> Result<(), String> {
    let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let mut instructions = Vec::with_capacity(2);
    if large_target {
        // Hashing a large reviewed ProgramData account can exceed Solana's
        // default 200k CU transaction budget. Keep the higher cap scoped to
        // operations that actually read that account.
        instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(1_400_000));
    }
    instructions.push(ix);
    let signers: Vec<&Keypair> = match other {
        Some(other) if other.pubkey() != payer.pubkey() => vec![payer, other],
        _ => vec![payer],
    };
    let tx = Transaction::new_signed_with_payer(
        &instructions,
        Some(&payer.pubkey()),
        &signers,
        blockhash,
    );
    let signature = rpc
        .send_and_confirm_transaction(&tx)
        .map_err(|e| e.to_string())?;
    println!("signature={signature}");
    Ok(())
}
fn propose_instruction(
    guard: Pubkey,
    cfg: Pubkey,
    admin: Pubkey,
    id: u64,
    kind: u8,
    value: &[u8; 32],
) -> Instruction {
    Instruction {
        program_id: guard,
        accounts: vec![
            AccountMeta::new(admin, true),
            AccountMeta::new(cfg, false),
            AccountMeta::new(proposal_pda(guard, cfg, id), false),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data: [&[1, kind][..], value].concat(),
    }
}
fn upgrade_authority(rpc: &RpcClient, program_id: Pubkey) -> Result<Option<Pubkey>, String> {
    let account = rpc.get_account(&program_id).map_err(|e| e.to_string())?;
    if !account.executable {
        return Err(format!("program {program_id} is not executable"));
    }
    if account.owner != bpf_loader_upgradeable::id() {
        return Err(format!(
            "program {program_id} must use loader-v3 for this onboarding"
        ));
    }
    if account.data.len() < 36 || account.data[..4] != [2, 0, 0, 0] {
        return Err("invalid loader-v3 program account".into());
    }
    let data_key = Pubkey::new_from_array(account.data[4..36].try_into().unwrap());
    let expected =
        Pubkey::find_program_address(&[program_id.as_ref()], &bpf_loader_upgradeable::id()).0;
    if data_key != expected {
        return Err("programdata PDA mismatch".into());
    }
    let data = rpc.get_account(&data_key).map_err(|e| e.to_string())?;
    if data.owner != bpf_loader_upgradeable::id()
        || data.data.len() < 45
        || data.data[..4] != [3, 0, 0, 0]
    {
        return Err("invalid programdata".into());
    }
    match data.data[12] {
        0 => Ok(None),
        1 => Ok(Some(Pubkey::new_from_array(
            data.data[13..45].try_into().unwrap(),
        ))),
        _ => Err("invalid programdata authority tag".into()),
    }
}
fn require_immutable(rpc: &RpcClient, program_id: Pubkey) -> Result<(), String> {
    if upgrade_authority(rpc, program_id)?.is_some() {
        return Err(format!("program {program_id} is still upgradeable"));
    }
    Ok(())
}
fn verify_reviewed_guard_code(
    rpc: &RpcClient,
    program_id: Pubkey,
    elf_path: &str,
) -> Result<(), String> {
    let elf = fs::read(elf_path).map_err(|e| format!("cannot read reviewed guard ELF: {e}"))?;
    if elf.is_empty() || elf.len() > 16 * 1024 * 1024 {
        return Err("reviewed guard ELF has invalid size".into());
    }
    let program = rpc.get_account(&program_id).map_err(|e| e.to_string())?;
    if !program.executable
        || program.owner != bpf_loader_upgradeable::id()
        || program.data.len() < 36
        || program.data[..4] != [2, 0, 0, 0]
    {
        return Err("invalid reviewed guard program account".into());
    }
    let data_key =
        Pubkey::find_program_address(&[program_id.as_ref()], &bpf_loader_upgradeable::id()).0;
    if program.data[4..36] != data_key.to_bytes() {
        return Err("reviewed guard ProgramData PDA mismatch".into());
    }
    let data = rpc.get_account(&data_key).map_err(|e| e.to_string())?;
    if data.owner != bpf_loader_upgradeable::id()
        || data.data.len() < 45 + elf.len()
        || data.data[..4] != [3, 0, 0, 0]
        || data.data[12] != 0
    {
        return Err("reviewed guard ProgramData is invalid or upgradeable".into());
    }
    if data.data[45..45 + elf.len()] != elf || data.data[45 + elf.len()..].iter().any(|b| *b != 0) {
        return Err("deployed guard code differs from reviewed ELF".into());
    }
    println!(
        "reviewed_guard_sha256={}",
        hex::encode(solana_sdk::hash::hash(&elf).to_bytes())
    );
    Ok(())
}
fn verify_reviewed_target_code(
    rpc: &RpcClient,
    program_id: Pubkey,
    elf_path: &str,
) -> Result<([u8; 32], Pubkey, u64, u64), String> {
    let elf = fs::read(elf_path).map_err(|e| format!("cannot read reviewed target ELF: {e}"))?;
    // Keep in sync with gf-config-guard::MAX_PINNED_CODE_LEN. The program's
    // hash path is bounded so untrusted ProgramData growth cannot exhaust CU.
    if elf.is_empty() || elf.len() > 2 * 1024 * 1024 {
        return Err("reviewed target ELF has invalid size".into());
    }
    let program = rpc.get_account(&program_id).map_err(|e| e.to_string())?;
    if !program.executable
        || program.owner != bpf_loader_upgradeable::id()
        || program.data.len() < 36
        || program.data[..4] != [2, 0, 0, 0]
    {
        return Err("invalid target program account".into());
    }
    let data_key =
        Pubkey::find_program_address(&[program_id.as_ref()], &bpf_loader_upgradeable::id()).0;
    if program.data[4..36] != data_key.to_bytes() {
        return Err("target ProgramData PDA mismatch".into());
    }
    let data = rpc.get_account(&data_key).map_err(|e| e.to_string())?;
    if data.owner != bpf_loader_upgradeable::id()
        || data.data.len() < 45 + elf.len()
        || data.data[..4] != [3, 0, 0, 0]
        || data.data[12] > 1
        || data.data[45..45 + elf.len()] != elf
        || data.data[45 + elf.len()..].iter().any(|b| *b != 0)
    {
        return Err("deployed target code differs from reviewed ELF".into());
    }
    let authority = if data.data[12] == 1 {
        Pubkey::new_from_array(data.data[13..45].try_into().unwrap())
    } else {
        Pubkey::default()
    };
    Ok((
        solana_sdk::hash::hash(&elf).to_bytes(),
        authority,
        number(&data.data, 4),
        elf.len() as u64,
    ))
}
fn require_protected_target(
    rpc: &RpcClient,
    target: Pubkey,
    admin: Pubkey,
    policy: &Value,
) -> Result<(), String> {
    let Some(current_authority) = upgrade_authority(rpc, target)? else {
        return Err("immutable target has no admin-recovery path; onboarding refused".into());
    };
    let timelock = parse_key(
        policy["timelock_program"]
            .as_str()
            .ok_or("policy has no upgrade timelock")?,
    )?;
    require_immutable(rpc, timelock)?;
    let expected_config = Pubkey::find_program_address(&[b"config", target.as_ref()], &timelock).0;
    let expected_authority =
        Pubkey::find_program_address(&[b"authority", target.as_ref()], &timelock).0;
    let expected_config_text = expected_config.to_string();
    if current_authority != expected_authority
        || policy["config_account"].as_str() != Some(expected_config_text.as_str())
    {
        return Err(
            "target upgrade authority is not controlled by the configured upgrade guard".into(),
        );
    }
    let cfg = rpc
        .get_account(&expected_config)
        .map_err(|e| e.to_string())?;
    if cfg.owner != timelock
        || cfg.data.len() != 452
        || cfg.data[0] != 0xC1
        || cfg.data[67..99] != target.to_bytes()
    {
        return Err("configured upgrade guard account does not protect this target".into());
    }
    if cfg.data[35..67] == admin.to_bytes() {
        return Err("DeFi admin key must differ from the upgrade guardian key".into());
    }
    Ok(())
}
fn onboard(args: &[String]) -> Result<(), String> {
    if args.len() < 12 {
        return Err(HELP.into());
    }
    let values = &args[..12];
    let mut apply = false;
    let mut elf_path = None;
    let mut target_elf = None;
    let mut target_kind = 0_u8;
    let mut solend_fixture_only = false;
    let mut worker_guardian_path: Option<String> = None;
    let mut index = 12;
    while index < args.len() {
        match args[index].as_str() {
            "--apply" => {
                apply = true;
                index += 1;
            }
            "--solend-fixture-only" => {
                solend_fixture_only = true;
                index += 1;
            }
            "--guard-elf" | "--target-elf" | "--target-kind" | "--worker-guardian-keypair"
                if index + 1 < args.len() =>
            {
                match args[index].as_str() {
                    "--guard-elf" => elf_path = Some(args[index + 1].as_str()),
                    "--target-elf" => target_elf = Some(args[index + 1].as_str()),
                    "--worker-guardian-keypair" => {
                        worker_guardian_path = Some(args[index + 1].clone())
                    }
                    _ => {
                        target_kind = match args[index + 1].as_str() {
                            "demo" => 0,
                            "solend" => 1,
                            _ => return Err("target kind must be demo or solend".into()),
                        }
                    }
                }
                index += 2;
            }
            _ => return Err(HELP.into()),
        }
    }
    if apply && (elf_path.is_none() || target_elf.is_none()) {
        return Err("--apply requires both --guard-elf and --target-elf".into());
    }
    if target_kind == 1 && apply {
        let local = values[0].starts_with("http://127.0.0.1:")
            || values[0].starts_with("http://localhost:");
        if !solend_fixture_only || !local || !cfg!(feature = "test-hooks") {
            return Err("Solend owner transfer is disabled outside a local test-hooks fixture build: other owner-only operations have no guard adapter or authority-return path".into());
        }
    } else if solend_fixture_only {
        return Err("--solend-fixture-only requires --target-kind solend --apply".into());
    }
    let guard = parse_key(&values[1])?;
    let target = parse_key(&values[2])?;
    let state = parse_key(&values[3])?;
    let admin_path = fs::canonicalize(&values[4]).map_err(|e| e.to_string())?;
    let admin = signer(&admin_path.to_string_lossy())?;
    let (guardian_key, guardian_path) = if let Ok(pubkey) = parse_key(&values[5]) {
        let path = worker_guardian_path.ok_or(
            "guardian public key onboarding requires --worker-guardian-keypair ABSOLUTE_PATH",
        )?;
        if !Path::new(&path).is_absolute() {
            return Err("worker guardian keypair path must be absolute".into());
        }
        (pubkey, path)
    } else {
        if worker_guardian_path.is_some() {
            return Err("--worker-guardian-keypair is only for public-key onboarding".into());
        }
        let path = fs::canonicalize(&values[5]).map_err(|e| e.to_string())?;
        let key = signer(&path.to_string_lossy())?.pubkey();
        (key, path.to_string_lossy().into_owned())
    };
    if admin.pubkey() == guardian_key {
        return Err("DeFi admin and guardian must use different signer keys".into());
    }
    let delay: u64 = values[6]
        .parse()
        .map_err(|_| "delay must be a positive slot count")?;
    if delay < 300 {
        return Err("delay must be >=300 slots".into());
    }
    let recovery = [
        parse_key(&values[8])?,
        parse_key(&values[9])?,
        parse_key(&values[10])?,
    ];
    let recovery_delay: u64 = values[11].parse().map_err(|_| "invalid recovery delay")?;
    if recovery_delay < 3000 || recovery_delay < delay {
        return Err("recovery delay must be >=3000 slots and >= delay".into());
    }
    let roles = [
        admin.pubkey(),
        guardian_key,
        recovery[0],
        recovery[1],
        recovery[2],
    ];
    if roles.iter().any(|key| *key == Pubkey::default())
        || roles
            .iter()
            .enumerate()
            .any(|(index, key)| roles[..index].contains(key))
    {
        return Err("admin, guardian, and three recovery keys must be distinct".into());
    }
    let cfg = config_pda(guard, state);
    let authority = authority_pda(guard, state);
    let risk_authority = risk_authority_pda(guard, state);
    let policy_path = fs::canonicalize(&values[7]).map_err(|e| e.to_string())?;
    let raw = fs::read(&policy_path).map_err(|e| format!("cannot read worker policy: {e}"))?;
    let mut policy: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if policy["rpc_url"].as_str() != Some(values[0].as_str()) {
        return Err("worker RPC does not match onboarding RPC".into());
    }
    let guards = policy
        .as_object_mut()
        .ok_or("worker policy is not an object")?
        .entry("config_guards")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("config_guards is not an array")?;
    if guards
        .iter()
        .any(|item| item["state"] == state.to_string() || item["config_account"] == cfg.to_string())
    {
        return Err("DeFi guard already in worker policy".into());
    }
    guards.push(json!({"program":guard.to_string(),"config_account":cfg.to_string(),"state":state.to_string(),
        "guardian_keypair":guardian_path,"approved_changes":[]}));
    let revision = policy["policy_revision"]
        .as_u64()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("policy revision overflow")?;
    policy["policy_revision"] = json!(revision);
    println!("target={target}\nstate={state}\nadmin={}\nguardian={}\ndelay_slots={delay}\nguard_config={cfg}\nnew_admin={authority}\nsolend_risk_authority={risk_authority}\nworker_policy={}", admin.pubkey(), guardian_key, policy_path.display());
    if !apply {
        println!("preview_only=true\nAdd --apply to transfer the target admin role atomically and save local context.");
        return Ok(());
    }
    let path = context_path();
    if path.exists() {
        return Err(format!(
            "{} already exists; not overwriting",
            path.display()
        ));
    }
    // Keep the lock across the final chain preflight, authority transfer, and
    // policy publication. Otherwise a second onboard can transfer another
    // authority and only then discover that its policy revision lost the race.
    let _policy_lock = lock_policy(&policy_path)?;
    if fs::read(&policy_path).map_err(|e| e.to_string())? != raw {
        return Err("worker policy changed before onboarding; preview again".into());
    }
    // Moving the admin role is hard to undo. The guard code, upgrade authority,
    // and current admin must come from a finalized bank before signing it.
    let rpc = RpcClient::new_with_commitment(&values[0], CommitmentConfig::finalized());
    require_immutable(&rpc, guard)?;
    verify_reviewed_guard_code(&rpc, guard, elf_path.unwrap())?;
    require_protected_target(&rpc, target, admin.pubkey(), &policy)?;
    let (target_hash, target_authority, target_deploy_slot, target_code_len) =
        verify_reviewed_target_code(&rpc, target, target_elf.unwrap())?;
    println!(
        "reviewed_target_sha256={}\nreviewed_target_deploy_slot={}\nreviewed_target_upgrade_authority={}",
        hex::encode(target_hash),
        target_deploy_slot,
        target_authority
    );
    let target_state = rpc.get_account(&state).map_err(|e| e.to_string())?;
    let valid_state = if target_kind == 0 {
        target_state.data.len() == 138
            && target_state.data[0] == 0xB1
            && target_state.data[1..33] == admin.pubkey().to_bytes()
    } else {
        target_state.data.len() == 290
            && target_state.data[0] == 1
            && target_state.data[2..34] == admin.pubkey().to_bytes()
            && number(&target_state.data, 162) > 0
            && (1..=600).contains(&number(&target_state.data, 170))
            && target_state.data[250..282] == risk_authority.to_bytes()
    };
    if target_state.owner != target || !valid_state {
        return Err(
            "target admin/layout mismatch, Solend window exceeds 600 slots, or risk authority is not the guarded PDA".into(),
        );
    }
    if rpc
        .get_account_with_commitment(&cfg, CommitmentConfig::confirmed())
        .map_err(|e| e.to_string())?
        .value
        .is_some()
    {
        return Err("guard already initialized".into());
    }
    let context = Context {
        rpc: values[0].clone(),
        guard: values[1].clone(),
        target: values[2].clone(),
        state: values[3].clone(),
        admin_keypair: admin_path.to_string_lossy().into_owned(),
        guardian_keypair: guardian_path,
        policy_path: policy_path.to_string_lossy().into_owned(),
        target_kind,
    };
    let bytes = serde_json::to_vec_pretty(&context).map_err(|e| e.to_string())?;
    let tmp = path.with_extension(format!("pending-{}", std::process::id()));
    let policy_tmp = policy_path.with_extension(format!("gf-pending-{}", std::process::id()));
    write_private_new(&tmp, &bytes)?;
    write_private_new(
        &policy_tmp,
        &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
    )?;
    let mut init_accounts = vec![
        AccountMeta::new(admin.pubkey(), true),
        AccountMeta::new_readonly(admin.pubkey(), true),
        AccountMeta::new_readonly(guardian_key, false),
        AccountMeta::new(cfg, false),
        AccountMeta::new_readonly(authority, false),
        AccountMeta::new(state, false),
        AccountMeta::new_readonly(target, false),
        AccountMeta::new_readonly(system_program::id(), false),
    ];
    // Supplying these accounts is harmless for an immutable test target and
    // mandatory when the target uses loader-v3. The onchain guard decides from
    // the target account owner, not from the adapter kind.
    init_accounts.push(AccountMeta::new_readonly(programdata_pda(target), false));
    init_accounts.push(AccountMeta::new(target_pin_pda(guard, cfg), false));
    if target_kind == 1 {
        init_accounts.push(AccountMeta::new(freeze_record_pda(guard, state), false));
    }
    let ix = Instruction {
        program_id: guard,
        accounts: init_accounts,
        data: [
            &[0][..],
            &delay.to_le_bytes(),
            recovery[0].as_ref(),
            recovery[1].as_ref(),
            recovery[2].as_ref(),
            &recovery_delay.to_le_bytes(),
            &[target_kind],
            &target_hash,
            target_authority.as_ref(),
            &target_deploy_slot.to_le_bytes(),
            &target_code_len.to_le_bytes(),
        ]
        .concat(),
    };
    send_with_budget(&rpc, &admin, ix, true).map_err(|error| format!(
        "{error}; transaction may have landed. Verify guard config and target admin on chain before retrying; staged context at {}, staged policy at {}",
        tmp.display(), policy_tmp.display()
    ))?;
    let mut handed_off = false;
    for _ in 0..60 {
        if let Ok(after) = rpc.get_account(&state) {
            handed_off = if target_kind == 0 {
                after.data.len() == 138 && after.data[1..33] == authority.to_bytes()
            } else {
                after.data.len() == 290
                    && after.data[2..34] == authority.to_bytes()
                    && after.data[250..282] == risk_authority.to_bytes()
            };
            if handed_off {
                break;
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    if !handed_off {
        return Err(format!(
            "transaction submitted but finalized authority check did not pass; pending context at {}",
            tmp.display()
        ));
    }
    if fs::read(&policy_path).map_err(|e| e.to_string())? != raw {
        return Err(format!(
            "authority transferred but worker policy changed concurrently; pending policy at {}",
            policy_tmp.display()
        ));
    }
    // Publish the worker policy first. If a later local-context write fails,
    // the guardian can still act; publishing only the context would leave a
    // delegated admin role with no corresponding worker policy.
    durable_rename(&policy_tmp, &policy_path).map_err(|e| {
        format!(
            "authority transferred, but worker policy rename failed: {e}; pending file at {}",
            policy_tmp.display()
        )
    })?;
    // hard_link is create-new rather than rename-overwrite: another process
    // cannot plant a local context after our initial existence check and have
    // its contents silently replaced.
    fs::hard_link(&tmp, &path).map_err(|e| {
        format!(
            "worker policy installed, but context publish failed: {e}; pending file at {}",
            tmp.display()
        )
    })?;
    fs::remove_file(&tmp).map_err(|e| {
        format!(
            "worker policy and context installed, but pending context cleanup failed: {e}; pending file at {}",
            tmp.display()
        )
    })?;
    println!("context={}", path.display());
    println!("policy_revision={revision}\nworker_restart_required=true");
    Ok(())
}
fn parse_operation(kind: &str, value: &str) -> Result<(u8, [u8; 32]), String> {
    let mut bytes = [0_u8; 32];
    let tag = match kind {
        "collateral" => 1,
        "oracle" => 2,
        "withdraw-cap" => 3,
        _ => return Err("kind must be collateral, oracle, or withdraw-cap".into()),
    };
    if tag == 3 {
        let cap: u64 = value
            .parse()
            .map_err(|_| "withdraw cap must be positive u64")?;
        if cap == 0 {
            return Err("withdraw cap must be positive".into());
        }
        bytes[..8].copy_from_slice(&cap.to_le_bytes());
    } else {
        bytes = parse_key(value)?.to_bytes();
        if bytes == [0; 32] {
            return Err("zero address is not allowed".into());
        }
    }
    Ok((tag, bytes))
}
fn checked_operation(
    rpc: &RpcClient,
    state: Pubkey,
    target_kind: u8,
    kind: &str,
    value: &str,
) -> Result<(u8, [u8; 32]), String> {
    let mut operation = parse_operation(kind, value)?;
    if target_kind == 1 && operation.0 != 3 {
        return Err("Solend market adapter supports only withdraw-cap (max outflow)".into());
    }
    if target_kind == 1 {
        let account = rpc.get_account(&state).map_err(|e| e.to_string())?;
        if account.data.len() != 290 || account.data[0] != 1 {
            return Err("unsupported Solend market layout".into());
        }
        let digest = hashv(&[
            b"gf-solend-admin-state-v2",
            &account.data[162..170],
            &account.data[170..178],
            &account.data[218..250],
            &account.data[250..282],
        ]);
        operation.1[8..32].copy_from_slice(&digest.to_bytes()[..24]);
    }
    Ok(operation)
}
fn solend_init(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        return Err(HELP.into());
    }
    let rpc = RpcClient::new_with_commitment(&args[0], CommitmentConfig::confirmed());
    let target = parse_key(&args[1])?;
    let state = signer(&args[2])?;
    let admin = signer(&args[3])?;
    let rent = rpc
        .get_minimum_balance_for_rent_exemption(290)
        .map_err(|e| e.to_string())?;
    let create =
        system_instruction::create_account(&admin.pubkey(), &state.pubkey(), rent, 290, &target);
    let mut init_data = vec![0];
    init_data.extend_from_slice(admin.pubkey().as_ref());
    init_data.extend_from_slice(&[0_u8; 32]);
    let init = Instruction {
        program_id: target,
        accounts: vec![
            AccountMeta::new(state.pubkey(), false),
            AccountMeta::new_readonly(solana_sdk::sysvar::rent::id(), false),
            AccountMeta::new_readonly(spl_token::id(), false),
            AccountMeta::new_readonly(Pubkey::default(), false),
            AccountMeta::new_readonly(Pubkey::default(), false),
        ],
        data: init_data,
    };
    let hash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let tx = Transaction::new_signed_with_payer(
        &[create, init],
        Some(&admin.pubkey()),
        &[&admin, &state],
        hash,
    );
    let signature = rpc
        .send_and_confirm_transaction(&tx)
        .map_err(|e| e.to_string())?;
    println!("signature={signature}\nstate={}", state.pubkey());
    Ok(())
}
fn solend_set(args: &[String], raw_local_test: bool) -> Result<(), String> {
    if args.len() != 6 && !(args.len() == 7 && !raw_local_test) {
        return Err(HELP.into());
    }
    if raw_local_test && !args[0].starts_with("http://127.0.0.1:") {
        return Err("raw owner call is restricted to localnet tests".into());
    }
    let rpc = RpcClient::new_with_commitment(&args[0], CommitmentConfig::confirmed());
    let target = parse_key(&args[1])?;
    let market = parse_key(&args[2])?;
    let admin = signer(&args[3])?;
    let window: u64 = args[4].parse().map_err(|_| "invalid window slots")?;
    let cap: u64 = args[5].parse().map_err(|_| "invalid max outflow")?;
    if window == 0 || (cap == 0 && !raw_local_test) {
        return Err("window must be positive; zero cap is test-only".into());
    }
    let state = rpc.get_account(&market).map_err(|e| e.to_string())?;
    if state.owner != target
        || state.data.len() != 290
        || state.data[0] != 1
        || (!raw_local_test && state.data[2..34] != admin.pubkey().to_bytes())
    {
        return Err("Solend market owner or layout mismatch".into());
    }
    let mut data = vec![1];
    data.extend_from_slice(admin.pubkey().as_ref());
    data.extend_from_slice(&window.to_le_bytes());
    data.extend_from_slice(&cap.to_le_bytes());
    let whitelist = &state.data[218..250];
    data.push(u8::from(whitelist != [0; 32]));
    if whitelist != [0; 32] {
        data.extend_from_slice(whitelist);
    }
    if args.len() == 7 {
        data.extend_from_slice(parse_key(&args[6])?.as_ref());
    } else {
        data.extend_from_slice(&state.data[250..282]);
    }
    send(
        &rpc,
        &admin,
        Instruction {
            program_id: target,
            accounts: vec![
                AccountMeta::new(market, false),
                AccountMeta::new_readonly(admin.pubkey(), true),
            ],
            data,
        },
    )
}
fn demo_init(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        return Err(HELP.into());
    }
    let rpc = RpcClient::new_with_commitment(&args[0], CommitmentConfig::confirmed());
    let target = parse_key(&args[1])?;
    let state = signer(&args[2])?;
    let admin = signer(&args[3])?;
    let rent = rpc
        .get_minimum_balance_for_rent_exemption(138)
        .map_err(|e| e.to_string())?;
    let ix =
        system_instruction::create_account(&admin.pubkey(), &state.pubkey(), rent, 138, &target);
    let init = Instruction {
        program_id: target,
        accounts: vec![
            AccountMeta::new(state.pubkey(), false),
            AccountMeta::new_readonly(admin.pubkey(), true),
        ],
        data: vec![0],
    };
    let hash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let tx = Transaction::new_signed_with_payer(
        &[ix, init],
        Some(&admin.pubkey()),
        &[&admin, &state],
        hash,
    );
    let signature = rpc
        .send_and_confirm_transaction(&tx)
        .map_err(|e| e.to_string())?;
    println!("signature={signature}\nstate={}", state.pubkey());
    Ok(())
}
fn demo_set(args: &[String]) -> Result<(), String> {
    if args.len() != 6 {
        return Err(HELP.into());
    }
    let rpc = RpcClient::new_with_commitment(&args[0], CommitmentConfig::confirmed());
    let target = parse_key(&args[1])?;
    let state = parse_key(&args[2])?;
    let admin = signer(&args[3])?;
    let (kind, value) = parse_operation(&args[4], &args[5])?;
    let mut data = vec![kind + 1];
    if kind == 3 {
        data.extend_from_slice(&value[..8]);
    } else {
        data.extend_from_slice(&value);
    }
    send(
        &rpc,
        &admin,
        Instruction {
            program_id: target,
            accounts: vec![
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(admin.pubkey(), true),
            ],
            data,
        },
    )
}
pub fn run_args(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "--help" | "-h") {
        println!("{HELP}");
        return Ok(());
    }
    if args[0] == "onboard" {
        return onboard(&args[1..]);
    }
    if args[0] == "demo-init" {
        return demo_init(&args[1..]);
    }
    if args[0] == "demo-set" {
        return demo_set(&args[1..]);
    }
    if args[0] == "solend-init" {
        return solend_init(&args[1..]);
    }
    if args[0] == "solend-set" {
        return solend_set(&args[1..], false);
    }
    if args[0] == "solend-test-raw-set" {
        return solend_set(&args[1..], true);
    }
    if args[0] == "solend-risk-address" && args.len() == 3 {
        println!(
            "{}",
            risk_authority_pda(parse_key(&args[1])?, parse_key(&args[2])?)
        );
        return Ok(());
    }
    if args[0] == "allow-next" && args.len() != 2 {
        return Err("unsigned allow-next is disabled; create a request, collect operator signatures, then import the signed JSON".into());
    }
    if args[0] == "approval-review" && args.len() == 2 {
        let bundle: operator_approval::Bundle =
            serde_json::from_slice(&fs::read(&args[1]).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        println!("{}", approval_summary(&bundle)?);
        return Ok(());
    }
    if args[0] == "envelope-review" && args.len() == 2 {
        let bundle: operator_approval::EnvelopeBundle =
            serde_json::from_slice(&fs::read(&args[1]).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let genesis = Hash::from_str(&bundle.envelope.genesis_hash).map_err(|e| e.to_string())?;
        bundle.message(&genesis)?;
        println!("{}", envelope_summary(&bundle));
        return Ok(());
    }
    if args[0] == "envelope-sign" && args.len() == 4 {
        let mut bundle: operator_approval::EnvelopeBundle =
            serde_json::from_slice(&fs::read(&args[1]).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        println!("{}", envelope_summary(&bundle));
        bundle.sign(&local_file::read_keypair(&args[2])?)?;
        write_private_new(
            Path::new(&args[3]),
            &serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?,
        )?;
        println!(
            "operator_signatures={}\noutput={}",
            bundle.envelope.operator_signatures.len(),
            args[3]
        );
        return Ok(());
    }
    if args[0] == "approval-sign" && args.len() == 4 {
        let mut bundle: operator_approval::Bundle =
            serde_json::from_slice(&fs::read(&args[1]).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        println!("{}", approval_summary(&bundle)?);
        bundle.sign(&local_file::read_keypair(&args[2])?)?;
        write_private_new(
            Path::new(&args[3]),
            &serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?,
        )?;
        println!(
            "operator_signatures={}\noutput={}",
            bundle.approval.operator_signatures.len(),
            args[3]
        );
        return Ok(());
    }
    let context: Context = serde_json::from_slice(
        &fs::read(context_path()).map_err(|_| "run `guk config onboard ... --apply` first")?,
    )
    .map_err(|e| e.to_string())?;
    let rpc = RpcClient::new_with_commitment(&context.rpc, CommitmentConfig::confirmed());
    let guard = parse_key(&context.guard)?;
    let target = parse_key(&context.target)?;
    let state = parse_key(&context.state)?;
    let cfg = config_pda(guard, state);
    let cfg_data = guard_config(&rpc, guard, cfg)?;
    if cfg_data[67..99] != target.to_bytes() || cfg_data[99..131] != state.to_bytes() {
        return Err("saved context does not match chain config".into());
    }
    if cfg_data[332] != context.target_kind {
        return Err("saved target kind does not match chain config".into());
    }
    if cfg_data[0] == 0xC8 && !matches!(args[0].as_str(), "state" | "status") {
        return Err(
            "DeFi guard has returned authority; only state and status remain available".into(),
        );
    }
    match args[0].as_str() {
        "envelope-request" if args.len() == 7 || args.len() == 8 => {
            if context.target_kind != 1 {
                return Err("cap envelopes require the Solend fixture adapter".into());
            }
            if cfg_data[333] & 2 == 0 {
                return Err("guard program does not support on-chain envelope invalidation".into());
            }
            let min_cap: u64 = args[1].parse().map_err(|_| "invalid min cap")?;
            let max_cap: u64 = args[2].parse().map_err(|_| "invalid max cap")?;
            let max_step_bps: u16 = args[3].parse().map_err(|_| "invalid max step bps")?;
            let uses: u64 = args[4].parse().map_err(|_| "invalid epoch count")?;
            if !(1..=8).contains(&uses) {
                return Err("epoch count must be 1..8".into());
            }
            let expiry: u64 = args[5].parse().map_err(|_| "invalid expiry slot")?;
            let review_seconds: u64 = args.get(7).map_or(Ok(60), |value| {
                value.parse().map_err(|_| "invalid review seconds")
            })?;
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            if expiry < now.saturating_add(number(&cfg_data, 131))
                || expiry > now.saturating_add(3_600)
            {
                return Err(
                    "envelope must cover earliest execution and expire within 3600 slots".into(),
                );
            }
            let epoch_start = number(&cfg_data, 155);
            let bundle = operator_approval::EnvelopeBundle {
                program: guard.to_string(),
                config_account: cfg.to_string(),
                state: state.to_string(),
                envelope: operator_approval::CapEnvelope {
                    authorization_nonce: number(&cfg_data, 342),
                    created_at_slot: now,
                    epoch_start,
                    epoch_end: epoch_start.checked_add(uses - 1).ok_or("epoch overflow")?,
                    min_cap,
                    max_cap,
                    max_step_bps,
                    expires_at_slot: expiry,
                    review_seconds,
                    genesis_hash: rpc
                        .get_genesis_hash()
                        .map_err(|e| e.to_string())?
                        .to_string(),
                    operator_signatures: Vec::new(),
                },
            };
            bundle.message(&rpc.get_genesis_hash().map_err(|e| e.to_string())?)?;
            write_private_new(
                Path::new(&args[6]),
                &serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?,
            )?;
            println!(
                "envelope_request={}\n{}",
                args[6],
                envelope_summary(&bundle)
            );
            Ok(())
        }
        "envelope-import" if args.len() == 2 => {
            if context.target_kind != 1 {
                return Err("cap envelopes require the Solend fixture adapter".into());
            }
            if cfg_data[333] & 2 == 0 {
                return Err("guard program does not support on-chain envelope invalidation".into());
            }
            let bundle: operator_approval::EnvelopeBundle =
                serde_json::from_slice(&fs::read(&args[1]).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if bundle.program != guard.to_string()
                || bundle.config_account != cfg.to_string()
                || bundle.state != state.to_string()
            {
                return Err("signed envelope targets another guard or state".into());
            }
            let council = operator_approval::Council::from_environment()?;
            let admin = Pubkey::new_from_array(cfg_data[3..35].try_into().unwrap());
            let guardian = Pubkey::new_from_array(cfg_data[35..67].try_into().unwrap());
            if council.is_member(admin) || council.is_member(guardian) {
                return Err("operator keys must be independent of admin and guardian".into());
            }
            council
                .verify_envelope(&bundle, &rpc.get_genesis_hash().map_err(|e| e.to_string())?)?;
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            if bundle.envelope.authorization_nonce != number(&cfg_data, 342) {
                return Err(
                    "on-chain authorization nonce changed; signed envelope was revoked".into(),
                );
            }
            if bundle.envelope.epoch_start != number(&cfg_data, 155)
                || bundle.envelope.created_at_slot > now
                || bundle.envelope.expires_at_slot < now.saturating_add(number(&cfg_data, 131))
            {
                return Err(
                    "envelope must start at current epoch and cover earliest execution".into(),
                );
            }
            let path = PathBuf::from(&context.policy_path);
            let _policy_lock = lock_policy(&path)?;
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let mut policy: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let entry = policy["config_guards"]
                .as_array_mut()
                .ok_or("missing config_guards")?
                .iter_mut()
                .find(|item| item["config_account"] == cfg.to_string())
                .ok_or("guard not in worker policy")?;
            if entry["quarantine_until_slot"]
                .as_u64()
                .is_some_and(|until| until > now)
            {
                return Err("DeFi administration is quarantined".into());
            }
            if let Some(existing) = entry["signed_cap_envelopes"]
                .as_array()
                .and_then(|entries| entries.first())
            {
                let existing: operator_approval::CapEnvelope =
                    serde_json::from_value(existing.clone()).map_err(|e| e.to_string())?;
                if existing.expires_at_slot >= now && existing.epoch_end >= number(&cfg_data, 155) {
                    return Err(
                        "existing cap envelope is active; quarantine it before replacement".into(),
                    );
                }
            }
            entry["signed_cap_envelopes"] = json!([bundle.envelope]);
            let revision = policy["policy_revision"]
                .as_u64()
                .ok_or("missing policy revision")?
                .checked_add(1)
                .ok_or("revision overflow")?;
            policy["policy_revision"] = json!(revision);
            let temp = path.with_extension(format!("gf-pending-{}", std::process::id()));
            write_private_new(
                &temp,
                &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
            )?;
            if fs::read(&path).map_err(|e| e.to_string())? != raw {
                return Err(format!(
                    "policy changed concurrently; staged policy at {}",
                    temp.display()
                ));
            }
            durable_rename(&temp, &path)?;
            println!("cap_envelope_imported=true\npolicy_revision={revision}");
            Ok(())
        }
        "emergency-freeze" if args.len() == 1 => {
            if context.target_kind != 1 {
                return Err(
                    "emergency-freeze is only supported for the Solend market adapter".into(),
                );
            }
            let guardian = signer(&context.guardian_keypair)?;
            let market = rpc.get_account(&state).map_err(|e| e.to_string())?;
            if market.owner != target || market.data.len() != 290 {
                return Err("invalid Solend market account".into());
            }
            let window = number(&market.data, 170);
            if !(1..=600).contains(&window) || number(&market.data, 162) == 0 {
                return Err(
                    "market already frozen or window exceeds 600-slot recovery bound".into(),
                );
            }
            send_with_budget(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new_readonly(cfg, false),
                        AccountMeta::new_readonly(risk_authority_pda(guard, state), false),
                        AccountMeta::new(state, false),
                        AccountMeta::new_readonly(target, false),
                        AccountMeta::new_readonly(programdata_pda(target), false),
                        AccountMeta::new_readonly(target_pin_pda(guard, cfg), false),
                        AccountMeta::new(freeze_record_pda(guard, state), false),
                    ],
                    data: vec![10],
                },
                true,
            )?;
            println!("market_frozen=true\nwindow_slots={window}\nrestoration_requires_fresh_guardian_review=true");
            Ok(())
        }
        "quarantine-protocol" if args.len() == 3 => {
            let until: u64 = args[1]
                .parse()
                .map_err(|_| "invalid quarantine expiry slot")?;
            let incident = &args[2];
            if incident.is_empty()
                || incident.len() > 128
                || !incident
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_:".contains(&byte))
            {
                return Err("incident ID must be 1..128 ASCII letters, digits, -, _ or :".into());
            }
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            if until < now.saturating_add(60) || until > now.saturating_add(600) {
                return Err(
                    "quarantine must last 60..600 slots; use a new reviewed incident to extend it"
                        .into(),
                );
            }
            let path = PathBuf::from(&context.policy_path);
            let _policy_lock = lock_policy_wait(&path)?;
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let mut policy: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let entry = policy["config_guards"]
                .as_array_mut()
                .ok_or("missing config_guards")?
                .iter_mut()
                .find(|item| item["config_account"] == cfg.to_string())
                .ok_or("guard not in worker policy")?;
            // A stale envelope must not resume after an incident hold expires.
            entry["approved_changes"] = json!([]);
            entry["signed_cap_envelopes"] = json!([]);
            entry["quarantine_until_slot"] = json!(until);
            entry["quarantine_incident"] = json!(incident);
            let revision = policy["policy_revision"]
                .as_u64()
                .ok_or("missing policy revision")?
                .checked_add(1)
                .ok_or("revision overflow")?;
            policy["policy_revision"] = json!(revision);
            let temp = path.with_extension(format!("gf-pending-{}", std::process::id()));
            write_private_new(
                &temp,
                &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
            )?;
            if fs::read(&path).map_err(|e| e.to_string())? != raw {
                return Err(format!(
                    "policy changed concurrently; staged policy at {}",
                    temp.display()
                ));
            }
            let guardian = signer(&context.guardian_keypair)
                .map_err(|e| format!("quarantine not applied; guardian key is required: {e}"))?;
            send(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new(cfg, false),
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                    ],
                    data: [&[18][..], &number(&cfg_data, 342).to_le_bytes()].concat(),
                },
            )
            .map_err(|e| {
                format!("quarantine not applied; on-chain approval invalidation failed: {e}")
            })?;
            durable_rename(&temp, &path)?;
            println!("quarantine_until_slot={until}\nquarantine_incident={incident}\npolicy_revision={revision}\noperator_envelopes_invalidated_onchain=true\nonchain_veto=id_invalidated\nwarning=existing proposals can remain pending but cannot execute");
            Ok(())
        }
        "quarantine-status" if args.len() == 1 => {
            let policy: Value =
                serde_json::from_slice(&fs::read(&context.policy_path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let entry = policy["config_guards"]
                .as_array()
                .ok_or("missing config_guards")?
                .iter()
                .find(|item| item["config_account"] == cfg.to_string())
                .ok_or("guard not in worker policy")?;
            let until = entry["quarantine_until_slot"].as_u64().unwrap_or(0);
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            println!("active={}\ncurrent_slot={now}\nquarantine_until_slot={until}\nquarantine_incident={}",
                until > now, entry["quarantine_incident"].as_str().unwrap_or(""));
            Ok(())
        }
        "revoke" if args.len() == 2 || (args.len() == 3 && args[2] == "--policy-only") => {
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            let policy_only = args.get(2).is_some_and(|option| option == "--policy-only");
            let path = PathBuf::from(&context.policy_path);
            let policy_lock = lock_policy_wait(&path)?;
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let mut policy: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let entry = policy["config_guards"]
                .as_array_mut()
                .ok_or("missing config_guards")?
                .iter_mut()
                .find(|entry| entry["config_account"] == cfg.to_string())
                .ok_or("guard not in worker policy")?;
            let changes = entry["approved_changes"]
                .as_array_mut()
                .ok_or("invalid approved_changes")?;
            let before = changes.len();
            changes.retain(|item| item["id"] != id);
            if changes.len() == before {
                return Err("approval ID not present in policy".into());
            }
            let revision = policy["policy_revision"]
                .as_u64()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("revision overflow")?;
            policy["policy_revision"] = json!(revision);
            let temp = path.with_extension(format!("gf-pending-{}", std::process::id()));
            write_private_new(
                &temp,
                &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
            )?;
            if fs::read(&path).map_err(|e| e.to_string())? != raw {
                return Err(format!(
                    "policy changed concurrently; staged policy at {}",
                    temp.display()
                ));
            }
            // The admin can invalidate signatures without holding the guardian
            // key. This also invalidates any already-Acked proposal by epoch.
            // Do it before publishing the local change: a failed policy write
            // then leaves the chain in a safe, revoked state.
            let admin = signer(&context.admin_keypair)?;
            send(
                &rpc,
                &admin,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new(cfg, false),
                        AccountMeta::new_readonly(admin.pubkey(), true),
                    ],
                    data: [&[18][..], &number(&cfg_data, 342).to_le_bytes()].concat(),
                },
            )
            .map_err(|e| {
                format!("revoke not applied; on-chain approval invalidation failed: {e}")
            })?;
            durable_rename(&temp, &path)?;
            drop(policy_lock);
            println!("revoked_proposal_id={id}\npolicy_revision={revision}\noperator_approvals_invalidated_onchain=true\nwarning=on-chain invalidation also revokes other pending signed approvals");
            if policy_only {
                println!("onchain_veto=id_invalidated");
                println!("warning=proposal may remain pending but cannot execute");
                return Ok(());
            }
            let proposal_key = proposal_pda(guard, cfg, id);
            let account = rpc
                .get_account_with_commitment(&proposal_key, CommitmentConfig::confirmed())
                .map_err(|e| format!("policy revoked; cannot read proposal for veto: {e}"))?;
            let Some(account) = account.value else {
                println!("onchain_veto=not_yet_proposed");
                return Ok(());
            };
            if account.owner != guard || account.data.len() != 100 || account.data[0] != 0xD7 {
                return Err("policy revoked; proposal account invalid, inspect manually".into());
            }
            match account.data[2] {
                1 => {
                    println!("onchain_veto=already_cancelled");
                    Ok(())
                }
                2 => Err("policy revoked but proposal already executed".into()),
                0 => {
                    let guardian = signer(&context.guardian_keypair)?;
                    let result = send(
                        &rpc,
                        &guardian,
                        Instruction {
                            program_id: guard,
                            accounts: vec![
                                AccountMeta::new_readonly(guardian.pubkey(), true),
                                AccountMeta::new_readonly(cfg, false),
                                AccountMeta::new(proposal_key, false),
                            ],
                            data: vec![3],
                        },
                    );
                    if let Err(error) = result {
                        let latest = rpc.get_account(&proposal_key).map_err(|read_error| {
                            format!("policy revoked; veto uncertain: {error}; re-read failed: {read_error}")
                        })?;
                        if latest.owner == guard && latest.data.len() == 100 && latest.data[2] == 1
                        {
                            println!("onchain_veto=already_cancelled");
                            return Ok(());
                        }
                        return Err(format!(
                            "policy revoked; on-chain veto not confirmed: {error}"
                        ));
                    }
                    println!("onchain_veto=confirmed");
                    Ok(())
                }
                _ => Err("policy revoked; unknown proposal status".into()),
            }
        }
        "approval-request" if args.len() == 5 || args.len() == 6 => {
            let (kind, value) = if args[1] == "return" {
                let recipient = parse_key(&args[2])?;
                if recipient == Pubkey::default() || recipient == authority_pda(guard, state) {
                    return Err("unsafe return recipient".into());
                }
                (4, recipient.to_bytes())
            } else {
                checked_operation(&rpc, state, context.target_kind, &args[1], &args[2])?
            };
            let deadline: u64 = args[3].parse().map_err(|_| "invalid deadline slot")?;
            let review_seconds: u64 = args.get(5).map_or(Ok(60), |value| {
                value.parse().map_err(|_| "invalid review seconds")
            })?;
            if review_seconds > 86_400 {
                return Err("review seconds must be at most 86400".into());
            }
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            if deadline < now.saturating_add(number(&cfg_data, 131))
                || deadline > now.saturating_add(3_600)
            {
                return Err(
                    "approval expiry must follow the execution delay and be within 3600 slots"
                        .into(),
                );
            }
            let id = number(&cfg_data, 139);
            let bundle = operator_approval::Bundle {
                program: guard.to_string(),
                config_account: cfg.to_string(),
                state: state.to_string(),
                approval: operator_approval::Approval {
                    id,
                    execution_epoch: number(&cfg_data, 155),
                    authorization_nonce: number(&cfg_data, 342),
                    kind,
                    value_hex: hex::encode(value),
                    expires_at_slot: deadline,
                    review_seconds,
                    genesis_hash: rpc
                        .get_genesis_hash()
                        .map_err(|e| e.to_string())?
                        .to_string(),
                    operator_signatures: Vec::new(),
                },
            };
            write_private_new(
                Path::new(&args[4]),
                &serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?,
            )?;
            println!("approval_request={}\nproposal_id={id}\nkind={kind}\nvalue_hex={}\noperator_signatures=0", args[4], hex::encode(value));
            Ok(())
        }
        "allow-next" if args.len() == 2 => {
            let bundle: operator_approval::Bundle =
                serde_json::from_slice(&fs::read(&args[1]).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if bundle.program != guard.to_string()
                || bundle.config_account != cfg.to_string()
                || bundle.state != state.to_string()
            {
                return Err("signed approval targets another guard or state".into());
            }
            let genesis = rpc.get_genesis_hash().map_err(|e| e.to_string())?;
            let council = operator_approval::Council::from_environment()?;
            let admin = Pubkey::new_from_array(cfg_data[3..35].try_into().unwrap());
            let guardian = Pubkey::new_from_array(cfg_data[35..67].try_into().unwrap());
            if council.is_member(admin) || council.is_member(guardian) {
                return Err(
                    "operator approval keys must be independent of admin and guardian".into(),
                );
            }
            council.verify(&bundle, &genesis)?;
            let now = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            if bundle.approval.id != number(&cfg_data, 139) {
                return Err("signed approval proposal ID is not the next ID".into());
            }
            if bundle.approval.execution_epoch != number(&cfg_data, 155) {
                return Err("signed approval belongs to an old guard execution epoch".into());
            }
            if bundle.approval.authorization_nonce != number(&cfg_data, 342) {
                return Err(
                    "on-chain authorization nonce changed; signed approval was revoked".into(),
                );
            }
            if bundle.approval.expires_at_slot < now.saturating_add(number(&cfg_data, 131)) {
                return Err("signed approval expires before the earliest execution slot".into());
            }
            let path = PathBuf::from(&context.policy_path);
            let _policy_lock = lock_policy(&path)?;
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let mut policy: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let guards = policy["config_guards"]
                .as_array_mut()
                .ok_or("missing config_guards")?;
            let entry = guards
                .iter_mut()
                .find(|entry| entry["config_account"] == cfg.to_string())
                .ok_or("guard not in worker policy")?;
            if entry["quarantine_until_slot"]
                .as_u64()
                .is_some_and(|until| until > now)
            {
                return Err(
                    "DeFi administration is quarantined; wait for expiry and re-review".into(),
                );
            }
            let changes = entry["approved_changes"]
                .as_array_mut()
                .ok_or("invalid approved_changes")?;
            if changes.iter().any(|item| item["id"] == bundle.approval.id) {
                return Err("proposal ID already allowed".into());
            }
            changes.push(serde_json::to_value(&bundle.approval).map_err(|e| e.to_string())?);
            let revision = policy["policy_revision"]
                .as_u64()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("revision overflow")?;
            policy["policy_revision"] = json!(revision);
            let temp = path.with_extension(format!("gf-pending-{}", std::process::id()));
            write_private_new(
                &temp,
                &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
            )?;
            if fs::read(&path).map_err(|e| e.to_string())? != raw {
                return Err(format!(
                    "policy changed concurrently; staged policy at {}",
                    temp.display()
                ));
            }
            durable_rename(&temp, &path)?;
            println!(
                "allowed_proposal_id={}\nkind={}\nvalue_hex={}\noperator_signatures={}\npolicy_revision={revision}",
                bundle.approval.id, bundle.approval.kind, bundle.approval.value_hex,
                bundle.approval.operator_signatures.len()
            );
            Ok(())
        }
        "state" if args.len() == 1 => {
            let account = rpc.get_account(&state).map_err(|e| e.to_string())?;
            if account.owner != target {
                return Err("target account owner mismatch".into());
            }
            if context.target_kind == 1 {
                if account.data.len() != 290 || account.data[0] != 1 {
                    return Err("invalid Solend market state".into());
                }
                println!(
                    "market_owner={}\nrisk_authority={}\nmax_outflow={}\nwindow_duration={}",
                    Pubkey::new_from_array(account.data[2..34].try_into().unwrap()),
                    Pubkey::new_from_array(account.data[250..282].try_into().unwrap()),
                    number(&account.data, 162),
                    number(&account.data, 170)
                );
                let freeze = rpc
                    .get_account(&freeze_record_pda(guard, state))
                    .map_err(|e| e.to_string())?;
                if freeze.owner != guard || freeze.data.len() != 67 || freeze.data[0] != 0xF7 {
                    return Err("invalid Solend freeze record".into());
                }
                println!(
                    "freeze_active={}\nfreeze_safe_resume_slot={}\nfreeze_prior_cap={}",
                    freeze.data[34] == 1,
                    number(&freeze.data, 43),
                    number(&freeze.data, 51)
                );
            } else {
                if account.data.len() != 138 || account.data[0] != 0xB1 {
                    return Err("invalid reference DeFi state".into());
                }
                println!(
                    "admin={}\ncollateral_registered={}\ncollateral={}\noracle={}\nwithdraw_cap={}",
                    Pubkey::new_from_array(account.data[1..33].try_into().unwrap()),
                    account.data[33] == 1,
                    Pubkey::new_from_array(account.data[34..66].try_into().unwrap()),
                    Pubkey::new_from_array(account.data[66..98].try_into().unwrap()),
                    number(&account.data, 98)
                );
            }
            Ok(())
        }
        "status" if args.len() <= 2 => {
            println!("guard={guard}\nstate={state}\nreleased={}\nadmin={}\nguardian={}\nrecovery_1={}\nrecovery_2={}\nrecovery_3={}\ndelay_slots={}\nnext_id={}\nexecution_epoch={}\nrecovery_delay_slots={}\nnext_recovery_nonce={}\npending_recovery={}\npending_guardian={}\npending_ready_slot={}",
                cfg_data[0] == 0xC8,
                Pubkey::new_from_array(cfg_data[3..35].try_into().unwrap()),
                Pubkey::new_from_array(cfg_data[35..67].try_into().unwrap()),
                Pubkey::new_from_array(cfg_data[163..195].try_into().unwrap()),
                Pubkey::new_from_array(cfg_data[195..227].try_into().unwrap()),
                Pubkey::new_from_array(cfg_data[227..259].try_into().unwrap()),
                number(&cfg_data, 131), number(&cfg_data, 139), number(&cfg_data, 155),
                number(&cfg_data, 259), number(&cfg_data, 267), cfg_data[323] == 1,
                Pubkey::new_from_array(cfg_data[275..307].try_into().unwrap()), number(&cfg_data, 307));
            println!("authorization_nonce={}", number(&cfg_data, 342));
            println!("min_executable_id={}", number(&cfg_data, 147));
            if args.len() == 2 {
                let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
                let account = rpc
                    .get_account(&proposal_pda(guard, cfg, id))
                    .map_err(|e| e.to_string())?;
                if account.owner != guard || account.data.len() != 100 || account.data[0] != 0xD7 {
                    return Err("invalid proposal".into());
                }
                println!("proposal_id={id}\nstatus={}\nkind={}\nvalue={}\neta_slot={}\nack_expiry_slot={}\nproposal_epoch={}",
                    account.data[2], account.data[43], hex::encode(&account.data[44..76]), number(&account.data, 76), number(&account.data, 84), number(&account.data, 92));
            }
            Ok(())
        }
        "propose" if args.len() == 3 => {
            let admin = signer(&context.admin_keypair)?;
            let (kind, value) =
                checked_operation(&rpc, state, context.target_kind, &args[1], &args[2])?;
            let id = number(&cfg_data, 139);
            let ix = propose_instruction(guard, cfg, admin.pubkey(), id, kind, &value);
            send(&rpc, &admin, ix)?;
            println!("proposal_id={id}");
            Ok(())
        }
        "return-propose" if args.len() == 2 => {
            let recipient = parse_key(&args[1])?;
            if recipient == Pubkey::default() || recipient == authority_pda(guard, state) {
                return Err("unsafe return recipient".into());
            }
            if recipient == cfg || recipient == risk_authority_pda(guard, state) {
                return Err("return recipient cannot be a guard PDA".into());
            }
            let admin = signer(&context.admin_keypair)?;
            let id = number(&cfg_data, 139);
            let mut data = vec![11];
            data.extend_from_slice(recipient.as_ref());
            send(
                &rpc,
                &admin,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new(admin.pubkey(), true),
                        AccountMeta::new(cfg, false),
                        AccountMeta::new(proposal_pda(guard, cfg, id), false),
                        AccountMeta::new_readonly(system_program::id(), false),
                        AccountMeta::new_readonly(state, false),
                        AccountMeta::new_readonly(target, false),
                    ],
                    data,
                },
            )?;
            println!("return_proposal_id={id}\nrecipient={recipient}");
            Ok(())
        }
        "propose-batch" if args.len() == 4 => {
            if !context.rpc.starts_with("http://127.0.0.1:")
                && !context.rpc.starts_with("http://localhost:")
            {
                return Err("propose-batch is restricted to a local validator".into());
            }
            let admin = signer(&context.admin_keypair)?;
            let (kind, value) =
                checked_operation(&rpc, state, context.target_kind, &args[1], &args[2])?;
            let count: u64 = args[3].parse().map_err(|_| "invalid batch count")?;
            if !(1..=6).contains(&count) {
                return Err("batch count must be between 1 and 6".into());
            }
            let first = number(&cfg_data, 139);
            let instructions = (0..count)
                .map(|offset| {
                    first
                        .checked_add(offset)
                        .map(|id| propose_instruction(guard, cfg, admin.pubkey(), id, kind, &value))
                        .ok_or("proposal ID overflow")
                })
                .collect::<Result<Vec<_>, _>>()?;
            let hash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &instructions,
                Some(&admin.pubkey()),
                &[&admin],
                hash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}\nfirst_proposal_id={first}\ncount={count}");
            Ok(())
        }
        "ack" if args.len() == 3 => {
            let guardian = signer(&context.guardian_keypair)?;
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            let deadline: u64 = args[2].parse().map_err(|_| "invalid deadline slot")?;
            let proposal = rpc
                .get_account(&proposal_pda(guard, cfg, id))
                .map_err(|e| e.to_string())?;
            if proposal.owner != guard || proposal.data.len() != 100 || proposal.data[0] != 0xD7 {
                return Err("invalid proposal".into());
            }
            if proposal.data[43] == 4 {
                return Err(
                    "authority return requires `guk config return-ack ID RECIPIENT UNTIL_SLOT`"
                        .into(),
                );
            }
            let mut data = vec![2];
            data.extend_from_slice(&id.to_le_bytes());
            data.push(proposal.data[43]);
            data.extend_from_slice(&proposal.data[44..76]);
            data.extend_from_slice(&deadline.to_le_bytes());
            send(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new(cfg, false),
                        AccountMeta::new(proposal_pda(guard, cfg, id), false),
                    ],
                    data,
                },
            )
        }
        "return-ack" if args.len() == 4 => {
            let guardian = signer(&context.guardian_keypair)?;
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            let recipient = parse_key(&args[2])?;
            let deadline: u64 = args[3].parse().map_err(|_| "invalid deadline slot")?;
            let proposal = rpc
                .get_account(&proposal_pda(guard, cfg, id))
                .map_err(|e| e.to_string())?;
            if proposal.owner != guard
                || proposal.data.len() != 100
                || proposal.data[0] != 0xD7
                || proposal.data[2] != 0
                || proposal.data[43] != 4
                || proposal.data[44..76] != recipient.to_bytes()
            {
                return Err("return proposal or exact recipient mismatch".into());
            }
            let mut data = vec![2];
            data.extend_from_slice(&id.to_le_bytes());
            data.push(4);
            data.extend_from_slice(recipient.as_ref());
            data.extend_from_slice(&deadline.to_le_bytes());
            send(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new(cfg, false),
                        AccountMeta::new(proposal_pda(guard, cfg, id), false),
                    ],
                    data,
                },
            )
        }
        "return-veto" if args.len() == 2 => {
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            let proposal = rpc
                .get_account(&proposal_pda(guard, cfg, id))
                .map_err(|e| e.to_string())?;
            if proposal.owner != guard
                || proposal.data.len() != 100
                || proposal.data[0] != 0xD7
                || proposal.data[43] != 4
                || proposal.data[2] != 0
            {
                return Err("not a pending authority return proposal".into());
            }
            let guardian = signer(&context.guardian_keypair)?;
            send(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new_readonly(cfg, false),
                        AccountMeta::new(proposal_pda(guard, cfg, id), false),
                    ],
                    data: vec![3],
                },
            )
        }
        "return-execute" if args.len() == 2 || args.len() == 3 => {
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            let proposal = rpc
                .get_account(&proposal_pda(guard, cfg, id))
                .map_err(|e| e.to_string())?;
            if proposal.owner != guard
                || proposal.data.len() != 100
                || proposal.data[0] != 0xD7
                || proposal.data[2] != 0
                || proposal.data[43] != 4
            {
                return Err("invalid pending return proposal".into());
            }
            let recipient = Pubkey::new_from_array(proposal.data[44..76].try_into().unwrap());
            let payer = signer(&context.admin_keypair)?;
            let recipient_keypair = match args.get(2) {
                Some(path) => {
                    let keypair = signer(path)?;
                    if keypair.pubkey() != recipient {
                        return Err("recipient keypair does not match approved address".into());
                    }
                    Some(keypair)
                }
                None if recipient == payer.pubkey() => None,
                None => return Err("recipient must sign; pass RECIPIENT_KEYPAIR".into()),
            };
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new(proposal_pda(guard, cfg, id), false),
                AccountMeta::new_readonly(authority_pda(guard, state), false),
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(target, false),
                AccountMeta::new_readonly(recipient, true),
            ];
            if cfg_data[333] & 1 == 1 {
                accounts.push(AccountMeta::new_readonly(programdata_pda(target), false));
                accounts.push(AccountMeta::new_readonly(target_pin_pda(guard, cfg), false));
            }
            if context.target_kind == 1 {
                accounts.push(AccountMeta::new(freeze_record_pda(guard, state), false));
            }
            send_with_budget_signer(
                &rpc,
                &payer,
                recipient_keypair.as_ref(),
                Instruction {
                    program_id: guard,
                    accounts,
                    data: vec![12],
                },
                true,
            )?;
            let after = rpc.get_account(&state).map_err(|e| e.to_string())?;
            let observed = if context.target_kind == 1 {
                if after.data.len() != 290 || after.data[250..282] != recipient.to_bytes() {
                    return Err("return submitted but Solend risk authority not observed".into());
                }
                Pubkey::new_from_array(after.data[2..34].try_into().unwrap())
            } else {
                if after.data.len() != 138 {
                    return Err("return submitted but demo state invalid".into());
                }
                Pubkey::new_from_array(after.data[1..33].try_into().unwrap())
            };
            if observed != recipient {
                return Err("return submitted but recipient not observed".into());
            }
            println!("returned_admin={recipient}");
            Ok(())
        }
        "veto" if args.len() == 2 => {
            let guardian = signer(&context.guardian_keypair)?;
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            send(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                        AccountMeta::new_readonly(cfg, false),
                        AccountMeta::new(proposal_pda(guard, cfg, id), false),
                    ],
                    data: vec![3],
                },
            )
        }
        "execute" if args.len() == 2 => {
            let payer = signer(&context.admin_keypair)?;
            let id: u64 = args[1].parse().map_err(|_| "invalid proposal ID")?;
            let mut accounts = vec![
                AccountMeta::new(cfg, false),
                AccountMeta::new(proposal_pda(guard, cfg, id), false),
                AccountMeta::new_readonly(authority_pda(guard, state), false),
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(target, false),
            ];
            accounts.push(AccountMeta::new_readonly(programdata_pda(target), false));
            accounts.push(AccountMeta::new_readonly(target_pin_pda(guard, cfg), false));
            if context.target_kind == 1 {
                accounts.push(AccountMeta::new(freeze_record_pda(guard, state), false));
            }
            send_with_budget(
                &rpc,
                &payer,
                Instruction {
                    program_id: guard,
                    accounts,
                    data: vec![4],
                },
                true,
            )
        }
        "repin" if args.len() == 2 => {
            let admin = signer(&context.admin_keypair)?;
            let guardian = signer(&context.guardian_keypair)?;
            let finalized =
                RpcClient::new_with_commitment(&context.rpc, CommitmentConfig::finalized());
            // Both values come from the same finalized ProgramData snapshot as
            // the reviewed ELF. The on-chain guard rejects a change in either
            // field before this transaction lands.
            let (expected_hash, expected_authority, expected_slot, expected_len) =
                verify_reviewed_target_code(&finalized, target, &args[1])?;
            let mut instruction_data = vec![9];
            instruction_data.extend_from_slice(&expected_hash);
            instruction_data.extend_from_slice(expected_authority.as_ref());
            instruction_data.extend_from_slice(&expected_slot.to_le_bytes());
            instruction_data.extend_from_slice(&expected_len.to_le_bytes());
            let ix = Instruction {
                program_id: guard,
                accounts: vec![
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new_readonly(guardian.pubkey(), true),
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(target, false),
                    AccountMeta::new_readonly(programdata_pda(target), false),
                    AccountMeta::new(target_pin_pda(guard, cfg), false),
                ],
                data: instruction_data,
            };
            let blockhash = finalized
                .get_latest_blockhash()
                .map_err(|e| e.to_string())?;
            let mut instructions = Vec::with_capacity(2);
            instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(1_400_000));
            instructions.push(ix);
            let tx = Transaction::new_signed_with_payer(
                &instructions,
                Some(&admin.pubkey()),
                &[&admin, &guardian],
                blockhash,
            );
            let signature = finalized.send_and_confirm_transaction(&tx).map_err(|e| {
                // A failed transaction may already be in the bank's replay
                // cache. Use a simulation-only signature so diagnostics show
                // the program's actual rejection instead of AlreadyProcessed.
                let mut replay = tx.clone();
                replay
                    .signatures
                    .fill(solana_sdk::signature::Signature::new_unique());
                let logs = match finalized.simulate_transaction(&replay) {
                    Ok(simulation) => format!(
                        "{}; simulation error: {:?}",
                        simulation.value.logs.unwrap_or_default().join(" | "),
                        simulation.value.err
                    ),
                    Err(error) => format!("unavailable: {error}"),
                };
                format!(
                    "{e}; signature={}; simulation logs: {logs}",
                    tx.signatures[0]
                )
            })?;
            println!(
                "target_repin_signature={signature}\nreviewed_target_sha256={}\nreviewed_target_deploy_slot={}\nreviewed_upgrade_authority={}",
                hex::encode(expected_hash),
                expected_slot,
                expected_authority
            );
            Ok(())
        }
        "rotate-guardian" if args.len() == 2 => {
            let admin = signer(&context.admin_keypair)?;
            let old_guardian = signer(&context.guardian_keypair)?;
            let replacement = signer(&args[1])?;
            let accounts = vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new_readonly(old_guardian.pubkey(), true),
                AccountMeta::new_readonly(replacement.pubkey(), true),
                AccountMeta::new(cfg, false),
            ];
            let mut data = vec![5];
            data.extend_from_slice(replacement.pubkey().as_ref());
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let instructions = [Instruction {
                program_id: guard,
                accounts,
                data,
            }];
            let tx = Transaction::new_signed_with_payer(
                &instructions,
                Some(&admin.pubkey()),
                &[&admin, &old_guardian, &replacement],
                blockhash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}\nrun `guk config recover-adopt NEW_GUARDIAN_KEYPAIR` and restart worker");
            Ok(())
        }
        "rotate-admin" if args.len() == 2 => {
            let outgoing = signer(&context.admin_keypair)?;
            let guardian = signer(&context.guardian_keypair)?;
            let incoming = signer(&args[1])?;
            let now = rpc.get_slot().map_err(|e| e.to_string())?;
            let deadline = now
                .checked_add(number(&cfg_data, 259).min(600))
                .ok_or("deadline overflow")?;
            let mut data = vec![13];
            data.extend_from_slice(incoming.pubkey().as_ref());
            data.extend_from_slice(&number(&cfg_data, 155).to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            let instruction = Instruction {
                program_id: guard,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(outgoing.pubkey(), true),
                    AccountMeta::new_readonly(guardian.pubkey(), true),
                    AccountMeta::new_readonly(incoming.pubkey(), true),
                ],
                data,
            };
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &[instruction],
                Some(&outgoing.pubkey()),
                &[&outgoing, &guardian, &incoming],
                blockhash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}\nrun `guk config adopt-admin NEW_ADMIN_KEYPAIR` after finality");
            Ok(())
        }
        "adopt-admin" if args.len() == 2 => {
            let new_path = fs::canonicalize(&args[1]).map_err(|e| e.to_string())?;
            let incoming = signer(&new_path.to_string_lossy())?;
            let finalized_rpc =
                RpcClient::new_with_commitment(&context.rpc, CommitmentConfig::finalized());
            let finalized_config = guard_config(&finalized_rpc, guard, cfg)?;
            if finalized_config[3..35] != incoming.pubkey().to_bytes() || finalized_config[323] == 1
            {
                return Err(
                    "new admin must match finalized on-chain admin, with no pending recovery"
                        .into(),
                );
            }
            let mut next = context.clone();
            next.admin_keypair = new_path.to_string_lossy().into_owned();
            let path = context_path();
            let pending = path.with_extension(format!("gf-admin-pending-{}", std::process::id()));
            write_private_new(
                &pending,
                &serde_json::to_vec_pretty(&next).map_err(|e| e.to_string())?,
            )?;
            durable_rename(&pending, &path)?;
            println!("admin={}\ncontext_updated=true", incoming.pubkey());
            Ok(())
        }
        "rotate-council" if args.len() == 3 => {
            let index: usize = args[1]
                .parse()
                .map_err(|_| "council index must be 1, 2 or 3")?;
            if !(1..=3).contains(&index) {
                return Err("council index must be 1, 2 or 3".into());
            }
            let admin = signer(&context.admin_keypair)?;
            let guardian = signer(&context.guardian_keypair)?;
            let incoming = signer(&args[2])?;
            let mut recovery = [
                Pubkey::new_from_array(cfg_data[163..195].try_into().unwrap()),
                Pubkey::new_from_array(cfg_data[195..227].try_into().unwrap()),
                Pubkey::new_from_array(cfg_data[227..259].try_into().unwrap()),
            ];
            if recovery[index - 1] == incoming.pubkey() {
                return Err("council key unchanged".into());
            }
            recovery[index - 1] = incoming.pubkey();
            let now = rpc.get_slot().map_err(|e| e.to_string())?;
            let deadline = now
                .checked_add(number(&cfg_data, 259).min(600))
                .ok_or("deadline overflow")?;
            let mut data = vec![14];
            for key in recovery {
                data.extend_from_slice(key.as_ref());
            }
            data.extend_from_slice(&number(&cfg_data, 155).to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            let instruction = Instruction {
                program_id: guard,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new_readonly(guardian.pubkey(), true),
                    AccountMeta::new_readonly(incoming.pubkey(), true),
                ],
                data,
            };
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &[instruction],
                Some(&admin.pubkey()),
                &[&admin, &guardian, &incoming],
                blockhash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!(
                "signature={signature}\nnew_council_key={}",
                incoming.pubkey()
            );
            Ok(())
        }
        "recover-admin-start" if args.len() == 5 => {
            let guardian = signer(&context.guardian_keypair)?;
            let council_a = signer(&args[1])?;
            let council_b = signer(&args[2])?;
            let incoming = signer(&args[3])?;
            let deadline: u64 = args[4].parse().map_err(|_| "invalid deadline slot")?;
            let nonce = number(&cfg_data, 267);
            let mut data = vec![15];
            data.extend_from_slice(incoming.pubkey().as_ref());
            data.extend_from_slice(&nonce.to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            data.extend_from_slice(&number(&cfg_data, 155).to_le_bytes());
            let plan = Pubkey::find_program_address(&[b"admin-recovery", cfg.as_ref()], &guard).0;
            let instruction = Instruction {
                program_id: guard,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new(plan, false),
                    AccountMeta::new(guardian.pubkey(), true),
                    AccountMeta::new_readonly(council_a.pubkey(), true),
                    AccountMeta::new_readonly(council_b.pubkey(), true),
                    AccountMeta::new_readonly(incoming.pubkey(), true),
                    AccountMeta::new_readonly(system_program::id(), false),
                ],
                data,
            };
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &[instruction],
                Some(&guardian.pubkey()),
                &[&guardian, &council_a, &council_b, &incoming],
                blockhash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}\nadmin_recovery_nonce={nonce}");
            Ok(())
        }
        "recover-admin-status" if args.len() == 1 => {
            let plan = Pubkey::find_program_address(&[b"admin-recovery", cfg.as_ref()], &guard).0;
            let account = rpc.get_account(&plan).map_err(|e| e.to_string())?;
            if account.owner != guard
                || account.data.len() != 91
                || account.data[0] != 0xD9
                || account.data[3..35] != cfg.to_bytes()
            {
                return Err("invalid admin recovery plan".into());
            }
            let slot = rpc
                .get_slot_with_commitment(CommitmentConfig::confirmed())
                .map_err(|e| e.to_string())?;
            let expires = number(&cfg_data, 334);
            println!("status={}\nreplacement={}\nnonce={}\nready_slot={}\nexpires_slot={}\nactive={}\nepoch={}",
                account.data[2], Pubkey::new_from_array(account.data[35..67].try_into().unwrap()),
                number(&account.data, 67), number(&account.data, 75), expires,
                account.data[2] == 0 && expires != 0 && slot <= expires,
                number(&account.data, 83));
            Ok(())
        }
        "recover-admin-veto" if args.len() == 2 => {
            let guardian = signer(&context.guardian_keypair)?;
            let nonce: u64 = args[1].parse().map_err(|_| "invalid nonce")?;
            let plan = Pubkey::find_program_address(&[b"admin-recovery", cfg.as_ref()], &guard).0;
            let instruction = Instruction {
                program_id: guard,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new(plan, false),
                    AccountMeta::new_readonly(guardian.pubkey(), true),
                ],
                data: [&[16][..], &nonce.to_le_bytes()].concat(),
            };
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &[instruction],
                Some(&guardian.pubkey()),
                &[&guardian],
                blockhash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}");
            Ok(())
        }
        "recover-admin-finalize" if args.len() == 2 => {
            let guardian = signer(&context.guardian_keypair)?;
            let nonce: u64 = args[1].parse().map_err(|_| "invalid nonce")?;
            let plan = Pubkey::find_program_address(&[b"admin-recovery", cfg.as_ref()], &guard).0;
            let instruction = Instruction {
                program_id: guard,
                accounts: vec![AccountMeta::new(cfg, false), AccountMeta::new(plan, false)],
                data: [&[17][..], &nonce.to_le_bytes()].concat(),
            };
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &[instruction],
                Some(&guardian.pubkey()),
                &[&guardian],
                blockhash,
            );
            let confirmed_rpc =
                RpcClient::new_with_commitment(&context.rpc, CommitmentConfig::confirmed());
            let signature = confirmed_rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}\nrun `guk config adopt-admin NEW_ADMIN_KEYPAIR` after finality");
            Ok(())
        }
        "recover-start" if args.len() == 5 => {
            let council_a = signer(&args[1])?;
            let council_b = signer(&args[2])?;
            let replacement = signer(&args[3])?;
            let deadline: u64 = args[4].parse().map_err(|_| "invalid deadline slot")?;
            let nonce = number(&cfg_data, 267);
            let mut data = vec![6];
            data.extend_from_slice(replacement.pubkey().as_ref());
            data.extend_from_slice(&nonce.to_le_bytes());
            data.extend_from_slice(&deadline.to_le_bytes());
            let ix = Instruction {
                program_id: guard,
                accounts: vec![
                    AccountMeta::new(cfg, false),
                    AccountMeta::new_readonly(council_a.pubkey(), true),
                    AccountMeta::new_readonly(council_b.pubkey(), true),
                    AccountMeta::new_readonly(replacement.pubkey(), true),
                ],
                data,
            };
            let blockhash = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
            let tx = Transaction::new_signed_with_payer(
                &[ix],
                Some(&council_a.pubkey()),
                &[&council_a, &council_b, &replacement],
                blockhash,
            );
            let signature = rpc
                .send_and_confirm_transaction(&tx)
                .map_err(|e| e.to_string())?;
            println!("signature={signature}\nrecovery_nonce={nonce}");
            Ok(())
        }
        "recover-veto" if args.len() == 2 => {
            let guardian = signer(&context.guardian_keypair)?;
            let nonce: u64 = args[1].parse().map_err(|_| "invalid recovery nonce")?;
            send(
                &rpc,
                &guardian,
                Instruction {
                    program_id: guard,
                    accounts: vec![
                        AccountMeta::new(cfg, false),
                        AccountMeta::new_readonly(guardian.pubkey(), true),
                    ],
                    data: [&[7][..], &nonce.to_le_bytes()].concat(),
                },
            )
        }
        "recover-finalize" if args.len() == 2 => {
            let payer = signer(&context.admin_keypair)?;
            let nonce: u64 = args[1].parse().map_err(|_| "invalid recovery nonce")?;
            send(
                &rpc,
                &payer,
                Instruction {
                    program_id: guard,
                    accounts: vec![AccountMeta::new(cfg, false)],
                    data: [&[8][..], &nonce.to_le_bytes()].concat(),
                },
            )?;
            println!("run `guk config recover-adopt NEW_GUARDIAN_KEYPAIR` and restart worker");
            Ok(())
        }
        "recover-adopt" if args.len() == 2 => {
            let new_path = fs::canonicalize(&args[1]).map_err(|e| e.to_string())?;
            let replacement = signer(&new_path.to_string_lossy())?;
            let finalized_rpc =
                RpcClient::new_with_commitment(&context.rpc, CommitmentConfig::finalized());
            let finalized_config = guard_config(&finalized_rpc, guard, cfg)?;
            let chain_guardian =
                Pubkey::new_from_array(finalized_config[35..67].try_into().unwrap());
            if replacement.pubkey() != chain_guardian || finalized_config[323] == 1 {
                return Err("new guardian must match finalized on-chain guardian".into());
            }
            if context.target_kind == 1 {
                let market = finalized_rpc
                    .get_account(&state)
                    .map_err(|e| e.to_string())?;
                if market.owner != target
                    || market.data.len() != 290
                    || market.data[250..282] != risk_authority_pda(guard, state).to_bytes()
                {
                    return Err("finalized Solend risk authority does not match guarded PDA".into());
                }
            }
            let path = PathBuf::from(&context.policy_path);
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let mut policy: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let entry = policy["config_guards"]
                .as_array_mut()
                .and_then(|items| {
                    items
                        .iter_mut()
                        .find(|item| item["config_account"] == cfg.to_string())
                })
                .ok_or("DeFi guard missing from worker policy")?;
            entry["guardian_keypair"] = json!(new_path.to_string_lossy());
            let revision = policy["policy_revision"]
                .as_u64()
                .ok_or("missing policy revision")?
                .checked_add(1)
                .ok_or("policy revision overflow")?;
            policy["policy_revision"] = json!(revision);
            let mut next_context = context.clone();
            next_context.guardian_keypair = new_path.to_string_lossy().into_owned();
            let context_path = context_path();
            let pending_policy =
                path.with_extension(format!("gf-recovery-pending-{}", std::process::id()));
            let pending_context =
                context_path.with_extension(format!("gf-recovery-pending-{}", std::process::id()));
            write_private_new(
                &pending_policy,
                &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
            )?;
            write_private_new(
                &pending_context,
                &serde_json::to_vec_pretty(&next_context).map_err(|e| e.to_string())?,
            )?;
            let _policy_lock = lock_policy(&path)?;
            if fs::read(&path).map_err(|e| e.to_string())? != raw {
                return Err("worker policy changed during guardian adoption".into());
            }
            durable_rename(&pending_policy, &path)?;
            durable_rename(&pending_context, &context_path)?;
            println!(
                "guardian={}\npolicy_revision={}\nworker_restart_required=true",
                replacement.pubkey(),
                revision
            );
            Ok(())
        }
        _ => Err(HELP.into()),
    }
}

fn main() {
    if let Err(error) = run_args(&env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("gf-config: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_allow_next_is_disabled_even_without_context() {
        let args = ["allow-next", "withdraw-cap", "999", "999999"].map(str::to_owned);
        assert!(run_args(&args)
            .unwrap_err()
            .contains("unsigned allow-next is disabled"));
    }

    #[test]
    fn solend_owner_transfer_requires_explicit_local_fixture_mode() {
        let mut args = vec!["x".to_string(); 12];
        args[0] = "https://api.devnet.solana.com".to_string();
        args.extend(
            [
                "--target-kind",
                "solend",
                "--target-elf",
                "target.so",
                "--guard-elf",
                "guard.so",
                "--solend-fixture-only",
                "--apply",
            ]
            .map(str::to_string),
        );
        assert!(onboard(&args)
            .unwrap_err()
            .contains("disabled outside a local test-hooks fixture build"));
        args[0] = "http://127.0.0.1:8899".to_string();
        #[cfg(not(feature = "test-hooks"))]
        assert!(onboard(&args)
            .unwrap_err()
            .contains("disabled outside a local test-hooks fixture build"));
        args.retain(|item| item != "--solend-fixture-only");
        assert!(onboard(&args)
            .unwrap_err()
            .contains("disabled outside a local test-hooks fixture build"));
    }

    #[test]
    fn private_file_writer_rejects_replace_and_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = env::temp_dir().join(format!(
            "gf-private-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("policy.json");
        write_private_new(&path, b"secret-rpc-url").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_private_new(&path, b"replacement").is_err());
        let link = root.join("link.json");
        symlink(&path, &link).unwrap();
        assert!(write_private_new(&link, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"secret-rpc-url");
        fs::remove_file(link).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn policy_writers_cannot_overlap() {
        let policy = env::temp_dir().join(format!(
            "gf-policy-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&policy, b"{}").unwrap();
        let first = lock_policy(&policy).unwrap();
        assert!(lock_policy(&policy).is_err());
        let probe = |should_lock: bool| {
            let result = std::process::Command::new(env::current_exe().unwrap())
                .arg("policy_lock_child_probe")
                .env("GF_POLICY_LOCK_PROBE_PATH", &policy)
                .env(
                    "GF_POLICY_LOCK_PROBE_EXPECT",
                    if should_lock { "true" } else { "false" },
                )
                .status()
                .unwrap();
            assert!(result.success());
        };
        probe(false);
        drop(first);
        let second = lock_policy(&policy).unwrap();
        drop(second);
        probe(true);
        let mut lock_name = policy.into_os_string();
        fs::remove_file(PathBuf::from(&lock_name)).unwrap();
        lock_name.push(".gf-lock");
        fs::remove_file(PathBuf::from(lock_name)).unwrap();
    }

    #[test]
    fn policy_lock_child_probe() {
        let Ok(path) = env::var("GF_POLICY_LOCK_PROBE_PATH") else {
            return;
        };
        let should_lock = env::var("GF_POLICY_LOCK_PROBE_EXPECT").unwrap() == "true";
        assert_eq!(lock_policy(Path::new(&path)).is_ok(), should_lock);
    }
}
