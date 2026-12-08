//! Short operator CLI. `gfctl` remains the low-level command used by localnet scripts.
#[allow(dead_code)]
#[path = "gf-config.rs"]
mod gf_config;
#[path = "common/gf-connect.rs"]
mod gf_connect;
#[allow(dead_code)]
#[path = "gf-fee.rs"]
mod gf_fee;
#[allow(dead_code)]
#[path = "gfctl.rs"]
mod gfctl;

use serde::{Deserialize, Serialize};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    bpf_loader_upgradeable, commitment_config::CommitmentConfig, pubkey::Pubkey,
    signature::read_keypair_file, signature::Signer,
};
use spl_token_2022::{
    extension::{transfer_fee::TransferFeeConfig, BaseStateWithExtensions, StateWithExtensions},
    state::Mint,
};
use std::{env, fs, path::PathBuf, str::FromStr};

const HELP: &str = "Guardian Kit commands:
  guk connect inspect [--squads MULTISIG VAULT_INDEX]  Read-only authority discovery
  guk connect plan POLICY DELAY RECOVERY_DELAY R1 R2 R3 [--squads MULTISIG VAULT_INDEX]
  guk connect propose-squads POLICY DELAY RECOVERY_DELAY R1 R2 R3 --squads MULTISIG VAULT_INDEX
  guk connect propose-upgrade-squads BUFFER --squads MULTISIG VAULT_INDEX
  guk connect propose-return-squads RECIPIENT --squads MULTISIG VAULT_INDEX
  guk connect verify POLICY [--squads MULTISIG VAULT_INDEX] [--expect DELAY RECOVERY_DELAY R1 R2 R3] [--write-policy]
                            Verify finalized authority and reviewed roles before creating worker policy
  guk config ...           DeFi collateral, oracle, withdrawal-cap guard (see `guk config help`)
  guk policy revoke-upgrade POLICY_FILE ID
  guk policy revoke-fee POLICY_FILE MINT ID
  guk policy approve-fee-recovery POLICY_FILE MINT admin NONCE NEW_ADMIN EXPIRES_SLOT
  guk policy approve-fee-recovery POLICY_FILE MINT guardian NONCE NEW_GUARDIAN EXPIRES_SLOT COUNCIL_1 COUNCIL_2 COUNCIL_3
  guk policy revoke-fee-recovery POLICY_FILE MINT admin|guardian NONCE
  guk setup RPC_URL TIMELOCK TARGET [--payer KEYPAIR] [--proposer KEYPAIR]
           [--guardian KEYPAIR] [--upgrade-authority KEYPAIR]
  guk check                 Check that the timelock cannot be upgraded
  guk context               Show the saved RPC, programs, and key paths
  guk addresses             Show config and authority addresses
  guk roles                 Show current guardian, proposer, recovery council
  guk status ID             Show a proposal
  guk hash BUFFER           Hash a finalized buffer
  guk propose BUFFER        Submit with configured proposer (or payer)
  guk ack ID SHA256 UNTIL_SLOT  Approve exact proposal until a specified slot
  guk cancel ID             Guardian vetoes a pending upgrade
  guk execute ID            Execute with configured payer
  guk return-propose RECIPIENT_ADDRESS  Request guarded authority return
  guk return-status         Inspect pending authority return
  guk return-ack NONCE RECIPIENT_ADDRESS UNTIL_SLOT  Guardian approves exact return
  guk return-cancel         Guardian vetoes pending return
  guk return-execute [RECIPIENT_KEYPAIR]  Execute approved return after recipient signs
  guk cleanup-buffer ID     Close an old frozen buffer after authority return; refund its recorded spill account
  guk init DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3
  guk init GUARDIAN_ADDRESS DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3
  guk onboard POLICY_FILE DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3 [--apply]
  guk onboard-fee POLICY_FILE FEE_PROGRAM MINT FEE_ADMIN_KEYPAIR DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3 [--apply]
  guk rotate RECOVERY_KEYPAIR NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 [NEW_ROLE_KEYPAIR ...]
  guk prepare-rotate PAYER_ADDRESS RECOVERY_ADDRESS NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 FILE
  guk recover-start RECOVERY_A_KEYPAIR RECOVERY_B_KEYPAIR NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 NOT_AFTER_SLOT [NEW_ROLE_KEYPAIR ...]
  guk prepare-recover-start PAYER_ADDRESS RECOVERY_A_ADDRESS RECOVERY_B_ADDRESS NEW_PROPOSER NEW_GUARDIAN NEW_RECOVERY_1 NEW_RECOVERY_2 NEW_RECOVERY_3 NOT_AFTER_SLOT FILE
  guk recover-veto NONCE
  guk recover-finalize NONCE
  guk sign-tx FILE KEYPAIR   Sign a prepared transaction on this machine
  guk submit-tx FILE         Submit after every required signer has signed

Run setup once per project. Context is saved in .gf.local.json (Git ignored).
Onboard previews the roles and worker policy. --apply explicitly initializes the
on-chain guard and creates POLICY_FILE; it never overwrites an existing file.
Use GF_CONFIG=/path/to/file to select a different context.";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Context {
    rpc_url: String,
    timelock: String,
    target: String,
    #[serde(default)]
    payer: Option<String>,
    #[serde(default)]
    proposer: Option<String>,
    #[serde(default)]
    guardian: Option<String>,
    #[serde(default)]
    upgrade_authority: Option<String>,
}

fn config_path() -> PathBuf {
    env::var_os("GF_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".gf.local.json"))
}

fn policy_revoke(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|command| {
        command == "approve-fee-recovery" || command == "revoke-fee-recovery"
    }) {
        return policy_fee_recovery(args);
    }
    if args.len() != 3 && args.len() != 4 {
        return Err(HELP.into());
    }
    let fee = match args[0].as_str() {
        "revoke-upgrade" if args.len() == 3 => false,
        "revoke-fee" if args.len() == 4 => true,
        _ => return Err(HELP.into()),
    };
    let path = fs::canonicalize(&args[1]).map_err(|e| e.to_string())?;
    let id_index = if fee { 3 } else { 2 };
    let id: u64 = args[id_index].parse().map_err(|_| "invalid proposal ID")?;
    let mint = fee
        .then(|| Pubkey::from_str(&args[2]).map_err(|e| e.to_string()))
        .transpose()?;
    let _lock = gf_config::lock_policy_wait(&path)?;
    let raw = fs::read(&path).map_err(|e| e.to_string())?;
    let mut policy: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let approvals = if let Some(mint) = mint {
        let mint_text = mint.to_string();
        let matches_single = policy
            .get("fee_guard")
            .is_some_and(|item| !item.is_null() && item["mint"] == mint_text);
        let matches_many = policy["fee_guards"].as_array().map_or(0, |items| {
            items
                .iter()
                .filter(|item| item["mint"] == mint_text)
                .count()
        });
        if usize::from(matches_single) + matches_many != 1 {
            return Err("fee mint must match exactly one configured guard".into());
        }
        let entry = if matches_single {
            &mut policy["fee_guard"]
        } else {
            policy["fee_guards"]
                .as_array_mut()
                .ok_or("invalid fee_guards")?
                .iter_mut()
                .find(|item| item["mint"] == mint_text)
                .ok_or("fee mint not found")?
        };
        entry["approved_changes"]
            .as_array_mut()
            .ok_or("invalid fee approved_changes")?
    } else {
        policy["approved_proposals"]
            .as_array_mut()
            .ok_or("invalid approved_proposals")?
    };
    let before = approvals.len();
    approvals.retain(|item| item["id"] != id);
    if approvals.len() == before {
        return Err("approval ID not present in policy".into());
    }
    let revision = policy["policy_revision"]
        .as_u64()
        .ok_or("invalid policy_revision")?
        .checked_add(1)
        .ok_or("policy revision overflow")?;
    policy["policy_revision"] = serde_json::json!(revision);
    let temp = path.with_extension(format!("gf-pending-{}", std::process::id()));
    gf_config::write_private_new(
        &temp,
        &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
    )?;
    if fs::read(&path).map_err(|e| e.to_string())? != raw {
        return Err(format!(
            "policy changed concurrently; staged policy at {}",
            temp.display()
        ));
    }
    gf_config::durable_rename(&temp, &path)?;
    println!("revoked_proposal_id={id}\npolicy_revision={revision}");
    println!("onchain_veto=not_sent_worker_required");
    println!("warning=verify guardian worker Cancel before ETA");
    Ok(())
}

fn policy_fee_recovery(args: &[String]) -> Result<(), String> {
    let approve = args
        .first()
        .is_some_and(|item| item == "approve-fee-recovery");
    if (approve && !matches!(args.len(), 7 | 10)) || (!approve && args.len() != 5) {
        return Err(HELP.into());
    }
    let path = fs::canonicalize(&args[1]).map_err(|e| e.to_string())?;
    let mint = Pubkey::from_str(&args[2]).map_err(|e| e.to_string())?;
    let kind = args[3].as_str();
    if kind != "admin" && kind != "guardian" {
        return Err("recovery kind must be admin or guardian".into());
    }
    if approve && ((kind == "admin" && args.len() != 7) || (kind == "guardian" && args.len() != 10))
    {
        return Err(
            "admin recovery omits council; guardian recovery requires three council keys".into(),
        );
    }
    let nonce: u64 = args[4].parse().map_err(|_| "invalid recovery nonce")?;
    let replacement = if approve {
        let key = Pubkey::from_str(&args[5]).map_err(|e| e.to_string())?;
        if key == Pubkey::default() {
            return Err("zero replacement key".into());
        }
        Some(key)
    } else {
        None
    };
    let expiry = if approve {
        let slot: u64 = args[6].parse().map_err(|_| "invalid expiry slot")?;
        if slot == 0 {
            return Err("zero expiry slot".into());
        }
        Some(slot)
    } else {
        None
    };
    let council = if approve && kind == "guardian" {
        let keys = [
            Pubkey::from_str(&args[7]).map_err(|e| e.to_string())?,
            Pubkey::from_str(&args[8]).map_err(|e| e.to_string())?,
            Pubkey::from_str(&args[9]).map_err(|e| e.to_string())?,
        ];
        if keys
            .iter()
            .any(|key| *key == Pubkey::default() || Some(*key) == replacement)
            || keys[0] == keys[1]
            || keys[0] == keys[2]
            || keys[1] == keys[2]
        {
            return Err(
                "council keys must be distinct, nonzero and different from guardian".into(),
            );
        }
        Some(keys.map(|key| key.to_string()))
    } else {
        None
    };
    let _lock = gf_config::lock_policy_wait(&path)?;
    let raw = fs::read(&path).map_err(|e| e.to_string())?;
    let mut policy: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let mint_text = mint.to_string();
    let single = policy
        .get("fee_guard")
        .is_some_and(|item| !item.is_null() && item["mint"] == mint_text);
    let many = policy["fee_guards"].as_array().map_or(0, |items| {
        items
            .iter()
            .filter(|item| item["mint"] == mint_text)
            .count()
    });
    if usize::from(single) + many != 1 {
        return Err("fee mint must match exactly one configured guard".into());
    }
    let entry = if single {
        &mut policy["fee_guard"]
    } else {
        policy["fee_guards"]
            .as_array_mut()
            .ok_or("invalid fee_guards")?
            .iter_mut()
            .find(|item| item["mint"] == mint_text)
            .ok_or("fee mint not found")?
    };
    if entry.get("approved_recoveries").is_none() {
        entry["approved_recoveries"] = serde_json::json!([]);
    }
    let approvals = entry["approved_recoveries"]
        .as_array_mut()
        .ok_or("invalid approved_recoveries")?;
    let before = approvals.len();
    approvals.retain(|item| item["kind"] != kind || item["nonce"] != nonce);
    if approve {
        approvals.push(serde_json::json!({
            "kind": kind, "nonce": nonce, "replacement": replacement.unwrap().to_string(),
            "expires_at_slot": expiry.unwrap(), "council": council
        }));
    } else if approvals.len() == before {
        return Err("recovery approval not present in policy".into());
    }
    let revision = policy["policy_revision"]
        .as_u64()
        .ok_or("invalid policy_revision")?
        .checked_add(1)
        .ok_or("policy revision overflow")?;
    policy["policy_revision"] = serde_json::json!(revision);
    let temp = path.with_extension(format!("gf-pending-{}", std::process::id()));
    gf_config::write_private_new(
        &temp,
        &serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
    )?;
    if fs::read(&path).map_err(|e| e.to_string())? != raw {
        return Err(format!(
            "policy changed concurrently; staged policy at {}",
            temp.display()
        ));
    }
    gf_config::durable_rename(&temp, &path)?;
    println!(
        "recovery_approval={}\nkind={}\nnonce={}\npolicy_revision={}",
        if approve { "added" } else { "removed" },
        kind,
        nonce,
        revision
    );
    Ok(())
}

fn key_path<'a>(field: &'a Option<String>, name: &str) -> Result<&'a str, String> {
    field
        .as_deref()
        .ok_or_else(|| format!("{name} keypair is missing; add --{name} in `guk setup`"))
}

#[derive(Debug)]
struct OnboardPlan {
    init_args: Vec<String>,
    policy: serde_json::Value,
    policy_path: PathBuf,
    guardian: Pubkey,
    proposer: Pubkey,
    recovery: [Pubkey; 3],
    config: Pubkey,
    authority: Pubkey,
}

fn onboard_plan(context: &Context, args: &[String]) -> Result<(OnboardPlan, bool), String> {
    let apply = args.last().map(String::as_str) == Some("--apply");
    let values = if apply { &args[..args.len() - 1] } else { args };
    if values.len() != 6 {
        return Err("usage: guk onboard POLICY_FILE DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3 [--apply]".into());
    }
    let delay: u64 = values[1]
        .parse()
        .map_err(|_| "DELAY_SLOTS must be a positive integer")?;
    let recovery_delay: u64 = values[2]
        .parse()
        .map_err(|_| "RECOVERY_DELAY_SLOTS must be a positive integer")?;
    if delay < 300 || recovery_delay < 3000 || recovery_delay < delay {
        return Err(
            "delay must be >=300 slots; recovery delay must be >=3000 slots and >= delay".into(),
        );
    }
    let guardian = read_keypair_file(key_path(&context.guardian, "guardian")?)
        .map_err(|error| format!("cannot read guardian keypair: {error}"))?
        .pubkey();
    let proposer = read_keypair_file(
        context
            .proposer
            .as_deref()
            .or(context.payer.as_deref())
            .ok_or("proposer or payer keypair is missing")?,
    )
    .map_err(|error| format!("cannot read proposer keypair: {error}"))?
    .pubkey();
    let admin = read_keypair_file(key_path(&context.upgrade_authority, "upgrade-authority")?)
        .map_err(|error| format!("cannot read current upgrade authority: {error}"))?
        .pubkey();
    if admin == guardian || proposer == guardian {
        return Err("guardian must be independent of the current authority and proposer".into());
    }
    let recovery = [
        Pubkey::from_str(&values[3]).map_err(|e| format!("invalid RECOVERY_1: {e}"))?,
        Pubkey::from_str(&values[4]).map_err(|e| format!("invalid RECOVERY_2: {e}"))?,
        Pubkey::from_str(&values[5]).map_err(|e| format!("invalid RECOVERY_3: {e}"))?,
    ];
    for (index, key) in recovery.iter().enumerate() {
        if *key == guardian || *key == proposer || *key == admin || recovery[..index].contains(key)
        {
            return Err(format!(
                "RECOVERY_{} must be a distinct, independently held key",
                index + 1
            ));
        }
    }
    let timelock = Pubkey::from_str(&context.timelock).map_err(|e| e.to_string())?;
    let target = Pubkey::from_str(&context.target).map_err(|e| e.to_string())?;
    let config = Pubkey::find_program_address(&[b"config", target.as_ref()], &timelock).0;
    let authority = Pubkey::find_program_address(&[b"authority", target.as_ref()], &timelock).0;
    let mut init_args = vec!["init".to_string()];
    init_args.extend(values[1..].iter().cloned());
    let init_args = translate(context, &init_args)?;
    let guardian_path = fs::canonicalize(key_path(&context.guardian, "guardian")?)
        .map_err(|error| format!("cannot resolve guardian keypair path: {error}"))?;
    let policy = serde_json::json!({
        "rpc_url": context.rpc_url,
        "timelock_program": context.timelock,
        "config_account": config.to_string(),
        "guardian_keypair": guardian_path.to_string_lossy(),
        "alert_webhook_url": null,
        "feed_stale_after_secs": 30,
        "policy_revision": 1,
        "approved_proposals": []
    });
    Ok((
        OnboardPlan {
            init_args,
            policy,
            policy_path: PathBuf::from(&values[0]),
            guardian,
            proposer,
            recovery,
            config,
            authority,
        },
        apply,
    ))
}

fn onboard_chain_check(
    context: &Context,
    plan: &OnboardPlan,
    after_init: bool,
) -> Result<(), String> {
    let commitment = if after_init {
        CommitmentConfig::confirmed()
    } else {
        CommitmentConfig::finalized()
    };
    let rpc = RpcClient::new_with_commitment(&context.rpc_url, commitment);
    let target = Pubkey::from_str(&context.target).map_err(|e| e.to_string())?;
    let program = rpc
        .get_account(&target)
        .map_err(|e| format!("cannot read target: {e}"))?;
    let programdata_address = gfctl::programdata_of(&target, &program)?;
    let programdata = rpc
        .get_account(&programdata_address)
        .map_err(|e| format!("cannot read target ProgramData: {e}"))?;
    if programdata.owner != bpf_loader_upgradeable::id()
        || programdata.data.len() < 45
        || programdata.data[0..4] != [3, 0, 0, 0]
        || programdata.data[12] != 1
    {
        return Err("target has no readable loader-v3 upgrade authority".into());
    }
    let observed = Pubkey::try_from(&programdata.data[13..45]).map_err(|e| e.to_string())?;
    let expected = if after_init {
        plan.authority
    } else {
        read_keypair_file(key_path(&context.upgrade_authority, "upgrade-authority")?)
            .map_err(|error| error.to_string())?
            .pubkey()
    };
    if observed != expected {
        return Err(format!(
            "target upgrade authority is {observed}, expected {expected}"
        ));
    }
    let config = rpc
        .get_account_with_commitment(&plan.config, commitment)
        .map_err(|e| format!("cannot read guard config: {e}"))?
        .value;
    let timelock = Pubkey::from_str(&context.timelock).map_err(|e| e.to_string())?;
    if after_init
        && config
            .as_ref()
            .is_none_or(|account| account.owner != timelock)
    {
        return Err("guard config was not observed after init".into());
    }
    if !after_init && config.is_some() {
        return Err(
            "guard config already exists or was released; inspect active roles, or use a fresh immutable guard program ID to reconnect"
                .into(),
        );
    }
    Ok(())
}

fn onboard(context: &Context, args: &[String]) -> Result<(), String> {
    let (plan, apply) = onboard_plan(context, args)?;
    println!("target={}\ntimelock={}\ncurrent_upgrade_authority={}\nproposer={}\nguardian={}\nrecovery_1={}\nrecovery_2={}\nrecovery_3={}\nconfig={}\nnew_upgrade_authority={}\nworker_policy={}",
        context.target, context.timelock,
        read_keypair_file(key_path(&context.upgrade_authority, "upgrade-authority")?)
            .map_err(|error| error.to_string())?.pubkey(),
        plan.proposer, plan.guardian, plan.recovery[0], plan.recovery[1], plan.recovery[2],
        plan.config, plan.authority, plan.policy_path.display());
    if !apply {
        println!("preview_only=true\nOn-chain state has not been checked. Run the same command with --apply to run preflight, sign the authority transfer, and create the policy file.");
        return Ok(());
    }
    gfctl::run(&[
        "gfctl".into(),
        "timelock-check".into(),
        context.rpc_url.clone(),
        context.timelock.clone(),
    ])?;
    onboard_chain_check(context, &plan, false)?;
    // Do not transfer authority unless the operator has a fresh, exclusive destination for
    // the policy. This also prevents quietly replacing an existing production policy.
    let policy_bytes = serde_json::to_vec_pretty(&plan.policy).map_err(|e| e.to_string())?;
    gf_config::write_private_new(&plan.policy_path, &policy_bytes)?;
    // gfctl::init repeats the immutable-timelock preflight and signs with the configured
    // payer and current authority; onboarding never imports or creates operator keys.
    if let Err(error) = gfctl::run(&plan.init_args) {
        return Err(format!("on-chain init failed; unused policy file remains at {}. Check `guk roles` and target authority before retrying; remove that file only if init did not land, then rerun onboarding: {error}", plan.policy_path.display()));
    }
    onboard_chain_check(context, &plan, true).map_err(|error| format!(
        "init was submitted, but post-init verification failed: {error}. Do not rerun blindly; inspect `guk roles` and the target authority"
    ))?;
    println!("onboarded=true\nStart the worker with the generated policy only after verifying the roles and authority on-chain.");
    Ok(())
}

#[derive(Debug)]
struct FeeOnboardPlan {
    policy_path: PathBuf,
    policy_before: Vec<u8>,
    policy_after: serde_json::Value,
    program: Pubkey,
    mint: Pubkey,
    config: Pubkey,
    authority: Pubkey,
    admin: Pubkey,
    guardian: Pubkey,
    recovery: [Pubkey; 3],
    init_args: Vec<String>,
}

fn fee_onboard_plan(context: &Context, args: &[String]) -> Result<(FeeOnboardPlan, bool), String> {
    let apply = args.last().map(String::as_str) == Some("--apply");
    let values = if apply { &args[..args.len() - 1] } else { args };
    if values.len() != 9 {
        return Err("usage: guk onboard-fee POLICY_FILE FEE_PROGRAM MINT FEE_ADMIN_KEYPAIR DELAY_SLOTS RECOVERY_DELAY_SLOTS RECOVERY_1 RECOVERY_2 RECOVERY_3 [--apply]".into());
    }
    let program = Pubkey::from_str(&values[1]).map_err(|e| format!("invalid FEE_PROGRAM: {e}"))?;
    let mint = Pubkey::from_str(&values[2]).map_err(|e| format!("invalid MINT: {e}"))?;
    let admin = read_keypair_file(&values[3])
        .map_err(|e| format!("cannot read fee admin keypair: {e}"))?
        .pubkey();
    let delay: u64 = values[4]
        .parse()
        .map_err(|_| "DELAY_SLOTS must be a positive integer")?;
    let recovery_delay: u64 = values[5]
        .parse()
        .map_err(|_| "RECOVERY_DELAY_SLOTS must be a positive integer")?;
    if delay < 300 || recovery_delay < 3000 || recovery_delay < delay {
        return Err(
            "delay must be >=300 slots; recovery delay must be >=3000 slots and >= delay".into(),
        );
    }
    let recovery = [
        Pubkey::from_str(&values[6]).map_err(|e| format!("invalid RECOVERY_1: {e}"))?,
        Pubkey::from_str(&values[7]).map_err(|e| format!("invalid RECOVERY_2: {e}"))?,
        Pubkey::from_str(&values[8]).map_err(|e| format!("invalid RECOVERY_3: {e}"))?,
    ];
    let guardian_path = fs::canonicalize(key_path(&context.guardian, "guardian")?)
        .map_err(|e| format!("cannot resolve guardian keypair path: {e}"))?;
    let guardian = read_keypair_file(&guardian_path)
        .map_err(|e| format!("cannot read guardian keypair: {e}"))?
        .pubkey();
    if guardian == admin {
        return Err("fee admin and guardian must be independent".into());
    }
    for (index, key) in recovery.iter().enumerate() {
        if *key == guardian || *key == admin || recovery[..index].contains(key) {
            return Err(format!(
                "RECOVERY_{} must be a distinct, independently held key",
                index + 1
            ));
        }
    }
    let payer_path = key_path(&context.payer, "payer")?;
    read_keypair_file(payer_path).map_err(|e| format!("cannot read payer keypair: {e}"))?;
    let policy_path = fs::canonicalize(&values[0])
        .map_err(|e| format!("cannot resolve existing worker policy {}: {e}", values[0]))?;
    let policy_before = fs::read(&policy_path).map_err(|e| {
        format!(
            "cannot read existing upgrade policy {}: {e}",
            policy_path.display()
        )
    })?;
    let mut policy_after: serde_json::Value = serde_json::from_slice(&policy_before)
        .map_err(|e| format!("invalid existing worker policy: {e}"))?;
    let upgrade_config = Pubkey::find_program_address(
        &[
            b"config",
            Pubkey::from_str(&context.target)
                .map_err(|e| e.to_string())?
                .as_ref(),
        ],
        &Pubkey::from_str(&context.timelock).map_err(|e| e.to_string())?,
    )
    .0;
    if policy_after["rpc_url"] != context.rpc_url
        || policy_after["timelock_program"] != context.timelock
        || policy_after["config_account"] != upgrade_config.to_string()
        || policy_after["guardian_keypair"] != guardian_path.to_string_lossy().as_ref()
    {
        return Err("worker policy does not match this guk context; do not mix protocols".into());
    }
    let object = policy_after
        .as_object_mut()
        .ok_or("worker policy must be a JSON object")?;
    let mut guards = match object.remove("fee_guards") {
        Some(serde_json::Value::Array(guards)) => guards,
        Some(_) => return Err("fee_guards must be an array".into()),
        None => Vec::new(),
    };
    if let Some(single) = object.remove("fee_guard") {
        guards.push(single);
    }
    if guards.iter().any(|item| item["mint"] == mint.to_string()) {
        return Err(format!("mint {mint} is already registered"));
    }
    let config = Pubkey::find_program_address(&[b"fee-config", mint.as_ref()], &program).0;
    let authority = Pubkey::find_program_address(&[b"fee-authority", mint.as_ref()], &program).0;
    guards.push(serde_json::json!({
        "program": program.to_string(),
        "config_account": config.to_string(),
        "mint": mint.to_string(),
        "approved_changes": []
    }));
    object.insert("fee_guards".into(), serde_json::Value::Array(guards));
    let revision = object
        .get("policy_revision")
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    object.insert(
        "policy_revision".into(),
        serde_json::json!(revision.checked_add(1).ok_or("policy revision overflow")?),
    );
    let init_args = vec![
        "gf-fee".to_string(),
        context.rpc_url.clone(),
        program.to_string(),
        mint.to_string(),
        "init".into(),
        payer_path.to_string(),
        values[3].clone(),
        guardian.to_string(),
        delay.to_string(),
        recovery[0].to_string(),
        recovery[1].to_string(),
        recovery[2].to_string(),
        recovery_delay.to_string(),
    ];
    Ok((
        FeeOnboardPlan {
            policy_path,
            policy_before,
            policy_after,
            program,
            mint,
            config,
            authority,
            admin,
            guardian,
            recovery,
            init_args,
        },
        apply,
    ))
}

fn onboard_fee(context: &Context, args: &[String]) -> Result<(), String> {
    let (plan, apply) = fee_onboard_plan(context, args)?;
    println!("fee_program={}\nmint={}\nfee_admin={}\nguardian={}\nrecovery_1={}\nrecovery_2={}\nrecovery_3={}\nconfig={}\nnew_fee_authority={}\nworker_policy={}",
        plan.program, plan.mint, plan.admin, plan.guardian, plan.recovery[0], plan.recovery[1], plan.recovery[2],
        plan.config, plan.authority, plan.policy_path.display());
    if !apply {
        println!("preview_only=true\nRun the same command with --apply to run preflight, initialize the fee guard, and update the worker policy.");
        return Ok(());
    }
    // Serialize policy mutations before any on-chain authority handoff.
    let _policy_lock = gf_config::lock_policy(&plan.policy_path)?;
    if fs::read(&plan.policy_path).map_err(|e| e.to_string())? != plan.policy_before {
        return Err("worker policy changed before fee onboarding; preview again".into());
    }
    gf_fee::run_args(&[
        "gf-fee".into(),
        context.rpc_url.clone(),
        plan.program.to_string(),
        plan.mint.to_string(),
        "check".into(),
    ])?;
    let rpc = RpcClient::new_with_commitment(&context.rpc_url, CommitmentConfig::finalized());
    let mint_account = rpc
        .get_account(&plan.mint)
        .map_err(|e| format!("cannot read mint: {e}"))?;
    let token_2022 = Pubkey::from_str("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb").unwrap();
    if mint_account.owner != token_2022 {
        return Err("mint is not owned by Token-2022".into());
    }
    let mint_state = StateWithExtensions::<Mint>::unpack(&mint_account.data)
        .map_err(|e| format!("invalid Token-2022 mint: {e}"))?;
    let fee_state = mint_state
        .get_extension::<TransferFeeConfig>()
        .map_err(|e| format!("mint has no transfer-fee extension: {e}"))?;
    let current_fee_authority: Option<Pubkey> = fee_state.transfer_fee_config_authority.into();
    if current_fee_authority != Some(plan.admin) {
        return Err(format!(
            "mint fee authority is {current_fee_authority:?}, expected {}",
            plan.admin
        ));
    }
    if rpc
        .get_account_with_commitment(&plan.config, CommitmentConfig::finalized())
        .map_err(|e| format!("cannot read fee config: {e}"))?
        .value
        .is_some()
    {
        return Err("fee guard config already exists".into());
    }
    // A replacement file is prepared before any authority transfer. The original policy is
    // left untouched until on-chain init and its confirmed state have been observed.
    let pending_path = plan
        .policy_path
        .with_extension(format!("gf-pending-{}", std::process::id()));
    gf_config::write_private_new(
        &pending_path,
        &serde_json::to_vec_pretty(&plan.policy_after).map_err(|e| e.to_string())?,
    )?;
    if let Err(error) = gf_fee::run_args(&plan.init_args) {
        return Err(format!("fee init failed; original policy is untouched and pending policy is at {}. Inspect the mint before retrying: {error}", pending_path.display()));
    }
    let confirmed_rpc =
        RpcClient::new_with_commitment(&context.rpc_url, CommitmentConfig::confirmed());
    let config_account = confirmed_rpc
        .get_account(&plan.config)
        .map_err(|e| format!("fee init submitted but config could not be verified: {e}"))?;
    if config_account.owner != plan.program
        || config_account.data.len() != 412
        || config_account.data[0] != 0xE1
    {
        return Err(format!(
            "fee init submitted but config is invalid; pending policy remains at {}",
            pending_path.display()
        ));
    }
    let confirmed_mint = confirmed_rpc
        .get_account(&plan.mint)
        .map_err(|e| format!("fee init submitted but mint could not be verified: {e}"))?;
    let mint_state = StateWithExtensions::<Mint>::unpack(&confirmed_mint.data)
        .map_err(|e| format!("fee init submitted but mint is invalid: {e}"))?;
    let fee_state = mint_state
        .get_extension::<TransferFeeConfig>()
        .map_err(|e| format!("fee init submitted but transfer-fee extension is missing: {e}"))?;
    let current_fee_authority: Option<Pubkey> = fee_state.transfer_fee_config_authority.into();
    if current_fee_authority != Some(plan.authority) {
        return Err(format!(
            "fee init submitted but mint fee authority is {current_fee_authority:?}, expected {}",
            plan.authority
        ));
    }
    let current_policy =
        fs::read(&plan.policy_path).map_err(|e| format!("cannot reread worker policy: {e}"))?;
    if current_policy != plan.policy_before {
        return Err(format!("worker policy changed during fee init; original was not overwritten. New policy remains at {}", pending_path.display()));
    }
    gf_config::durable_rename(&pending_path, &plan.policy_path).map_err(|e| {
        format!(
            "fee init succeeded but policy replacement failed; new policy remains at {}: {e}",
            pending_path.display()
        )
    })?;
    println!("fee_onboarded=true\nRestart the worker to load the added fee guard; verify mint authority and roles first.");
    Ok(())
}

fn setup(args: &[String]) -> Result<(), String> {
    if args.len() < 3 || (args.len() - 3) % 2 != 0 {
        return Err(HELP.into());
    }
    Pubkey::from_str(&args[1]).map_err(|e| format!("invalid timelock address: {e}"))?;
    Pubkey::from_str(&args[2]).map_err(|e| format!("invalid target address: {e}"))?;
    if !args[0].starts_with("http://") && !args[0].starts_with("https://") {
        return Err("RPC_URL must start with http:// or https://".into());
    }
    let mut context = Context {
        rpc_url: args[0].clone(),
        timelock: args[1].clone(),
        target: args[2].clone(),
        payer: None,
        proposer: None,
        guardian: None,
        upgrade_authority: None,
    };
    for pair in args[3..].chunks_exact(2) {
        read_keypair_file(&pair[1]).map_err(|error| format!("cannot read {}: {error}", pair[0]))?;
        match pair[0].as_str() {
            "--payer" => context.payer = Some(pair[1].clone()),
            "--proposer" => context.proposer = Some(pair[1].clone()),
            "--guardian" => context.guardian = Some(pair[1].clone()),
            "--upgrade-authority" => context.upgrade_authority = Some(pair[1].clone()),
            other => return Err(format!("unknown setup option {other}\n{HELP}")),
        }
    }
    let path = config_path();
    gf_config::write_private_new(
        &path,
        &serde_json::to_vec_pretty(&context).map_err(|e| e.to_string())?,
    )?;
    println!(
        "Saved context in {}. Try `guk check` or `guk status ID`.",
        path.display()
    );
    Ok(())
}

fn translate(context: &Context, args: &[String]) -> Result<Vec<String>, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(HELP.into());
    };
    let mut out = vec!["gfctl".to_string()];
    if command == "check" {
        if args.len() != 1 {
            return Err("usage: guk check".into());
        }
        out.extend(["timelock-check", &context.rpc_url, &context.timelock].map(str::to_owned));
        return Ok(out);
    }
    if command == "sign-tx" && args.len() == 3 {
        out.extend(
            [
                "sign-tx",
                &args[1],
                &args[2],
                &context.timelock,
                &context.target,
            ]
            .map(str::to_owned),
        );
        return Ok(out);
    }
    if command == "submit-tx" && args.len() == 2 {
        out.extend(
            [
                "submit-tx",
                &context.rpc_url,
                &args[1],
                &context.timelock,
                &context.target,
            ]
            .map(str::to_owned),
        );
        return Ok(out);
    }
    let low = if command == "hash" {
        "buffer-hash"
    } else {
        command
    };
    out.extend([low, &context.rpc_url, &context.timelock, &context.target].map(str::to_owned));
    match command {
        "addresses" | "roles" | "return-status" if args.len() == 1 => {}
        "status" | "hash" if args.len() == 2 => out.push(args[1].clone()),
        "propose" if args.len() == 2 => {
            out.push(
                context
                    .proposer
                    .as_deref()
                    .or(context.payer.as_deref())
                    .ok_or("proposer or payer keypair is missing; run `guk setup` with --proposer or --payer")?
                    .to_string(),
            );
            out.push(args[1].clone());
        }
        "ack" if args.len() == 4 => {
            out.push(key_path(&context.guardian, "guardian")?.to_string());
            out.push(args[1].clone());
            out.push(args[2].clone());
            out.push(args[3].clone());
        }
        "cancel" if args.len() == 2 => {
            out.push(key_path(&context.guardian, "guardian")?.to_string());
            out.push(args[1].clone());
        }
        "execute" if args.len() == 2 => {
            out.push(key_path(&context.payer, "payer")?.to_string());
            out.push(args[1].clone());
        }
        "return-propose" if args.len() == 2 => {
            out.push(
                context
                    .proposer
                    .as_deref()
                    .or(context.payer.as_deref())
                    .ok_or("proposer keypair is missing")?
                    .to_string(),
            );
            out.push(args[1].clone());
        }
        "return-ack" if args.len() == 4 => {
            out.push(key_path(&context.guardian, "guardian")?.to_string());
            out.extend_from_slice(&args[1..]);
        }
        "return-cancel" if args.len() == 1 => {
            out.push(key_path(&context.guardian, "guardian")?.to_string());
        }
        "return-execute" if args.len() == 1 || args.len() == 2 => {
            out.push(key_path(&context.payer, "payer")?.to_string());
            if let Some(path) = args.get(1) {
                out.push(path.clone());
            }
        }
        "cleanup-buffer" if args.len() == 2 => {
            out.push(key_path(&context.payer, "payer")?.to_string());
            out.push(args[1].clone());
        }
        "init" if args.len() == 6 || args.len() == 7 => {
            out.push(key_path(&context.payer, "payer")?.to_string());
            out.push(key_path(&context.upgrade_authority, "upgrade-authority")?.to_string());
            if args.len() == 6 {
                let guardian = read_keypair_file(key_path(&context.guardian, "guardian")?)
                    .map_err(|error| error.to_string())?;
                out.push(guardian.pubkey().to_string());
                out.extend_from_slice(&args[1..6]);
            } else {
                out.extend_from_slice(&args[1..7]);
            }
            if let Some(proposer_path) = &context.proposer {
                let proposer = read_keypair_file(proposer_path)
                    .map_err(|error| format!("cannot read proposer: {error}"))?;
                out.push(proposer.pubkey().to_string());
            }
        }
        "rotate" if args.len() >= 7 => {
            out.push(key_path(&context.guardian, "guardian")?.to_string());
            out.extend_from_slice(&args[1..]);
        }
        "prepare-rotate" if args.len() == 9 => out.extend_from_slice(&args[1..]),
        "recover-start" if args.len() >= 9 => out.extend_from_slice(&args[1..]),
        "prepare-recover-start" if args.len() == 11 => out.extend_from_slice(&args[1..]),
        "recover-veto" if args.len() == 2 => {
            out.push(key_path(&context.guardian, "guardian")?.to_string());
            out.push(args[1].clone());
        }
        "recover-finalize" if args.len() == 2 => {
            out.push(key_path(&context.payer, "payer")?.to_string());
            out.push(args[1].clone());
        }
        _ => return Err(HELP.into()),
    }
    Ok(out)
}

fn run(args: &[String]) -> Result<(), String> {
    match args.get(1).map(String::as_str) {
        Some("help" | "--help" | "-h") | None => {
            println!("{HELP}");
            Ok(())
        }
        Some("setup") => setup(&args[2..]),
        Some("config") => gf_config::run_args(&args[2..]),
        Some("policy") => policy_revoke(&args[2..]),
        _ => {
            let path = config_path();
            let raw = fs::read_to_string(&path)
                .map_err(|_| format!("No context at {}. Run `guk setup` first.", path.display()))?;
            let context: Context = serde_json::from_str(&raw)
                .map_err(|error| format!("invalid {}: {error}", path.display()))?;
            if args[1] == "context" && args.len() == 2 {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&context).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            if args[1] == "onboard" {
                return onboard(&context, &args[2..]);
            }
            if args[1] == "connect" {
                return gf_connect::run(&context, &args[2..]);
            }
            if args[1] == "onboard-fee" {
                return onboard_fee(&context, &args[2..]);
            }
            if matches!(
                args[1].as_str(),
                "init"
                    | "rotate"
                    | "recover-start"
                    | "recover-veto"
                    | "recover-finalize"
                    | "propose"
                    | "ack"
                    | "cancel"
                    | "execute"
                    | "return-propose"
                    | "return-ack"
                    | "return-cancel"
                    | "return-execute"
                    | "cleanup-buffer"
            ) {
                eprintln!(
                    "RPC={} timelock={} target={}",
                    context.rpc_url, context.timelock, context.target
                );
            }
            gfctl::run(&translate(&context, &args[1..])?)
        }
    }
}

fn main() {
    if let Err(error) = run(&env::args().collect::<Vec<_>>()) {
        eprintln!("guk: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signature::{write_keypair_file, Keypair};

    #[test]
    fn policy_revoke_targets_one_adapter_and_revises_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "gf-policy-revoke-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("policy.json");
        let mint = Pubkey::new_unique().to_string();
        let other = Pubkey::new_unique().to_string();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "policy_revision": 1,
                "approved_proposals": [{"id": 7}, {"id": 8}],
                "fee_guards": [
                    {"mint": mint, "approved_changes": [{"id": 2}, {"id": 3}]},
                    {"mint": other, "approved_changes": [{"id": 2}]}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let file = path.to_string_lossy().to_string();
        policy_revoke(&["revoke-upgrade".into(), file.clone(), "7".into()]).unwrap();
        policy_revoke(&["revoke-fee".into(), file.clone(), mint.clone(), "2".into()]).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["policy_revision"], 3);
        assert_eq!(value["approved_proposals"].as_array().unwrap().len(), 1);
        assert_eq!(
            value["fee_guards"][0]["approved_changes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            value["fee_guards"][1]["approved_changes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let before = fs::read(&path).unwrap();
        assert!(policy_revoke(&["revoke-fee".into(), file, mint, "99".into()]).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fee_recovery_policy_is_exact_and_reversible() {
        let dir = std::env::temp_dir().join(format!(
            "gf-recovery-policy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("policy.json");
        let mint = Pubkey::new_unique().to_string();
        let other = Pubkey::new_unique().to_string();
        let replacement = Pubkey::new_unique().to_string();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "policy_revision": 1,
                "fee_guards": [
                    {"mint": mint, "approved_changes": []},
                    {"mint": other, "approved_changes": []}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let file = path.to_string_lossy().to_string();
        policy_revoke(&[
            "approve-fee-recovery".into(),
            file.clone(),
            mint.clone(),
            "admin".into(),
            "3".into(),
            replacement.clone(),
            "7000".into(),
        ])
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            value["fee_guards"][0]["approved_recoveries"][0]["replacement"],
            replacement
        );
        assert_eq!(
            value["fee_guards"][1]["approved_recoveries"],
            serde_json::Value::Null
        );
        assert_eq!(value["policy_revision"], 2);
        policy_revoke(&[
            "revoke-fee-recovery".into(),
            file.clone(),
            mint.clone(),
            "admin".into(),
            "3".into(),
        ])
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(value["fee_guards"][0]["approved_recoveries"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(value["policy_revision"], 3);
        let before = fs::read(&path).unwrap();
        assert!(policy_revoke(&[
            "revoke-fee-recovery".into(),
            file,
            mint,
            "admin".into(),
            "3".into()
        ])
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn context() -> Context {
        Context {
            rpc_url: "http://127.0.0.1:8899".into(),
            timelock: Pubkey::new_unique().to_string(),
            target: Pubkey::new_unique().to_string(),
            payer: Some("payer.json".into()),
            proposer: None,
            guardian: Some("guardian.json".into()),
            upgrade_authority: Some("admin.json".into()),
        }
    }

    #[test]
    fn guardian_can_use_short_cancel_command() {
        let context = context();
        let command = translate(&context, &["cancel".into(), "7".into()]).unwrap();
        assert_eq!(command[1], "cancel");
        assert_eq!(command[5], "guardian.json");
        assert_eq!(command[6], "7");
    }

    #[test]
    fn onboard_generates_a_target_bound_policy_and_init() {
        let dir = std::env::temp_dir().join(format!(
            "gf-onboard-{}-{}",
            std::process::id(),
            Pubkey::new_unique()
        ));
        fs::create_dir(&dir).unwrap();
        let payer = Keypair::new();
        let admin = Keypair::new();
        let guardian = Keypair::new();
        let payer_path = dir.join("payer.json");
        let admin_path = dir.join("admin.json");
        let guardian_path = dir.join("guardian.json");
        write_keypair_file(&payer, &payer_path).unwrap();
        write_keypair_file(&admin, &admin_path).unwrap();
        write_keypair_file(&guardian, &guardian_path).unwrap();
        let mut context = context();
        context.payer = Some(payer_path.to_string_lossy().into_owned());
        context.upgrade_authority = Some(admin_path.to_string_lossy().into_owned());
        context.guardian = Some(guardian_path.to_string_lossy().into_owned());
        let recovery = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let args = vec![
            dir.join("policy.local.json").to_string_lossy().into_owned(),
            "300".into(),
            "3000".into(),
            recovery[0].to_string(),
            recovery[1].to_string(),
            recovery[2].to_string(),
            "--apply".into(),
        ];
        let (plan, apply) = onboard_plan(&context, &args).unwrap();
        assert!(apply);
        assert_eq!(plan.guardian, guardian.pubkey());
        assert_eq!(plan.proposer, payer.pubkey());
        assert_eq!(plan.recovery, recovery);
        assert_eq!(plan.policy["config_account"], plan.config.to_string());
        assert_eq!(
            plan.policy["guardian_keypair"],
            fs::canonicalize(&guardian_path)
                .unwrap()
                .to_string_lossy()
                .to_string()
        );
        assert_eq!(plan.policy["approved_proposals"], serde_json::json!([]));
        assert_eq!(plan.init_args[1], "init");
        assert_eq!(plan.init_args[8], "300");
        let mut bad = args.clone();
        bad[5] = bad[4].clone();
        assert!(onboard_plan(&context, &bad)
            .unwrap_err()
            .contains("independently held"));
        bad = args;
        bad[1] = "0".into();
        assert!(onboard_plan(&context, &bad)
            .unwrap_err()
            .contains("delay must be >=300 slots"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fee_onboarding_adds_distinct_mints_without_losing_existing_policy() {
        let dir = std::env::temp_dir().join(format!(
            "gf-fee-onboard-{}-{}",
            std::process::id(),
            Pubkey::new_unique()
        ));
        fs::create_dir(&dir).unwrap();
        let payer = Keypair::new();
        let guardian = Keypair::new();
        let payer_path = dir.join("payer.json");
        let guardian_path = dir.join("guardian.json");
        let admin_path = dir.join("admin.json");
        write_keypair_file(&payer, &payer_path).unwrap();
        write_keypair_file(&guardian, &guardian_path).unwrap();
        write_keypair_file(&Keypair::new(), &admin_path).unwrap();
        let mut context = context();
        context.payer = Some(payer_path.to_string_lossy().into_owned());
        context.guardian = Some(guardian_path.to_string_lossy().into_owned());
        let target = Pubkey::from_str(&context.target).unwrap();
        let timelock = Pubkey::from_str(&context.timelock).unwrap();
        let config = Pubkey::find_program_address(&[b"config", target.as_ref()], &timelock).0;
        let policy_path = dir.join("policy.local.json");
        fs::write(
            &policy_path,
            serde_json::to_vec(&serde_json::json!({
                "rpc_url": context.rpc_url,
                "timelock_program": context.timelock,
                "config_account": config.to_string(),
                "guardian_keypair": fs::canonicalize(&guardian_path).unwrap().to_string_lossy(),
                "approved_proposals": [],
                "policy_revision": 1
            }))
            .unwrap(),
        )
        .unwrap();
        let fee_program = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let recovery = [
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];
        let args = vec![
            policy_path.to_string_lossy().into_owned(),
            fee_program.to_string(),
            mint.to_string(),
            admin_path.to_string_lossy().into_owned(),
            "300".into(),
            "3000".into(),
            recovery[0].to_string(),
            recovery[1].to_string(),
            recovery[2].to_string(),
        ];
        let (first, apply) = fee_onboard_plan(&context, &args).unwrap();
        assert!(!apply);
        assert_eq!(
            first.policy_after["fee_guards"].as_array().unwrap().len(),
            1
        );
        assert_eq!(first.policy_after["policy_revision"], 2);
        assert_eq!(first.init_args[4], "init");
        fs::write(
            &policy_path,
            serde_json::to_vec(&first.policy_after).unwrap(),
        )
        .unwrap();
        let mut second_args = args.clone();
        second_args[2] = Pubkey::new_unique().to_string();
        second_args.push("--apply".into());
        let (second, apply) = fee_onboard_plan(&context, &second_args).unwrap();
        assert!(apply);
        assert_eq!(
            second.policy_after["fee_guards"].as_array().unwrap().len(),
            2
        );
        assert_eq!(second.policy_after["policy_revision"], 3);
        assert!(fee_onboard_plan(&context, &args)
            .unwrap_err()
            .contains("already registered"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn short_status_and_check_use_saved_context() {
        let c = context();
        assert_eq!(
            translate(&c, &["status".into(), "3".into()]).unwrap(),
            vec!["gfctl", "status", &c.rpc_url, &c.timelock, &c.target, "3"]
        );
        assert_eq!(
            translate(&c, &["check".into()]).unwrap(),
            vec!["gfctl", "timelock-check", &c.rpc_url, &c.timelock]
        );
        assert_eq!(translate(&c, &["roles".into()]).unwrap()[1], "roles");
    }

    #[test]
    fn write_commands_require_configured_keypair() {
        let mut c = context();
        c.payer = None;
        c.proposer = None;
        assert!(translate(&c, &["propose".into(), "x".into()]).is_err());
        assert!(translate(&c, &["execute".into(), "3".into()]).is_err());
    }

    #[test]
    fn write_commands_pass_the_intended_signer_and_arguments() {
        let c = context();
        let base = vec!["gfctl", "execute", &c.rpc_url, &c.timelock, &c.target];
        let execute = translate(&c, &["execute".into(), "3".into()]).unwrap();
        assert_eq!(&execute[..5], base);
        assert_eq!(&execute[5..], ["payer.json", "3"]);

        let propose = translate(&c, &["propose".into(), "buffer".into()]).unwrap();
        assert_eq!(&propose[5..], ["payer.json", "buffer"]);
        let ack = translate(&c, &["ack".into(), "3".into(), "abc".into(), "900".into()]).unwrap();
        assert_eq!(&ack[5..], ["guardian.json", "3", "abc", "900"]);
        let init = translate(
            &c,
            &[
                "init".into(),
                Pubkey::new_unique().to_string(),
                "30".into(),
                "300".into(),
                Pubkey::new_unique().to_string(),
                Pubkey::new_unique().to_string(),
                Pubkey::new_unique().to_string(),
            ],
        )
        .unwrap();
        assert_eq!(&init[5..7], ["payer.json", "admin.json"]);
        assert_eq!(init[8], "30");
        assert_eq!(init[9], "300");
        assert_eq!(init.len(), 13);
        let mut separate_proposer = c.clone();
        let proposer = solana_sdk::signature::Keypair::new();
        let proposer_path =
            std::env::temp_dir().join(format!("gf-test-proposer-{}.json", proposer.pubkey()));
        solana_sdk::signature::write_keypair_file(&proposer, &proposer_path).unwrap();
        separate_proposer.proposer = Some(proposer_path.to_str().unwrap().to_owned());
        let separated_init = translate(
            &separate_proposer,
            &[
                "init".into(),
                Pubkey::new_unique().to_string(),
                "30".into(),
                "300".into(),
                Pubkey::new_unique().to_string(),
                Pubkey::new_unique().to_string(),
                Pubkey::new_unique().to_string(),
            ],
        )
        .unwrap();
        assert_eq!(separated_init.len(), 14);
        assert_eq!(separated_init[13], proposer.pubkey().to_string());
        std::fs::remove_file(proposer_path).unwrap();
        let rotate = translate(
            &c,
            &[
                "rotate".into(),
                "a.json".into(),
                "new_proposer".into(),
                "new_guardian".into(),
                "r1".into(),
                "r2".into(),
                "r3".into(),
            ],
        )
        .unwrap();
        assert_eq!(rotate.len(), 12);
        assert_eq!(&rotate[5..7], ["guardian.json", "a.json"]);
        let veto = translate(&c, &["recover-veto".into(), "4".into()]).unwrap();
        assert_eq!(&veto[5..], ["guardian.json", "4"]);
    }

    #[test]
    fn init_with_saved_guardian_keeps_each_argument_once() {
        let mut c = context();
        let guardian = solana_sdk::signature::Keypair::new();
        let guardian_path =
            std::env::temp_dir().join(format!("gf-test-guardian-{}.json", guardian.pubkey()));
        solana_sdk::signature::write_keypair_file(&guardian, &guardian_path).unwrap();
        c.guardian = Some(guardian_path.to_str().unwrap().to_owned());
        let recovery = [
            Pubkey::new_unique().to_string(),
            Pubkey::new_unique().to_string(),
            Pubkey::new_unique().to_string(),
        ];
        let translated = translate(
            &c,
            &[
                "init".into(),
                "30".into(),
                "300".into(),
                recovery[0].clone(),
                recovery[1].clone(),
                recovery[2].clone(),
            ],
        )
        .unwrap();
        assert_eq!(translated.len(), 13);
        assert_eq!(translated[7], guardian.pubkey().to_string());
        assert_eq!(&translated[8..10], ["30", "300"]);
        assert_eq!(&translated[10..13], recovery);
        std::fs::remove_file(guardian_path).unwrap();
    }
}
