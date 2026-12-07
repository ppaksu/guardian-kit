//! Signed action intents survive a worker restart. The journal is deliberately
//! separate from diagnostics and Cancel alarms: a terminal proposal is absent
//! from normal pending-account scans, so only the signed signature can prove
//! which guardian action occurred after a crash.

use crate::cancel_replay::GuardId;
use serde_json::{json, Value};
use solana_sdk::{pubkey::Pubkey, signature::Signature};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

static WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionKind {
    Ack,
    Cancel,
}

impl ActionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Cancel => "cancel",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub guard: GuardId,
    pub proposal: Pubkey,
    pub proposal_id: u64,
    pub subject: Pubkey,
    pub action: ActionKind,
    pub signature: Signature,
    pub last_valid_block_height: Option<u64>,
}

#[derive(Default)]
pub struct ReplayState {
    pending: HashMap<Signature, Record>,
    pub error: Option<String>,
}

impl ReplayState {
    pub fn unavailable(error: String) -> Self {
        Self {
            pending: HashMap::new(),
            error: Some(error),
        }
    }

    pub fn for_guard(&self, guard: GuardId) -> Vec<Record> {
        self.pending
            .values()
            .filter(|record| record.guard == guard)
            .cloned()
            .collect()
    }

    pub fn unmatched_count(&self, guards: &[GuardId]) -> usize {
        self.pending
            .values()
            .filter(|record| !guards.contains(&record.guard))
            .count()
    }

    fn from_reader(reader: impl BufRead) -> Self {
        let mut state = Self::default();
        for (number, line) in reader.lines().enumerate() {
            let result = (|| -> Result<(), String> {
                let line = line.map_err(|error| error.to_string())?;
                if line.trim().is_empty() {
                    return Ok(());
                }
                let value: Value = serde_json::from_str(&line)
                    .map_err(|error| format!("invalid JSON: {error}"))?;
                let kind = value["kind"].as_str().ok_or("missing event kind")?;
                if kind != "guardian_action_intent" && kind != "guardian_action_resolved" {
                    return Err("unknown action journal event".into());
                }
                let field = |name: &str| {
                    value[name]
                        .as_str()
                        .ok_or_else(|| format!("missing {name}"))
                };
                let adapter = field("adapter")?;
                let adapter = match adapter {
                    "upgrade" => "upgrade",
                    "fee" => "fee",
                    "defi_admin" => "defi_admin",
                    _ => return Err("unknown adapter".into()),
                };
                let program = Pubkey::from_str(field("program")?).map_err(|e| e.to_string())?;
                let config = Pubkey::from_str(field("config")?).map_err(|e| e.to_string())?;
                let mint = value["mint"]
                    .as_str()
                    .map(Pubkey::from_str)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                if (adapter == "fee") != mint.is_some() {
                    return Err("adapter/mint mismatch".into());
                }
                let guard = GuardId {
                    adapter,
                    program,
                    config,
                    mint,
                };
                let signature =
                    Signature::from_str(field("signature")?).map_err(|e| e.to_string())?;
                if kind == "guardian_action_resolved" {
                    if state
                        .pending
                        .get(&signature)
                        .is_some_and(|record| record.guard == guard)
                    {
                        state.pending.remove(&signature);
                    }
                    return Ok(());
                }
                let action = match field("action")? {
                    "ack" => ActionKind::Ack,
                    "cancel" => ActionKind::Cancel,
                    _ => return Err("unknown action".into()),
                };
                let record = Record {
                    guard,
                    proposal: Pubkey::from_str(field("proposal")?).map_err(|e| e.to_string())?,
                    proposal_id: value["proposal_id"].as_u64().ok_or("missing proposal_id")?,
                    subject: Pubkey::from_str(field("subject")?).map_err(|e| e.to_string())?,
                    action,
                    signature,
                    last_valid_block_height: value["last_valid_block_height"].as_u64(),
                };
                if state
                    .pending
                    .get(&signature)
                    .is_some_and(|old| old != &record)
                {
                    return Err("conflicting signed action for one signature".into());
                }
                state.pending.insert(signature, record);
                Ok(())
            })();
            if let Err(error) = result {
                state.error = Some(format!("action journal line {}: {error}", number + 1));
            }
        }
        state
    }
}

pub fn load_from_environment() -> Result<ReplayState, String> {
    let Some(path) = std::env::var_os("GUARDIAN_ACTION_LOG_PATH") else {
        return Ok(ReplayState::default());
    };
    let path = Path::new(&path);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReplayState::default())
        }
        Err(error) => return Err(format!("cannot load action journal: {error}")),
    };
    Ok(ReplayState::from_reader(BufReader::new(file)))
}

fn append(value: &Value) -> Result<(), String> {
    let Some(path) = std::env::var_os("GUARDIAN_ACTION_LOG_PATH") else {
        return Ok(());
    };
    append_to(Path::new(&path), value)
}

fn append_to(path: &Path, value: &Value) -> Result<(), String> {
    let _guard = WRITE_LOCK
        .lock()
        .map_err(|_| "action journal lock poisoned".to_owned())?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("cannot open action journal: {error}"))?;
    // Isolate a torn final line so later intact records are still replayable.
    write!(file, "\n{value}\n").map_err(|error| format!("cannot write action journal: {error}"))?;
    file.flush()
        .map_err(|error| format!("cannot flush action journal: {error}"))
}

fn identity(guard: GuardId) -> Value {
    json!({
        "adapter": guard.adapter,
        "program": guard.program.to_string(),
        "config": guard.config.to_string(),
        "mint": guard.mint.map(|mint| mint.to_string()),
    })
}

pub fn intent(record: &Record) -> Result<(), String> {
    let mut value = identity(record.guard);
    value["kind"] = json!("guardian_action_intent");
    value["proposal"] = json!(record.proposal.to_string());
    value["proposal_id"] = json!(record.proposal_id);
    value["subject"] = json!(record.subject.to_string());
    value["action"] = json!(record.action.label());
    value["signature"] = json!(record.signature.to_string());
    if let Some(height) = record.last_valid_block_height {
        value["last_valid_block_height"] = json!(height);
    }
    append(&value)
}

pub fn resolved(guard: GuardId, signature: Signature) -> Result<(), String> {
    let mut value = identity(guard);
    value["kind"] = json!("guardian_action_resolved");
    value["signature"] = json!(signature.to_string());
    append(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_then_replay_survives_a_torn_line() {
        let directory = std::env::temp_dir().join(format!(
            "guardian-action-replay-{}-{}",
            std::process::id(),
            crate::unix_ns()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("actions.jsonl");
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        let signature = Signature::new_unique();
        std::fs::write(&path, b"{\"kind\":\"guardian_action_intent\"").unwrap();
        let mut value = identity(guard);
        value["kind"] = json!("guardian_action_intent");
        value["proposal"] = json!(proposal.to_string());
        value["proposal_id"] = json!(1);
        value["subject"] = json!(Pubkey::new_unique().to_string());
        value["action"] = json!("cancel");
        value["signature"] = json!(signature.to_string());
        append_to(&path, &value).unwrap();
        let reader = BufReader::new(std::fs::File::open(&path).unwrap());
        let state = ReplayState::from_reader(reader);
        assert!(state.error.is_some());
        assert_eq!(state.for_guard(guard)[0].signature, signature);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn defi_action_intent_is_replayable() {
        let guard = GuardId {
            adapter: "defi_admin",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let record = Record {
            guard,
            proposal: Pubkey::new_unique(),
            proposal_id: 7,
            subject: Pubkey::new_unique(),
            action: ActionKind::Cancel,
            signature: Signature::new_unique(),
            last_valid_block_height: Some(123),
        };
        let mut value = identity(guard);
        value["kind"] = json!("guardian_action_intent");
        value["proposal"] = json!(record.proposal.to_string());
        value["proposal_id"] = json!(record.proposal_id);
        value["subject"] = json!(record.subject.to_string());
        value["action"] = json!(record.action.label());
        value["signature"] = json!(record.signature.to_string());
        value["last_valid_block_height"] = json!(record.last_valid_block_height);
        let state = ReplayState::from_reader(format!("{value}\n").as_bytes());
        assert_eq!(state.for_guard(guard), vec![record]);
    }

    #[test]
    fn replay_keeps_all_signatures_until_each_is_resolved() {
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        let subject = Pubkey::new_unique();
        let first = Signature::new_unique();
        let second = Signature::new_unique();
        let lines = [first, second]
            .into_iter()
            .map(|signature| {
                let mut event = identity(guard);
                event["kind"] = json!("guardian_action_intent");
                event["proposal"] = json!(proposal.to_string());
                event["proposal_id"] = json!(7);
                event["subject"] = json!(subject.to_string());
                event["action"] = json!("ack");
                event["signature"] = json!(signature.to_string());
                event.to_string()
            })
            .collect::<Vec<_>>();
        let mut resolution = identity(guard);
        resolution["kind"] = json!("guardian_action_resolved");
        resolution["signature"] = json!(first.to_string());
        let input = format!("{}\n{}\n{}\n", lines[0], lines[1], resolution);
        let state = ReplayState::from_reader(input.as_bytes());
        assert!(state.error.is_none());
        assert_eq!(state.for_guard(guard).len(), 1);
        assert_eq!(state.for_guard(guard)[0].signature, second);
    }
}
