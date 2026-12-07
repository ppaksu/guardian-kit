//! Rebuild unresolved Cancel alarms from a small append-only journal, separate
//! from the high-volume diagnostic worker log. An intent is flushed before a
//! Cancel is sent. Process restarts are covered; power loss is not guaranteed.

use serde_json::{json, Value};
use solana_sdk::pubkey::Pubkey;
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const WARN_AFTER: Duration = Duration::from_secs(6);
const COMPACT_AFTER_BYTES: u64 = 128 * 1024;
static JOURNAL_WRITE_LOCK: Mutex<()> = Mutex::new(());
static JOURNAL_AVAILABLE: AtomicBool = AtomicBool::new(true);
type GuardKey = (String, Pubkey, Pubkey, Option<Pubkey>);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct GuardId {
    pub adapter: &'static str,
    pub program: Pubkey,
    pub config: Pubkey,
    pub mint: Option<Pubkey>,
}

#[derive(Default)]
pub struct ReplayState {
    pending: HashMap<GuardKey, HashMap<Pubkey, u128>>,
    damaged_lines: usize,
    first_damage: Option<String>,
}

fn unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn event(id: GuardId, key: Pubkey, kind: &'static str) -> Value {
    json!({
        "kind": kind,
        "adapter": id.adapter,
        "program": id.program.to_string(),
        "config": id.config.to_string(),
        "mint": id.mint.map(|mint| mint.to_string()),
        "proposal": key.to_string(),
        "observed_unix_ns": unix_ns().to_string(),
    })
}

fn append_event(path: &Path, value: &Value) -> io::Result<()> {
    let _lock = JOURNAL_WRITE_LOCK
        .lock()
        .map_err(|_| io::Error::other("Cancel journal lock poisoned"))?;
    let mut journal = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // A leading newline isolates this record from a torn final write.
    let line = format!("\n{value}\n");
    journal.write_all(line.as_bytes())?;
    journal.flush()
}

fn fallback_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".fallback.jsonl");
    PathBuf::from(name)
}

fn write_stdout(value: &Value) -> io::Result<()> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "{value}")?;
    output.flush()
}

fn write_event_to_path(path: &Path, value: &Value, journal_available: bool) -> io::Result<()> {
    if journal_available {
        if let Err(error) = append_event(path, value) {
            let fallback = append_event(&fallback_path(path), value).err();
            let output = fallback.as_ref().and_then(|_| write_stdout(value).err());
            return Err(io::Error::new(
                error.kind(),
                format!("Cancel journal write failed: {error}; fallback={fallback:?}; stdout={output:?}"),
            ));
        }
        return Ok(());
    }
    let fallback = append_event(&fallback_path(path), value).err();
    let output = fallback.as_ref().and_then(|_| write_stdout(value).err());
    Err(io::Error::other(format!(
        "Cancel journal unavailable; fallback={fallback:?}; stdout={output:?}"
    )))
}

fn write_event(value: Value) -> io::Result<()> {
    match std::env::var_os("GUARDIAN_REPLAY_LOG_PATH") {
        Some(path) => write_event_to_path(
            Path::new(&path),
            &value,
            JOURNAL_AVAILABLE.load(Ordering::Relaxed),
        ),
        None => write_stdout(&value),
    }
}

pub fn intent(id: GuardId, key: Pubkey) -> Result<(), String> {
    write_event(event(id, key, "guardian_cancel_intent"))
        .map_err(|error| format!("cannot record Cancel intent before submission: {error}"))
}

pub fn resolved(id: GuardId, key: Pubkey) -> Result<(), String> {
    write_event(event(id, key, "guardian_cancel_resolved"))
        .map_err(|error| format!("cannot record resolved Cancel alarm proposal={key}: {error}"))
}

impl ReplayState {
    fn record_damage(&mut self, detail: String) {
        self.damaged_lines += 1;
        if self.first_damage.is_none() {
            self.first_damage = Some(detail);
        }
    }

    fn damage_warning(&self) -> Option<String> {
        self.first_damage.as_ref().map(|first| {
            format!(
                "{} damaged Cancel replay line(s); first: {first}",
                self.damaged_lines
            )
        })
    }

    fn merge_pending(&mut self, other: Self) {
        for (guard, proposals) in other.pending {
            let pending = self.pending.entry(guard).or_default();
            for (proposal, first) in proposals {
                pending
                    .entry(proposal)
                    .and_modify(|oldest| *oldest = (*oldest).min(first))
                    .or_insert(first);
            }
        }
    }

    pub fn unmatched_count(&self, guards: &[GuardId]) -> usize {
        self.pending
            .iter()
            .filter(|(_, proposals)| !proposals.is_empty())
            .filter(|((adapter, program, config, mint), _)| {
                !guards.iter().any(|guard| {
                    guard.adapter == adapter
                        && guard.program == *program
                        && guard.config == *config
                        && guard.mint == *mint
                })
            })
            .map(|(_, proposals)| proposals.len())
            .sum()
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| format!("cannot read Cancel replay journal: {error}"))?;
        Ok(Self::from_reader(BufReader::new(file)))
    }

    fn read_existing(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| format!("cannot read Cancel replay file: {error}"))?;
        Ok(Self::from_reader(BufReader::new(file)))
    }

    fn migrate_legacy_log(path: &Path) -> Result<(), String> {
        if path.exists() {
            return Ok(());
        }
        let legacy = path.with_file_name("worker.log");
        if !legacy.exists() {
            return Ok(());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&legacy)
            .map_err(|error| format!("cannot read legacy worker log: {error}"))?;
        let old = Self::from_reader(BufReader::new(file));
        if old.pending.values().all(HashMap::is_empty) && old.damage_warning().is_none() {
            return Ok(());
        }

        Self::write_snapshot(path, &old, old.damage_warning().is_some())
    }

    fn write_snapshot(path: &Path, state: &Self, preserve_damage: bool) -> Result<(), String> {
        let _lock = JOURNAL_WRITE_LOCK
            .lock()
            .map_err(|_| "Cancel journal lock poisoned".to_owned())?;
        // Publish the complete snapshot in one rename. A crash before rename
        // leaves the source journal (or legacy log) available for a retry.
        let temporary = path.with_file_name(format!(
            ".cancel-replay-snapshot-{}-{}.jsonl",
            std::process::id(),
            unix_ns()
        ));
        let result = (|| -> Result<(), String> {
            let mut output = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(|error| format!("cannot create Cancel snapshot: {error}"))?;
            for ((adapter, program, config, mint), proposals) in &state.pending {
                for (proposal, at) in proposals {
                    writeln!(
                        output,
                        "{}",
                        json!({
                            "kind": "guardian_cancel_intent", "adapter": adapter,
                            "program": program.to_string(), "config": config.to_string(),
                            "mint": mint.map(|key| key.to_string()),
                            "proposal": proposal.to_string(), "observed_unix_ns": at.to_string(),
                        })
                    )
                    .map_err(|error| format!("cannot write Cancel snapshot: {error}"))?;
                }
            }
            if preserve_damage {
                writeln!(output, "{{\"kind\":\"guardian_cancel_migration_error\"}}")
                    .map_err(|error| format!("cannot preserve Cancel replay warning: {error}"))?;
            }
            output
                .sync_all()
                .map_err(|error| format!("cannot sync Cancel snapshot: {error}"))?;
            drop(output);
            std::fs::rename(&temporary, path)
                .map_err(|error| format!("cannot publish Cancel snapshot: {error}"))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    fn compact_if_needed(&self, path: &Path, threshold: u64) -> Result<bool, String> {
        // A malformed line may conceal an intent. Keep its evidence and health
        // alarm until an operator explicitly investigates it.
        if self.damage_warning().is_some() {
            return Ok(false);
        }
        let size = std::fs::metadata(path)
            .map_err(|error| format!("cannot inspect Cancel replay journal: {error}"))?
            .len();
        if size < threshold {
            return Ok(false);
        }
        Self::write_snapshot(path, self, false)?;
        Ok(true)
    }

    fn from_reader(reader: impl BufRead) -> Self {
        let mut state = Self::default();
        for (line_number, line) in reader.lines().enumerate() {
            let line = match line {
                Ok(line) => line,
                Err(error) => {
                    state.record_damage(format!(
                        "replay log read failed at line {}: {error}",
                        line_number + 1
                    ));
                    break;
                }
            };
            if !line.contains("guardian_cancel_") {
                continue;
            }
            let parsed = (|| -> Result<(), String> {
                // Stderr can precede an otherwise intact JSON record in a shared log.
                let json_start = line.find('{').unwrap_or(0);
                let value: Value = serde_json::from_str(&line[json_start..])
                    .map_err(|error| format!("malformed Cancel replay event: {error}"))?;
                let kind = value.get("kind").and_then(Value::as_str);
                if kind == Some("guardian_cancel_migration_error") {
                    return Err("legacy worker log contained a damaged Cancel record".into());
                }
                if kind != Some("guardian_cancel_intent")
                    && kind != Some("guardian_cancel_resolved")
                {
                    return Ok(());
                }
                let field = |name: &str| {
                    value
                        .get(name)
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("Cancel replay event lacks {name}"))
                };
                let adapter = field("adapter")?.to_owned();
                if adapter != "upgrade" && adapter != "fee" {
                    return Err("unknown Cancel replay adapter".into());
                }
                let program =
                    Pubkey::from_str(field("program")?).map_err(|error| error.to_string())?;
                let config =
                    Pubkey::from_str(field("config")?).map_err(|error| error.to_string())?;
                let mint = value
                    .get("mint")
                    .and_then(Value::as_str)
                    .map(Pubkey::from_str)
                    .transpose()
                    .map_err(|error| error.to_string())?;
                if (adapter == "fee") != mint.is_some() {
                    return Err("Cancel replay mint mismatch".into());
                }
                let proposal =
                    Pubkey::from_str(field("proposal")?).map_err(|error| error.to_string())?;
                let identity = (adapter, program, config, mint);
                if kind == Some("guardian_cancel_intent") {
                    let at = field("observed_unix_ns")?
                        .parse::<u128>()
                        .map_err(|error| format!("invalid Cancel replay time: {error}"))?;
                    state
                        .pending
                        .entry(identity)
                        .or_default()
                        .entry(proposal)
                        .and_modify(|earliest| *earliest = (*earliest).min(at))
                        .or_insert(at);
                } else if let Some(proposals) = state.pending.get_mut(&identity) {
                    proposals.remove(&proposal);
                }
                Ok(())
            })();
            if let Err(error) = parsed {
                state.record_damage(format!("line {}: {error}", line_number + 1));
            }
        }
        state
    }

    pub fn alarms(&self, id: GuardId) -> HashMap<Pubkey, Instant> {
        let key = (id.adapter.to_owned(), id.program, id.config, id.mint);
        let now = unix_ns();
        self.pending
            .get(&key)
            .into_iter()
            .flat_map(|proposals| proposals.iter())
            .map(|(proposal, first)| {
                // The wall clock can jump between processes. A future timestamp
                // is treated as overdue rather than silently resetting an alarm.
                let age = if *first > now {
                    WARN_AFTER.as_nanos()
                } else {
                    now.saturating_sub(*first).min(WARN_AFTER.as_nanos())
                };
                let first_at = Instant::now()
                    .checked_sub(Duration::from_nanos(age as u64))
                    .unwrap_or_else(Instant::now);
                (*proposal, first_at)
            })
            .collect()
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn merge_fallback(
    path: &Path,
    mut state: ReplayState,
    warning: Option<String>,
) -> (ReplayState, Option<String>) {
    let fallback = fallback_path(path);
    match fallback.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (state, warning),
        Err(error) => (
            state,
            Some(format!(
                "{}cannot inspect Cancel fallback journal: {error}",
                warning
                    .map(|detail| format!("{detail}; "))
                    .unwrap_or_default()
            )),
        ),
        Ok(_) => {
            let detail = match ReplayState::read_existing(&fallback) {
                Ok(extra) => {
                    let damage = extra.damage_warning();
                    state.merge_pending(extra);
                    match damage {
                        Some(damage) => format!("Cancel fallback journal needs review: {damage}"),
                        None => "Cancel fallback journal needs review".to_owned(),
                    }
                }
                Err(error) => format!("cannot recover Cancel fallback journal: {error}"),
            };
            let warning = Some(match warning {
                Some(prior) => format!("{prior}; {detail}"),
                None => detail,
            });
            (state, warning)
        }
    }
}

fn degraded_without_journal(
    path: &Path,
    error: String,
) -> (ReplayState, Option<String>, Option<File>) {
    let (mut state, mut warning) = match ReplayState::read_existing(path) {
        Ok(state) => (state, Some(error)),
        Err(read_error) => (
            ReplayState::default(),
            Some(format!("{error}; {read_error}")),
        ),
    };
    if !path.exists() {
        let legacy = path.with_file_name("worker.log");
        if legacy.exists() {
            match ReplayState::read_existing(&legacy) {
                Ok(old) => {
                    let damage = old.damage_warning();
                    state.merge_pending(old);
                    if let Some(damage) = damage {
                        warning = Some(format!(
                            "{}; legacy log: {damage}",
                            warning.unwrap_or_default()
                        ));
                    }
                }
                Err(read_error) => {
                    warning = Some(format!("{}; {read_error}", warning.unwrap_or_default()));
                }
            }
        }
    }
    let (state, warning) = merge_fallback(path, state, warning);
    (state, warning, None)
}

fn load_from_path(
    path: &Path,
    compact_after: u64,
) -> Result<(ReplayState, Option<String>, Option<File>), String> {
    // The lock file is never renamed, unlike the journal snapshot. Holding it
    // for the worker's lifetime prevents a second direct worker from writing
    // into an inode that compaction is about to replace.
    let lock = match OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path(path))
    {
        Ok(lock) => lock,
        Err(error) => {
            return Ok(degraded_without_journal(
                path,
                format!("cannot open Cancel replay lock: {error}"),
            ));
        }
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err("another worker holds the Cancel replay journal".into());
        }
        Err(TryLockError::Error(error)) => {
            return Ok(degraded_without_journal(
                path,
                format!("cannot acquire Cancel replay lock: {error}"),
            ));
        }
    }
    let state = match ReplayState::migrate_legacy_log(path).and_then(|()| ReplayState::load(path)) {
        Ok(state) => state,
        Err(error) => return Ok(degraded_without_journal(path, error)),
    };
    let (state, warning) = merge_fallback(path, state, None);
    let warning = warning
        .or_else(|| state.damage_warning())
        .or_else(|| state.compact_if_needed(path, compact_after).err());
    Ok((state, warning, Some(lock)))
}

pub fn load_from_environment() -> Result<(ReplayState, Option<String>, Option<File>), String> {
    match std::env::var_os("GUARDIAN_REPLAY_LOG_PATH") {
        Some(path) => {
            let loaded = load_from_path(Path::new(&path), COMPACT_AFTER_BYTES)?;
            if loaded.2.is_none() {
                JOURNAL_AVAILABLE.store(false, Ordering::Relaxed);
            }
            Ok(loaded)
        }
        None => Ok((ReplayState::default(), None, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_retains_oldest_intent_until_resolution_and_separates_guards() {
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let proposal = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let old = unix_ns() - WARN_AFTER.as_nanos() - 1;
        let lines = [
            json!({"kind":"guardian_cancel_intent","adapter":"upgrade","program":program.to_string(),"config":config.to_string(),"mint":null,"proposal":proposal.to_string(),"observed_unix_ns":old.to_string()}),
            json!({"kind":"guardian_cancel_intent","adapter":"upgrade","program":program.to_string(),"config":config.to_string(),"mint":null,"proposal":proposal.to_string(),"observed_unix_ns":unix_ns().to_string()}),
            json!({"kind":"guardian_cancel_intent","adapter":"fee","program":program.to_string(),"config":config.to_string(),"mint":mint.to_string(),"proposal":proposal.to_string(),"observed_unix_ns":old.to_string()}),
        ];
        let input = lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let state = ReplayState::from_reader(io::Cursor::new(input.as_bytes()));
        let upgrade = GuardId {
            adapter: "upgrade",
            program,
            config,
            mint: None,
        };
        let fee = GuardId {
            adapter: "fee",
            program,
            config,
            mint: Some(mint),
        };
        assert!(state.alarms(upgrade)[&proposal].elapsed() >= WARN_AFTER);
        assert!(state.alarms(fee)[&proposal].elapsed() >= WARN_AFTER);
        assert!(state
            .alarms(GuardId {
                config: Pubkey::new_unique(),
                ..upgrade
            })
            .is_empty());

        let resolved = json!({"kind":"guardian_cancel_resolved","adapter":"upgrade","program":program.to_string(),"config":config.to_string(),"mint":null,"proposal":proposal.to_string(),"observed_unix_ns":unix_ns().to_string()});
        let state = ReplayState::from_reader(io::Cursor::new(format!("{input}\n{resolved}\n")));
        assert!(state.alarms(upgrade).is_empty());
        assert_eq!(state.alarms(fee).len(), 1);
        assert_eq!(state.unmatched_count(&[upgrade]), 1);
    }

    #[test]
    fn damaged_line_keeps_valid_alarms_and_degrades_health() {
        let program = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let proposal = Pubkey::new_unique();
        let guard = GuardId {
            adapter: "upgrade",
            program,
            config,
            mint: None,
        };
        let valid = event(guard, proposal, "guardian_cancel_intent").to_string();
        let input = format!("{valid}\n{{\"kind\":\"guardian_cancel_intent\"\n{valid}\n");
        let state = ReplayState::from_reader(io::Cursor::new(input));
        assert_eq!(state.alarms(guard).len(), 1);
        assert!(state
            .damage_warning()
            .unwrap()
            .contains("1 damaged Cancel replay line"));
    }

    #[test]
    fn stderr_prefix_does_not_hide_intact_intent() {
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        let input = format!(
            "stderr fragment {}\n",
            event(guard, proposal, "guardian_cancel_intent")
        );
        let state = ReplayState::from_reader(io::Cursor::new(input));
        assert_eq!(state.alarms(guard).len(), 1);
        assert!(state.damage_warning().is_none());
    }

    #[test]
    fn private_journal_restores_alarm_and_survives_torn_line() {
        let path = std::env::temp_dir().join(format!(
            "guardian-cancel-replay-test-{}",
            Pubkey::new_unique()
        ));
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        append_event(&path, &event(guard, proposal, "guardian_cancel_intent")).unwrap();
        let mut torn = OpenOptions::new().append(true).open(&path).unwrap();
        write!(torn, "{{\"kind\":\"guardian_cancel_intent\"").unwrap();
        append_event(&path, &event(guard, proposal, "guardian_cancel_intent")).unwrap();
        let restored = ReplayState::load(&path).unwrap();
        assert_eq!(restored.alarms(guard).len(), 1);
        assert!(restored.damage_warning().is_some());
        append_event(&path, &event(guard, proposal, "guardian_cancel_resolved")).unwrap();
        assert!(ReplayState::load(&path).unwrap().alarms(guard).is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn legacy_worker_log_migrates_unresolved_alarm_and_damage() {
        let directory = std::env::temp_dir().join(format!(
            "guardian-cancel-migration-test-{}",
            Pubkey::new_unique()
        ));
        std::fs::create_dir(&directory).unwrap();
        let journal = directory.join("cancel-replay.jsonl");
        let legacy = directory.join("worker.log");
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        let mut file = File::create(&legacy).unwrap();
        writeln!(file, "{}", event(guard, proposal, "guardian_cancel_intent")).unwrap();
        writeln!(file, "{{\"kind\":\"guardian_cancel_intent\"").unwrap();
        drop(file);
        ReplayState::migrate_legacy_log(&journal).unwrap();
        let restored = ReplayState::load(&journal).unwrap();
        assert_eq!(restored.alarms(guard).len(), 1);
        assert!(restored.damage_warning().is_some());
        ReplayState::migrate_legacy_log(&journal).unwrap();
        assert_eq!(ReplayState::load(&journal).unwrap().alarms(guard).len(), 1);
        std::fs::remove_file(journal).unwrap();
        std::fs::remove_file(legacy).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn startup_compaction_keeps_only_unresolved_oldest_intent() {
        let path = std::env::temp_dir().join(format!(
            "guardian-cancel-compact-test-{}",
            Pubkey::new_unique()
        ));
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let keep = Pubkey::new_unique();
        let resolved = Pubkey::new_unique();
        let orphan_guard = GuardId {
            config: Pubkey::new_unique(),
            ..guard
        };
        let orphan = Pubkey::new_unique();
        let old = unix_ns() - WARN_AFTER.as_nanos() - 1;
        let mut first = event(guard, keep, "guardian_cancel_intent");
        first["observed_unix_ns"] = Value::String(old.to_string());
        append_event(&path, &first).unwrap();
        append_event(
            &path,
            &event(orphan_guard, orphan, "guardian_cancel_intent"),
        )
        .unwrap();
        for _ in 0..20 {
            append_event(&path, &event(guard, keep, "guardian_cancel_intent")).unwrap();
            append_event(&path, &event(guard, resolved, "guardian_cancel_intent")).unwrap();
            append_event(&path, &event(guard, resolved, "guardian_cancel_resolved")).unwrap();
        }
        let before = std::fs::metadata(&path).unwrap().len();
        let (loaded, warning, lock) = load_from_path(&path, 1).unwrap();
        assert!(warning.is_none());
        assert_eq!(loaded.alarms(guard).len(), 1);
        assert!(std::fs::metadata(&path).unwrap().len() < before);
        let after = ReplayState::load(&path).unwrap();
        assert_eq!(after.alarms(guard).len(), 1);
        assert!(after.alarms(guard)[&keep].elapsed() >= WARN_AFTER);
        assert!(!after.alarms(guard).contains_key(&resolved));
        assert_eq!(after.unmatched_count(&[guard]), 1);
        assert!(after.alarms(orphan_guard).contains_key(&orphan));
        assert!(after.damage_warning().is_none());
        drop(lock);
        std::fs::remove_file(lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn startup_compaction_retains_damaged_journal_for_review() {
        let path = std::env::temp_dir().join(format!(
            "guardian-cancel-damage-test-{}",
            Pubkey::new_unique()
        ));
        std::fs::write(&path, "{\"kind\":\"guardian_cancel_intent\"\n").unwrap();
        let (loaded, warning, lock) = load_from_path(&path, 1).unwrap();
        assert!(loaded.damage_warning().is_some());
        assert!(warning.is_some());
        assert!(ReplayState::load(&path).unwrap().damage_warning().is_some());
        drop(lock);
        std::fs::remove_file(lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn second_worker_cannot_claim_same_journal_until_first_exits() {
        let path = std::env::temp_dir().join(format!(
            "guardian-cancel-lock-test-{}",
            Pubkey::new_unique()
        ));
        let (_, _, first_lock) = load_from_path(&path, 1).unwrap();
        assert!(load_from_path(&path, 1)
            .err()
            .unwrap()
            .contains("another worker holds"));
        drop(first_lock);
        let (_, _, second_lock) = load_from_path(&path, 1).unwrap();
        drop(second_lock);
        std::fs::remove_file(lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unavailable_lock_degrades_without_stopping_cancel_path() {
        let path = std::env::temp_dir()
            .join(format!("guardian-missing-parent-{}", Pubkey::new_unique()))
            .join("cancel-replay.jsonl");
        let (state, warning, lock) = load_from_path(&path, 1).unwrap();
        assert!(state.pending.is_empty());
        assert!(warning.unwrap().contains("cannot open Cancel replay lock"));
        assert!(lock.is_none());
    }

    #[test]
    fn symlinked_journal_is_never_followed() {
        let directory = std::env::temp_dir().join(format!(
            "guardian-cancel-symlink-test-{}",
            Pubkey::new_unique()
        ));
        std::fs::create_dir(&directory).unwrap();
        let target = directory.join("target.jsonl");
        std::fs::write(&target, "unchanged").unwrap();
        let journal = directory.join("cancel-replay.jsonl");
        std::os::unix::fs::symlink(&target, &journal).unwrap();
        let (state, warning, lock) = load_from_path(&journal, 1).unwrap();
        assert!(state.pending.is_empty());
        assert!(warning
            .unwrap()
            .contains("cannot read Cancel replay journal"));
        assert!(lock.is_none());
        assert!(append_event(&journal, &json!({"kind":"guardian_cancel_intent"})).is_err());
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        assert!(write_event_to_path(
            &journal,
            &event(guard, proposal, "guardian_cancel_intent"),
            true,
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "unchanged");
        std::fs::remove_file(&journal).unwrap();
        let (state, warning, lock) = load_from_path(&journal, 1).unwrap();
        assert!(state.alarms(guard).contains_key(&proposal));
        assert!(warning.unwrap().contains("fallback journal needs review"));
        drop(lock);
        std::fs::remove_file(lock_path(&journal)).unwrap();
        std::fs::remove_file(fallback_path(&journal)).unwrap();
        std::fs::remove_file(journal).unwrap();
        std::fs::remove_file(target).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn journal_suffix_cannot_collide_with_lock_name() {
        let journal = Path::new("/tmp/cancel-replay.lock");
        assert_ne!(lock_path(journal), journal);
    }

    #[test]
    fn fallback_intent_survives_even_when_main_journal_already_exists() {
        let directory = std::env::temp_dir().join(format!(
            "guardian-cancel-fallback-test-{}",
            Pubkey::new_unique()
        ));
        std::fs::create_dir(&directory).unwrap();
        let journal = directory.join("cancel-replay.jsonl");
        ReplayState::load(&journal).unwrap();
        let guard = GuardId {
            adapter: "fee",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: Some(Pubkey::new_unique()),
        };
        let proposal = Pubkey::new_unique();
        append_event(
            &fallback_path(&journal),
            &event(guard, proposal, "guardian_cancel_intent"),
        )
        .unwrap();
        let (state, warning, lock) = load_from_path(&journal, 1).unwrap();
        assert!(state.alarms(guard).contains_key(&proposal));
        assert!(warning.unwrap().contains("fallback journal needs review"));
        drop(lock);
        let (state, warning, lock) = load_from_path(&journal, 1).unwrap();
        assert!(state.alarms(guard).contains_key(&proposal));
        assert!(warning.is_some());
        drop(lock);
        std::fs::remove_file(lock_path(&journal)).unwrap();
        std::fs::remove_file(fallback_path(&journal)).unwrap();
        std::fs::remove_file(journal).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn missing_primary_and_broken_lock_still_restore_legacy_alarm() {
        let directory = std::env::temp_dir().join(format!(
            "guardian-cancel-legacy-degraded-test-{}",
            Pubkey::new_unique()
        ));
        std::fs::create_dir(&directory).unwrap();
        let journal = directory.join("cancel-replay.jsonl");
        let legacy = directory.join("worker.log");
        let guard = GuardId {
            adapter: "upgrade",
            program: Pubkey::new_unique(),
            config: Pubkey::new_unique(),
            mint: None,
        };
        let proposal = Pubkey::new_unique();
        std::fs::write(
            &legacy,
            format!("{}\n", event(guard, proposal, "guardian_cancel_intent")),
        )
        .unwrap();
        std::os::unix::fs::symlink(&legacy, lock_path(&journal)).unwrap();
        let (state, warning, lock) = load_from_path(&journal, 1).unwrap();
        assert!(state.alarms(guard).contains_key(&proposal));
        assert!(warning.unwrap().contains("cannot open Cancel replay lock"));
        assert!(lock.is_none());
        std::fs::remove_file(lock_path(&journal)).unwrap();
        std::fs::remove_file(legacy).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
