use agave_geyser_plugin_interface::geyser_plugin_interface::{
    GeyserPlugin, GeyserPluginError, ReplicaAccountInfoVersions, Result as PluginResult, SlotStatus,
};
use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 4] = b"GDF1";
const MAX_DATA_BYTES: usize = 4096;

#[derive(Debug, Deserialize)]
struct FileConfig {
    socket_path: String,
    #[serde(default)]
    watch_accounts: Vec<String>,
    #[serde(default)]
    watch_owners: Vec<String>,
    #[serde(default = "default_data_limit")]
    max_account_data_bytes: usize,
    #[serde(default = "default_queue_capacity")]
    queue_capacity: usize,
}

fn default_data_limit() -> usize {
    1024
}
fn default_queue_capacity() -> usize {
    4096
}

#[derive(Debug)]
struct Watch {
    accounts: HashSet<[u8; 32]>,
    owners: HashSet<[u8; 32]>,
    data_limit: usize,
}

impl Watch {
    fn from_config(config: &FileConfig) -> Result<Self, String> {
        if config.socket_path.is_empty() || config.queue_capacity == 0 {
            return Err("socket_path must be set and queue_capacity must be positive".into());
        }
        if config.watch_accounts.is_empty() && config.watch_owners.is_empty() {
            return Err("at least one watch account or owner is required".into());
        }
        let parse = |values: &[String]| -> Result<HashSet<[u8; 32]>, String> {
            values
                .iter()
                .map(|value| {
                    let bytes = bs58::decode(value).into_vec().map_err(|e| e.to_string())?;
                    bytes
                        .try_into()
                        .map_err(|_| format!("invalid 32-byte address: {value}"))
                })
                .collect()
        };
        Ok(Self {
            accounts: parse(&config.watch_accounts)?,
            owners: parse(&config.watch_owners)?,
            data_limit: config.max_account_data_bytes.min(MAX_DATA_BYTES),
        })
    }

    #[inline]
    fn matches(&self, pubkey: &[u8], owner: &[u8]) -> bool {
        self.accounts.contains(pubkey) || self.owners.contains(owner)
    }
}

#[derive(Debug)]
enum Event {
    Account {
        created_ns: u64,
        slot: u64,
        pubkey: [u8; 32],
        owner: [u8; 32],
        lamports: u64,
        write_version: u64,
        startup: bool,
        truncated: bool,
        data: Vec<u8>,
    },
    Slot {
        created_ns: u64,
        slot: u64,
        status: u8,
    },
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

fn encode(event: Event, sequence: u64, dropped: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(MAGIC);
    match event {
        Event::Account {
            created_ns,
            slot,
            pubkey,
            owner,
            lamports,
            write_version,
            startup,
            truncated,
            data,
        } => {
            out.push(1);
            out.extend_from_slice(&sequence.to_le_bytes());
            out.extend_from_slice(&dropped.to_le_bytes());
            out.extend_from_slice(&created_ns.to_le_bytes());
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&pubkey);
            out.extend_from_slice(&owner);
            out.extend_from_slice(&lamports.to_le_bytes());
            out.extend_from_slice(&write_version.to_le_bytes());
            out.push((startup as u8) | ((truncated as u8) << 1));
            out.extend_from_slice(&(data.len() as u16).to_le_bytes());
            out.extend_from_slice(&data);
        }
        Event::Slot {
            created_ns,
            slot,
            status,
        } => {
            out.push(2);
            out.extend_from_slice(&sequence.to_le_bytes());
            out.extend_from_slice(&dropped.to_le_bytes());
            out.extend_from_slice(&created_ns.to_le_bytes());
            out.extend_from_slice(&slot.to_le_bytes());
            out.push(status);
        }
    }
    out
}

fn send_loop(rx: Receiver<Event>, path: String, dropped: Arc<AtomicU64>) {
    let socket = match UnixDatagram::unbound() {
        Ok(socket) => socket,
        Err(_) => return,
    };
    if socket.set_nonblocking(true).is_err() {
        return;
    }
    let mut connected = false;
    let mut sequence = 0u64;
    while let Ok(event) = rx.recv() {
        sequence = sequence.wrapping_add(1);
        if !connected {
            connected = socket.connect(&path).is_ok();
        }
        if !connected {
            dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let bytes = encode(event, sequence, dropped.load(Ordering::Relaxed));
        if socket.send(&bytes).is_err() {
            connected = false;
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct Runtime {
    watch: Watch,
    tx: Sender<Event>,
    worker: JoinHandle<()>,
    dropped: Arc<AtomicU64>,
}

#[derive(Debug, Default)]
pub struct Plugin {
    runtime: Option<Runtime>,
}

impl Plugin {
    #[inline]
    fn emit(&self, event: Event) {
        if let Some(runtime) = &self.runtime {
            if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
                runtime.tx.try_send(event)
            {
                runtime.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl GeyserPlugin for Plugin {
    fn name(&self) -> &'static str {
        "guardian-feed"
    }

    fn on_load(&mut self, config_file: &str, _is_reload: bool) -> PluginResult<()> {
        let raw =
            fs::read_to_string(config_file).map_err(GeyserPluginError::ConfigFileOpenError)?;
        let config: FileConfig = serde_json::from_str(&raw)
            .map_err(|e| GeyserPluginError::ConfigFileReadError { msg: e.to_string() })?;
        let watch = Watch::from_config(&config)
            .map_err(|msg| GeyserPluginError::ConfigFileReadError { msg })?;
        let (tx, rx) = bounded(config.queue_capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let thread_dropped = Arc::clone(&dropped);
        let path = config.socket_path;
        let worker = thread::Builder::new()
            .name("guardian-feed-send".into())
            .spawn(move || send_loop(rx, path, thread_dropped))
            .map_err(|e| GeyserPluginError::Custom(Box::new(e)))?;
        self.runtime = Some(Runtime {
            watch,
            tx,
            worker,
            dropped,
        });
        Ok(())
    }

    fn on_unload(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            let Runtime { tx, worker, .. } = runtime;
            drop(tx);
            let _ = worker.join();
        }
    }

    fn update_account(
        &self,
        account: ReplicaAccountInfoVersions,
        slot: u64,
        is_startup: bool,
    ) -> PluginResult<()> {
        let Some(runtime) = &self.runtime else {
            return Ok(());
        };
        let (pubkey, owner, lamports, write_version, data) = match account {
            ReplicaAccountInfoVersions::V0_0_1(a) => {
                (a.pubkey, a.owner, a.lamports, a.write_version, a.data)
            }
            ReplicaAccountInfoVersions::V0_0_2(a) => {
                (a.pubkey, a.owner, a.lamports, a.write_version, a.data)
            }
            ReplicaAccountInfoVersions::V0_0_3(a) => {
                (a.pubkey, a.owner, a.lamports, a.write_version, a.data)
            }
        };
        if !runtime.watch.matches(pubkey, owner) {
            return Ok(());
        }
        let (Ok(pubkey), Ok(owner)) = (pubkey.try_into(), owner.try_into()) else {
            return Ok(());
        };
        let copy_len = data.len().min(runtime.watch.data_limit);
        self.emit(Event::Account {
            created_ns: now_ns(),
            slot,
            pubkey,
            owner,
            lamports,
            write_version,
            startup: is_startup,
            truncated: copy_len < data.len(),
            data: data[..copy_len].to_vec(),
        });
        Ok(())
    }

    fn update_slot_status(
        &self,
        slot: u64,
        _parent: Option<u64>,
        status: &SlotStatus,
    ) -> PluginResult<()> {
        let code = match status {
            SlotStatus::Processed => 1,
            SlotStatus::Confirmed => 2,
            SlotStatus::Rooted => 3,
            SlotStatus::Dead(_) => 4,
            _ => return Ok(()),
        };
        self.emit(Event::Slot {
            created_ns: now_ns(),
            slot,
            status: code,
        });
        Ok(())
    }

    fn account_data_notifications_enabled(&self) -> bool {
        true
    }
    fn transaction_notifications_enabled(&self) -> bool {
        false
    }
    fn entry_notifications_enabled(&self) -> bool {
        false
    }
}

#[no_mangle]
#[allow(improper_ctypes_definitions)]
pub unsafe extern "C" fn _create_plugin() -> *mut dyn GeyserPlugin {
    Box::into_raw(Box::new(Plugin::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_contains_required_account_fields() {
        let frame = encode(
            Event::Account {
                created_ns: 42,
                slot: 7,
                pubkey: [1; 32],
                owner: [2; 32],
                lamports: 9,
                write_version: 11,
                startup: false,
                truncated: true,
                data: vec![3, 4],
            },
            5,
            1,
        );
        assert_eq!(&frame[..4], MAGIC);
        assert_eq!(frame[4], 1);
        assert_eq!(u64::from_le_bytes(frame[5..13].try_into().unwrap()), 5);
        assert_eq!(u64::from_le_bytes(frame[29..37].try_into().unwrap()), 7);
        assert_eq!(frame[117], 2);
        assert_eq!(u16::from_le_bytes(frame[118..120].try_into().unwrap()), 2);
    }
}
