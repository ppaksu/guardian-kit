mod monitor;

use serde_json::json;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC_V1: &[u8; 4] = b"GDF1";
const MAGIC_V2: &[u8; 4] = b"GDF2";
const PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

fn publish_ready() -> io::Result<()> {
    match (
        env::var_os("GUARDIAN_READY_PATH"),
        env::var_os("GUARDIAN_RECEIVER_SESSION"),
    ) {
        (None, None) => Ok(()),
        (Some(path), Some(session)) => {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            file.write_all(session.as_encoded_bytes())?;
            file.sync_all()
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "incomplete receiver readiness environment",
        )),
    }
}

#[cfg(target_os = "macos")]
fn same_uid_peer(stream: &UnixStream) -> io::Result<bool> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: the stream owns a live descriptor and both output pointers are valid.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid == unsafe { libc::geteuid() })
}

#[cfg(target_os = "linux")]
fn same_uid_peer(stream: &UnixStream) -> io::Result<bool> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: credentials and len point to valid writable storage.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials.uid == unsafe { libc::geteuid() })
}

struct Busy<'a>(&'a AtomicBool);

impl Busy<'_> {
    fn new(flag: &AtomicBool) -> Busy<'_> {
        flag.store(true, Ordering::Release);
        Busy(flag)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn start_heartbeat(busy: Arc<AtomicBool>) {
    let Some(path) = env::var_os("GUARDIAN_HEARTBEAT_PATH") else {
        return;
    };
    std::thread::spawn(move || loop {
        if !busy.load(Ordering::Acquire) {
            let result = (|| -> io::Result<()> {
                let mut file = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)?;
                writeln!(file, "{}", now_ns())
            })();
            if let Err(error) = result {
                eprintln!("receiver heartbeat failed: {error}");
                std::process::exit(1);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    });
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.offset.checked_add(n).ok_or("frame length overflow")?;
        let slice = self.bytes.get(self.offset..end).ok_or("truncated frame")?;
        self.offset = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn parse<'a>(
    frame: &'a [u8],
    received_ns: u64,
    last_sequence: &mut Option<u64>,
) -> Result<(serde_json::Value, Option<&'a [u8]>), String> {
    let mut cursor = Cursor {
        bytes: frame,
        offset: 0,
    };
    let magic = cursor.take(4)?;
    if magic != MAGIC_V1 && magic != MAGIC_V2 {
        return Err("wrong frame magic".into());
    }
    let v2 = magic == MAGIC_V2;
    let kind = cursor.u8()?;
    let sequence = cursor.u64()?;
    let dropped_total = cursor.u64()?;
    let created_ns = cursor.u64()?;
    let slot = cursor.u64()?;
    let bank_id = if v2 { cursor.u64()? } else { 0 };
    let sequence_gap = last_sequence
        .map(|last| sequence.saturating_sub(last.saturating_add(1)))
        .unwrap_or(0);
    let sequence_reset = last_sequence.is_some_and(|last| sequence <= last);
    let latency_ms = received_ns.saturating_sub(created_ns) as f64 / 1_000_000.0;
    let (value, account_data) = match kind {
        1 => {
            let pubkey = cursor.take(32)?;
            let owner = cursor.take(32)?;
            let lamports = cursor.u64()?;
            let write_version = cursor.u64()?;
            let flags = cursor.u8()?;
            let data_len = cursor.u16()? as usize;
            let data = cursor.take(data_len)?;
            (
                json!({
                    "kind":"account", "sequence":sequence, "sequence_gap":sequence_gap,
                    "sequence_reset":sequence_reset,
                    "dropped_total":dropped_total, "created_unix_ns":created_ns.to_string(),
                    "received_unix_ns":received_ns.to_string(), "callback_to_receiver_ms":latency_ms,
                    "slot":slot, "bank_id":bank_id, "pubkey_hex":hex(pubkey), "owner_hex":hex(owner),
                    "lamports":lamports, "write_version":write_version,
                    "is_startup":flags & 1 != 0, "data_truncated":flags & 2 != 0,
                    "data_hex":hex(data),
                }),
                Some(data),
            )
        }
        2 => {
            let status = cursor.u8()?;
            (
                json!({
                    "kind":"slot", "sequence":sequence, "sequence_gap":sequence_gap,
                    "sequence_reset":sequence_reset,
                    "dropped_total":dropped_total, "created_unix_ns":created_ns.to_string(),
                    "received_unix_ns":received_ns.to_string(), "callback_to_receiver_ms":latency_ms,
                    "slot":slot, "bank_id":bank_id, "status":status,
                }),
                None,
            )
        }
        _ => return Err(format!("unsupported kind {kind}")),
    };
    if cursor.offset != frame.len() {
        return Err("trailing bytes".into());
    }
    *last_sequence = Some(sequence);
    Ok((value, account_data))
}

// Keep the lock file on disk. Unlinking it would let two receivers lock
// different inodes for the same socket name during a restart.
fn claim_socket(path: &str, stream_mode: bool) -> io::Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("{path}.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid receiver lock file",
        ));
    }
    // SAFETY: lock owns this descriptor for the entire call and receiver lifetime.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("receiver already owns {path}"),
            ));
        }
        return Err(error);
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(lock),
        Err(error) => return Err(error),
        Ok(metadata) if !metadata.file_type().is_socket() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to remove non-socket path: {path}"),
            ));
        }
        Ok(_) => (),
    }
    // Older receivers and unrelated servers do not use the advisory lock.
    let probe = if stream_mode {
        UnixStream::connect(path).map(drop)
    } else {
        UnixDatagram::unbound()?.connect(path)
    };
    match probe {
        Ok(()) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("socket already active: {path}"),
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
        Err(error) => return Err(error),
    }
    Ok(lock)
}

fn print_frame(
    out: &mut impl Write,
    frame: &[u8],
    last_sequence: &mut Option<u64>,
    last_dropped: &mut u64,
    monitor: &mut Option<monitor::Monitor>,
) -> Result<(), Box<dyn std::error::Error>> {
    let received_ns = now_ns();
    let baseline_unknown = last_sequence.is_none();
    match parse(frame, received_ns, last_sequence) {
        Ok((mut value, account_data)) => {
            let dropped = value["dropped_total"].as_u64().unwrap_or(0);
            // The plugin's counter is cumulative. On a fresh receiver, its
            // previous value is unknown, so it is not a new drop count.
            let new_drops = if baseline_unknown {
                0
            } else {
                dropped.saturating_sub(*last_dropped)
            };
            let sequence_gap = value["sequence_gap"].as_u64().unwrap_or(0);
            let sequence_reset = value["sequence_reset"].as_bool().unwrap_or(false);
            // A new receiver cannot prove what was queued in the prior
            // socket, even if the plugin also restarted at sequence one.
            let unanchored_start = baseline_unknown;
            if new_drops > 0 || sequence_gap > 0 || sequence_reset || unanchored_start {
                value["feed_health"] = json!({
                    "status":"degraded", "new_drops":new_drops,
                    "sequence_gap":sequence_gap, "sequence_reset":sequence_reset,
                    "unanchored_start":unanchored_start,
                });
            }
            *last_dropped = dropped;
            if let Some(monitor) = monitor {
                monitor.inspect_bytes(&mut value, account_data);
            }
            if let Ok(session) = env::var("GUARDIAN_RECEIVER_SESSION") {
                value["receiver_session"] = json!(session);
            }
            serde_json::to_writer(&mut *out, &value)?;
            out.write_all(b"\n")?;
        }
        Err(error) => eprintln!("invalid guardian-feed frame: {error}"),
    }
    Ok(())
}

fn run_stream(
    path: &str,
    mut monitor: Option<monitor::Monitor>,
    busy: &AtomicBool,
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    publish_ready()?;
    eprintln!("guardian-feed stream receiver ready: {path}");
    let mut last_sequence = None;
    let mut last_dropped = 0;
    loop {
        let (mut stream, _) = listener.accept()?;
        if !same_uid_peer(&stream)? {
            eprintln!("guardian-feed rejected stream peer from a different uid");
            continue;
        }
        consume_stream(
            &mut stream,
            &mut last_sequence,
            &mut last_dropped,
            &mut monitor,
            busy,
        )?;
    }
}

fn consume_stream(
    stream: &mut UnixStream,
    last_sequence: &mut Option<u64>,
    last_dropped: &mut u64,
    monitor: &mut Option<monitor::Monitor>,
    busy: &AtomicBool,
) -> Result<(), Box<dyn std::error::Error>> {
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut stream = BufReader::with_capacity(32768, stream);
    let mut out = BufWriter::new(io::stdout().lock());
    let mut storage = [0u8; 8192];
    loop {
        if stream.buffer().len() < 4 {
            let _busy = Busy::new(busy);
            out.flush()?;
        }
        let mut length_bytes = [0u8; 4];
        match read_frame_part(&mut stream, &mut length_bytes) {
            Ok(true) => (),
            Ok(false) => return Ok(()),
            Err(error) if peer_disconnected(&error) => {
                eprintln!("guardian-feed stream peer dropped: {error}");
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        let length = u32::from_le_bytes(length_bytes) as usize;
        if !(5..=8192).contains(&length) {
            eprintln!("invalid guardian-feed frame length: {length}");
            return Ok(());
        }
        if stream.buffer().len() < length {
            let _busy = Busy::new(busy);
            out.flush()?;
        }
        let frame = &mut storage[..length];
        match read_frame_part(&mut stream, frame) {
            Ok(true) => {
                let _busy = Busy::new(busy);
                print_frame(&mut out, frame, last_sequence, last_dropped, monitor)?;
                // A peer can close immediately after one frame; a later read error
                // must not discard the already-decoded event in the buffered pipe.
                out.flush()?;
            }
            Ok(false) => return Ok(()),
            Err(error) if peer_disconnected(&error) => {
                eprintln!("guardian-feed stream peer dropped: {error}");
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn peer_disconnected(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidInput
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

fn read_frame_part(reader: &mut impl Read, mut bytes: &mut [u8]) -> io::Result<bool> {
    let mut partial_since = None;
    let started = Instant::now();
    while !bytes.is_empty() {
        match reader.read(bytes) {
            Ok(0) if partial_since.is_none() => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "partial frame ended",
                ))
            }
            Ok(count) => {
                if partial_since.is_none() {
                    partial_since = Some(Instant::now());
                }
                bytes = &mut bytes[count..];
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if frame_timed_out(started, partial_since, Instant::now()) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "frame stalled or peer idle",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn frame_timed_out(started: Instant, partial_since: Option<Instant>, now: Instant) -> bool {
    match partial_since {
        Some(at) => now.saturating_duration_since(at) >= PARTIAL_FRAME_TIMEOUT,
        None => now.saturating_duration_since(started) >= IDLE_FRAME_TIMEOUT,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (stream_mode, path, policy_path) = match args.as_slice() {
        [path] => (false, path.as_str(), None),
        [path, policy] if path != "--stream" => (false, path.as_str(), Some(policy.as_str())),
        [mode, path] if mode == "--stream" => (true, path.as_str(), None),
        [mode, path, policy] if mode == "--stream" => (true, path.as_str(), Some(policy.as_str())),
        _ => {
            return Err("usage: guardian-feed-receiver [--stream] SOCKET_PATH [POLICY_JSON]".into())
        }
    };
    let mut monitor = policy_path.map(monitor::Monitor::load).transpose()?;
    let _socket_lock = claim_socket(path, stream_mode)?;
    let busy = Arc::new(AtomicBool::new(false));
    start_heartbeat(Arc::clone(&busy));
    if stream_mode {
        return run_stream(path, monitor, &busy);
    }
    let socket = UnixDatagram::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    publish_ready()?;
    eprintln!("guardian-feed receiver ready: {path}");
    let mut frame = vec![0u8; 8192];
    let mut last_sequence = None;
    let mut last_dropped = 0;
    loop {
        let (n, _) = socket.recv_from(&mut frame)?;
        let mut out = io::stdout().lock();
        {
            let _busy = Busy::new(&busy);
            print_frame(
                &mut out,
                &frame[..n],
                &mut last_sequence,
                &mut last_dropped,
                &mut monitor,
            )?;
            out.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_peer_times_out_but_normal_slot_cadence_does_not() {
        let started = Instant::now();
        assert!(!frame_timed_out(
            started,
            None,
            started + Duration::from_secs(1)
        ));
        assert!(!frame_timed_out(
            started,
            None,
            started + Duration::from_secs(29)
        ));
        assert!(frame_timed_out(started, None, started + IDLE_FRAME_TIMEOUT));
        let partial = started + Duration::from_secs(2);
        assert!(!frame_timed_out(
            started,
            Some(partial),
            partial + Duration::from_secs(9)
        ));
        assert!(frame_timed_out(
            started,
            Some(partial),
            partial + PARTIAL_FRAME_TIMEOUT
        ));
    }

    fn slot_frame(sequence: u64, dropped_total: u64) -> Vec<u8> {
        let mut frame = b"GDF1".to_vec();
        frame.push(2);
        frame.extend_from_slice(&sequence.to_le_bytes());
        frame.extend_from_slice(&dropped_total.to_le_bytes());
        frame.extend_from_slice(&1u64.to_le_bytes());
        frame.extend_from_slice(&10u64.to_le_bytes());
        frame.push(1);
        frame
    }

    fn printed_frame(
        frame: &[u8],
        sequence: &mut Option<u64>,
        dropped: &mut u64,
    ) -> serde_json::Value {
        let mut output = Vec::new();
        print_frame(&mut output, frame, sequence, dropped, &mut None).unwrap();
        serde_json::from_slice(&output).unwrap()
    }

    #[test]
    fn rejects_truncated_frame_without_panic() {
        let mut sequence = None;
        assert!(parse(b"GDF1\x01", 1, &mut sequence).is_err());
    }

    #[test]
    fn first_frame_after_receiver_restart_requires_reconciliation() {
        let mut sequence = None;
        let mut dropped = 0;
        let value = printed_frame(&slot_frame(50, 100), &mut sequence, &mut dropped);
        assert_eq!(value["feed_health"]["status"], "degraded");
        assert_eq!(value["feed_health"]["unanchored_start"], true);
        assert_eq!(value["feed_health"]["new_drops"], 0);
        assert_eq!(value["sequence_gap"], 0);

        let value = printed_frame(&slot_frame(52, 101), &mut sequence, &mut dropped);
        assert_eq!(value["feed_health"]["unanchored_start"], false);
        assert_eq!(value["feed_health"]["new_drops"], 1);
        assert_eq!(value["sequence_gap"], 1);
    }

    #[test]
    fn first_plugin_frame_also_requires_reconciliation() {
        let mut sequence = None;
        let mut dropped = 0;
        let value = printed_frame(&slot_frame(1, 0), &mut sequence, &mut dropped);
        assert_eq!(value["feed_health"]["status"], "degraded");
        assert_eq!(value["feed_health"]["unanchored_start"], true);
        assert_eq!(value["feed_health"]["new_drops"], 0);
    }
}
