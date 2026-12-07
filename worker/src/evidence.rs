//! Best-effort ELF capture runs outside the guard's decision and submission path.
use serde_json::{json, Value};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    account::Account, bpf_loader_upgradeable, commitment_config::CommitmentConfig, hash::hash,
    pubkey::Pubkey,
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::{
        mpsc::{self, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const BUFFER_HEADER: usize = 37;
const MAX_ELF_BYTES: usize = 16 * 1024 * 1024;
const MAX_CAPTURE_ATTEMPTS: usize = 2;

#[derive(Debug)]
enum CaptureError {
    Rpc(String),
    MissingBuffer,
    Permanent(String),
}

impl CaptureError {
    fn retryable(&self) -> bool {
        matches!(self, Self::Rpc(_) | Self::MissingBuffer)
    }

    fn reason(&self) -> &str {
        match self {
            Self::Rpc(reason) | Self::Permanent(reason) => reason,
            Self::MissingBuffer => "buffer no longer available",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CaptureRequest {
    pub program: Pubkey,
    pub subject: Pubkey,
    pub proposal: Pubkey,
    pub buffer: Pubkey,
    pub expected_hash: [u8; 32],
}

pub(crate) struct CaptureWorker {
    sender: SyncSender<QueuedCapture>,
}

struct QueuedCapture {
    request: CaptureRequest,
    queued_at: Instant,
}

impl CaptureWorker {
    pub(crate) fn start(rpc_url: String) -> Result<Option<Self>, String> {
        let Some(directory) = std::env::var_os("GUARDIAN_EVIDENCE_DIR") else {
            return Ok(None);
        };
        let directory = PathBuf::from(directory);
        fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let (sender, receiver) = mpsc::sync_channel::<QueuedCapture>(32);
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..4 {
            let receiver = Arc::clone(&receiver);
            let rpc_url = rpc_url.clone();
            let directory = directory.clone();
            thread::spawn(move || {
                let rpc = RpcClient::new_with_timeout_and_commitment(
                    rpc_url,
                    Duration::from_secs(3),
                    CommitmentConfig::confirmed(),
                );
                loop {
                    let request = {
                        let queue = receiver.lock().expect("evidence receiver poisoned");
                        queue.recv()
                    };
                    let Ok(queued) = request else { break };
                    let request = queued.request;
                    let queue_wait_ms = queued.queued_at.elapsed().as_millis();
                    let started = Instant::now();
                    let (result, capture_attempts) =
                        retry_capture(|| capture(&rpc, &directory, request));
                    let capture_elapsed_ms = started.elapsed().as_millis();
                    let event = match result {
                        Ok(details) => json!({"kind":"guardian_evidence", "status":"saved",
                                              "case_id":format!("solana:{}:{}", request.program, request.proposal),
                                              "proposal":request.proposal.to_string(), "details":details,
                                              "queue_wait_ms":queue_wait_ms,
                                              "capture_attempts":capture_attempts,
                                              "capture_elapsed_ms":capture_elapsed_ms}),
                        Err(error) => {
                            let mut event =
                                unavailable_event(request, &crate::redact_urls(error.reason()));
                            event["queue_wait_ms"] = json!(queue_wait_ms);
                            event["capture_attempts"] = json!(capture_attempts);
                            event["capture_elapsed_ms"] = json!(capture_elapsed_ms);
                            event
                        }
                    };
                    println!("{event}");
                }
            });
        }
        Ok(Some(Self { sender }))
    }

    pub(crate) fn try_capture(&self, request: CaptureRequest) -> Result<(), String> {
        self.sender
            .try_send(QueuedCapture {
                request,
                queued_at: Instant::now(),
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => "evidence queue full".to_owned(),
                TrySendError::Disconnected(_) => "evidence worker stopped".to_owned(),
            })
    }
}

fn retry_capture<F>(mut attempt: F) -> (Result<Value, CaptureError>, usize)
where
    F: FnMut() -> Result<Value, CaptureError>,
{
    for number in 1..=MAX_CAPTURE_ATTEMPTS {
        let result = attempt();
        if result.as_ref().err().is_none_or(|error| !error.retryable())
            || number == MAX_CAPTURE_ATTEMPTS
        {
            return (result, number);
        }
        thread::sleep(Duration::from_millis(25));
    }
    unreachable!("capture attempts are nonzero")
}

pub(crate) fn unavailable_event(request: CaptureRequest, reason: &str) -> Value {
    json!({"kind":"guardian_evidence", "status":"unavailable",
           "case_id":format!("solana:{}:{}", request.program, request.proposal),
           "proposal":request.proposal.to_string(), "buffer":request.buffer.to_string(),
           "expected_hash":hex::encode(request.expected_hash), "reason":reason})
}

fn checked_elf<'a>(
    account: &'a Account,
    authority: Pubkey,
    expected_hash: [u8; 32],
) -> Result<&'a [u8], String> {
    let data = &account.data;
    if account.owner != bpf_loader_upgradeable::id()
        || data.len() <= BUFFER_HEADER
        || data.len() - BUFFER_HEADER > MAX_ELF_BYTES
        || data[..4] != [1, 0, 0, 0]
        || data[4] != 1
        || data[5..37] != *authority.as_ref()
    {
        return Err("buffer owner, layout, authority or size mismatch".into());
    }
    let elf = &data[BUFFER_HEADER..];
    if hash(elf).to_bytes() != expected_hash {
        return Err("buffer ELF hash mismatch".into());
    }
    Ok(elf)
}

fn verified_cached_artifact(
    directory: &PathBuf,
    digest: &str,
    expected_hash: [u8; 32],
) -> Option<(PathBuf, usize)> {
    let path = directory.join(format!("{digest}.elf"));
    let bytes = fs::read(&path).ok()?;
    (hash(&bytes).to_bytes() == expected_hash).then_some((path, bytes.len()))
}

fn capture(
    rpc: &RpcClient,
    directory: &PathBuf,
    request: CaptureRequest,
) -> Result<Value, CaptureError> {
    let name = hex::encode(request.expected_hash);
    // A proposal's hash is calculated from its buffer by the on-chain program
    // when it is created. Reuse identical verified bytes without another RPC
    // read, but record that this did not re-read this proposal's own buffer.
    if let Some((path, bytes)) = verified_cached_artifact(directory, &name, request.expected_hash) {
        return Ok(json!({"buffer":request.buffer.to_string(), "sha256":name,
                         "elf_bytes":bytes, "source":"verified_hash_cache",
                         "file":path.display().to_string()}));
    }
    let authority =
        Pubkey::find_program_address(&[b"authority", request.subject.as_ref()], &request.program).0;
    let response = rpc
        .get_account_with_commitment(&request.buffer, CommitmentConfig::confirmed())
        .map_err(|error| CaptureError::Rpc(error.to_string()))?;
    let account = response.value.ok_or(CaptureError::MissingBuffer)?;
    let elf =
        checked_elf(&account, authority, request.expected_hash).map_err(CaptureError::Permanent)?;
    let final_path = directory.join(format!("{name}.elf"));
    let already_saved = verified_cached_artifact(directory, &name, request.expected_hash).is_some();
    if !already_saved {
        let temporary = directory.join(format!("{name}-{}.tmp", crate::unix_ns()));
        let save = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(|error| error.to_string())?;
            file.write_all(elf).map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
            fs::rename(&temporary, &final_path).map_err(|error| error.to_string())
        })();
        if save.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        save.map_err(CaptureError::Permanent)?;
    }
    Ok(json!({"buffer":request.buffer.to_string(), "sha256":name,
              "elf_bytes":elf.len(), "read_context_slot":response.context.slot,
              "source":"buffer_rpc",
              "file":final_path.display().to_string()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_matching_loader_buffer_bytes_and_authority() {
        let authority = Pubkey::new_unique();
        let mut data = vec![1, 0, 0, 0, 1];
        data.extend_from_slice(authority.as_ref());
        data.extend_from_slice(b"ELF test bytes");
        let mut account = Account {
            data,
            owner: bpf_loader_upgradeable::id(),
            ..Account::default()
        };
        let expected = hash(b"ELF test bytes").to_bytes();
        assert_eq!(
            checked_elf(&account, authority, expected).unwrap(),
            b"ELF test bytes"
        );
        assert!(checked_elf(&account, Pubkey::new_unique(), expected).is_err());
        account.data[37] ^= 1;
        assert!(checked_elf(&account, authority, expected).is_err());
    }

    #[test]
    fn reuses_verified_hash_without_contacting_rpc() {
        let directory = std::env::temp_dir().join(format!(
            "guardian-evidence-test-{}-{}",
            std::process::id(),
            crate::unix_ns()
        ));
        fs::create_dir(&directory).unwrap();
        let bytes = b"identical ELF bytes";
        let digest = hash(bytes).to_bytes();
        let file = directory.join(format!("{}.elf", hex::encode(digest)));
        fs::write(&file, bytes).unwrap();
        let request = CaptureRequest {
            program: Pubkey::new_unique(),
            subject: Pubkey::new_unique(),
            proposal: Pubkey::new_unique(),
            buffer: Pubkey::new_unique(),
            expected_hash: digest,
        };
        let rpc = RpcClient::new_with_timeout_and_commitment(
            "http://127.0.0.1:1",
            Duration::from_millis(50),
            CommitmentConfig::confirmed(),
        );
        let result = capture(&rpc, &directory, request).unwrap();
        assert_eq!(result["source"], "verified_hash_cache");
        assert_eq!(result["elf_bytes"], bytes.len());
        fs::write(&file, b"corrupted").unwrap();
        assert!(verified_cached_artifact(&directory, &hex::encode(digest), digest).is_none());
        fs::remove_file(file).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn retries_only_transient_capture_failures() {
        let mut calls = 0;
        let (result, attempts) = retry_capture(|| {
            calls += 1;
            if calls == 1 {
                Err(CaptureError::Rpc("temporary RPC failure".into()))
            } else {
                Ok(json!({"source":"buffer_rpc"}))
            }
        });
        assert!(result.is_ok());
        assert_eq!(attempts, 2);

        let mut calls = 0;
        let (result, attempts) = retry_capture(|| {
            calls += 1;
            Err(CaptureError::Permanent("ELF hash mismatch".into()))
        });
        assert!(result.is_err());
        assert_eq!(attempts, 1);
        assert_eq!(calls, 1);
    }
}
