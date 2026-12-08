//! Local loopback JSON-RPC failover for the guardian worker. It never signs or
//! rewrites transactions: retrying sendTransaction forwards the same bytes and
//! therefore the same Solana signature to the other provider.
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{blocking::Client, redirect::Policy};
use serde::Deserialize;
use serde_json::{json, Value};
use solana_sdk::signature::Signature;
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_IN_FLIGHT: usize = 128;
const MAX_HOT_ATTEMPT_MS: u64 = 900;
const SLOT_TOLERANCE: u64 = 8;
const PRIMARY_QUARANTINE_MS: u64 = 10_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    listen: String,
    primary_rpc: String,
    secondary_rpc: String,
    expected_genesis: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}

fn default_timeout() -> u64 {
    MAX_HOT_ATTEMPT_MS
}

fn read_private_config(path: &Path) -> Result<ConfigFile, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o177 != 0
    {
        return Err(
            "RPC config must be a current-user-owned regular file with mode 0600 or stricter"
                .into(),
        );
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let opened = file.metadata().map_err(|e| e.to_string())?;
    if opened.ino() != metadata.ino() || opened.dev() != metadata.dev() {
        return Err("RPC config changed while opening".into());
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 8192 {
        return Err("RPC config too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid RPC config: {e}"))
}

struct State {
    read_client: Client,
    send_client: Client,
    probe_client: Client,
    providers: [String; 2],
    genesis: String,
    listen: String,
    active: AtomicUsize,
    failovers: AtomicU64,
    failbacks: AtomicU64,
    errors: AtomicU64,
    in_flight: AtomicUsize,
    confirmed_high_water: AtomicU64,
    started: Instant,
    primary_quarantine_until_ms: AtomicU64,
    healthy: [AtomicBool; 2],
}

fn rpc(client: &Client, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .map_err(|error| {
            format!(
                "provider transport failure (timeout={}, connect={})",
                error.is_timeout(),
                error.is_connect()
            )
        })?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .map_err(|_| "provider response read failure".to_owned())?;
    Ok((status, bytes.to_vec()))
}

fn genesis_matches(state: &State, index: usize, client: &Client) -> bool {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"getGenesisHash","params":[]}"#;
    let (status, bytes) = match rpc(client, &state.providers[index], body) {
        Ok(reply) => reply,
        Err(error) => {
            if std::env::var_os("GF_RPC_DEBUG").is_some() {
                eprintln!("provider {index} genesis check: {error}");
            }
            return false;
        }
    };
    if status != 200 {
        if std::env::var_os("GF_RPC_DEBUG").is_some() {
            eprintln!("provider {index} genesis check HTTP {status}");
        }
        return false;
    }
    let matches = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| value["result"].as_str().map(str::to_owned))
        .is_some_and(|hash| hash == state.genesis);
    if !matches && std::env::var_os("GF_RPC_DEBUG").is_some() {
        eprintln!("provider {index} returned a different or invalid genesis response");
    }
    matches
}

fn confirmed_request(request: &Value) -> bool {
    request["params"].as_array().is_some_and(|params| {
        params
            .iter()
            .any(|value| value.get("commitment").and_then(Value::as_str) == Some("confirmed"))
    })
}

fn response_slot(request: &Value, body: &[u8]) -> Option<u64> {
    if !confirmed_request(request) {
        return None;
    }
    let response: Value = serde_json::from_slice(body).ok()?;
    response["result"]["context"]["slot"].as_u64().or_else(|| {
        (request["method"] == "getSlot")
            .then(|| response["result"].as_u64())
            .flatten()
    })
}

fn stale_response(state: &State, request: &Value, body: &[u8]) -> bool {
    response_slot(request, body).is_some_and(|slot| {
        slot.saturating_add(SLOT_TOLERANCE) < state.confirmed_high_water.load(Ordering::Acquire)
    })
}

fn retryable(status: u16, body: &[u8]) -> bool {
    if (300..400).contains(&status)
        || matches!(status, 401 | 403 | 404 | 408 | 429)
        || status >= 500
    {
        return true;
    }
    let error_code = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| value["error"]["code"].as_i64());
    matches!(error_code, Some(-32004 | -32005 | -32016))
}

fn probe_provider(state: &State, index: usize) -> bool {
    if !genesis_matches(state, index, &state.probe_client) {
        return false;
    }
    let health = br#"{"jsonrpc":"2.0","id":2,"method":"getHealth","params":[]}"#;
    let bytes = match rpc(&state.probe_client, &state.providers[index], health) {
        Ok((200, bytes)) => bytes,
        Ok((status, _)) => {
            if std::env::var_os("GF_RPC_DEBUG").is_some() {
                eprintln!("provider {index} health HTTP {status}");
            }
            return false;
        }
        Err(error) => {
            if std::env::var_os("GF_RPC_DEBUG").is_some() {
                eprintln!("provider {index} health: {error}");
            }
            return false;
        }
    };
    if serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| value["result"].as_str().map(str::to_owned))
        .as_deref()
        != Some("ok")
    {
        if std::env::var_os("GF_RPC_DEBUG").is_some() {
            eprintln!("provider {index} health result is not ok");
        }
        return false;
    }
    let slot =
        br#"{"jsonrpc":"2.0","id":3,"method":"getSlot","params":[{"commitment":"confirmed"}]}"#;
    let bytes = match rpc(&state.probe_client, &state.providers[index], slot) {
        Ok((200, bytes)) => bytes,
        Ok((status, _)) => {
            if std::env::var_os("GF_RPC_DEBUG").is_some() {
                eprintln!("provider {index} slot HTTP {status}");
            }
            return false;
        }
        Err(error) => {
            if std::env::var_os("GF_RPC_DEBUG").is_some() {
                eprintln!("provider {index} slot: {error}");
            }
            return false;
        }
    };
    let observed = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| value["result"].as_u64());
    let current = state.confirmed_high_water.load(Ordering::Acquire);
    let acceptable = observed.is_some_and(|slot| slot.saturating_add(SLOT_TOLERANCE) >= current);
    if !acceptable && std::env::var_os("GF_RPC_DEBUG").is_some() {
        eprintln!(
            "provider {index} confirmed slot {:?} below high water {current}",
            observed
        );
    }
    acceptable
}

fn transaction_signature(request: &Value) -> Option<Signature> {
    if request["method"] != "sendTransaction" {
        return None;
    }
    let encoded = request["params"].as_array()?.first()?.as_str()?;
    if request["params"]
        .as_array()?
        .get(1)
        .and_then(|options| options["encoding"].as_str())
        .is_some_and(|encoding| encoding != "base64")
    {
        return None;
    }
    let wire = STANDARD.decode(encoded).ok()?;
    let mut count = 0usize;
    let mut used = 0usize;
    for byte in wire.iter().take(3) {
        count |= ((byte & 0x7f) as usize) << (used * 7);
        used += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    if count == 0 || used == 0 || wire.len() < used + 64 {
        return None;
    }
    Signature::try_from(&wire[used..used + 64]).ok()
}

fn signature_status(state: &State, index: usize, signature: Signature) -> Option<bool> {
    let body = json!({"jsonrpc":"2.0","id":4,"method":"getSignatureStatuses",
        "params":[[signature.to_string()],{"searchTransactionHistory":true}]})
    .to_string();
    let (200, bytes) = rpc(&state.read_client, &state.providers[index], body.as_bytes()).ok()?
    else {
        return None;
    };
    let response: Value = serde_json::from_slice(&bytes).ok()?;
    let status = response["result"]["value"].as_array()?.first()?;
    // Seeing a processed signature only acknowledges submission. The worker
    // still polls for a confirmed/finalized effect before completing an action.
    (!status.is_null()).then(|| status["err"].is_null())
}

fn success_signature(request: &Value, signature: Signature) -> (u16, Vec<u8>) {
    (
        200,
        json!({"jsonrpc":"2.0","id":request["id"],"result":signature.to_string()})
            .to_string()
            .into_bytes(),
    )
}

fn switch_provider(state: &State, first: usize, second: usize) {
    if state
        .active
        .compare_exchange(first, second, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        if second == 1 {
            state.failovers.fetch_add(1, Ordering::Relaxed);
            state.primary_quarantine_until_ms.store(
                (state.started.elapsed().as_millis() as u64).saturating_add(PRIMARY_QUARANTINE_MS),
                Ordering::Release,
            );
        } else {
            state.failbacks.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn forward(state: &State, request: &Value, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let first = state.active.load(Ordering::Acquire).min(1);
    let send = request["method"] == "sendTransaction";
    let client = if send {
        &state.send_client
    } else {
        &state.read_client
    };
    if state.healthy[first].load(Ordering::Acquire) {
        if let Ok((status, bytes)) = rpc(client, &state.providers[first], body) {
            let stale = stale_response(state, request, &bytes);
            if !retryable(status, &bytes) && !stale {
                if let Some(slot) = response_slot(request, &bytes) {
                    state.confirmed_high_water.fetch_max(slot, Ordering::AcqRel);
                }
                return Ok((status, bytes));
            }
        }
    }
    let second = 1 - first;
    // A startup/continuous probe validates genesis. Never repeat that remote
    // round trip in the reaction path: a slow but healthy backup would exceed
    // the guardian's RPC deadline. A provider not recently healthy fails closed.
    if !state.healthy[second].load(Ordering::Acquire) {
        state.errors.fetch_add(1, Ordering::Relaxed);
        return Err("alternate RPC unavailable, unhealthy, stale or on a different genesis".into());
    }
    let signature = transaction_signature(request);
    if let Some(signature) = signature {
        match signature_status(state, second, signature) {
            Some(false) => return Err("signed transaction landed but failed".into()),
            Some(true) => {
                switch_provider(state, first, second);
                return Ok(success_signature(request, signature));
            }
            None => {}
        }
    }
    if let Ok((status, bytes)) = rpc(client, &state.providers[second], body) {
        let stale = stale_response(state, request, &bytes);
        if !retryable(status, &bytes) && !stale {
            if let Some(signature) = signature {
                if serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .is_some_and(|reply| reply.get("error").is_some())
                {
                    match signature_status(state, second, signature) {
                        Some(true) => return Ok(success_signature(request, signature)),
                        Some(false) => return Ok((status, bytes)),
                        None => {}
                    }
                }
            }
            if let Some(slot) = response_slot(request, &bytes) {
                state.confirmed_high_water.fetch_max(slot, Ordering::AcqRel);
            }
            switch_provider(state, first, second);
            return Ok((status, bytes));
        }
    }
    if let Some(signature) = signature {
        match signature_status(state, second, signature) {
            Some(true) => return Ok(success_signature(request, signature)),
            Some(false) => return Err("signed transaction landed but failed".into()),
            None => {}
        }
    }
    state.errors.fetch_add(1, Ordering::Relaxed);
    Err("both RPC providers unavailable or stale".into())
}

fn reply(request: Request, status: u16, body: Vec<u8>) {
    let header = Header::from_bytes(b"Content-Type", b"application/json").unwrap();
    let response = Response::from_data(body)
        .with_status_code(StatusCode(status))
        .with_header(header);
    let _ = request.respond(response);
}

fn rpc_error(request: Request, status: u16, id: Value, message: &'static str) {
    reply(
        request,
        status,
        json!({"jsonrpc":"2.0","id":id,
        "error":{"code":-32005,"message":message}})
        .to_string()
        .into_bytes(),
    );
}

fn header<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    let mut values = request
        .headers()
        .iter()
        .filter(|header| header.field.equiv(name));
    let value = values.next()?.value.as_str();
    values.next().is_none().then_some(value)
}

fn serve(mut request: Request, state: Arc<State>) {
    struct Guard<'a>(&'a AtomicUsize);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }
    let _guard = Guard(&state.in_flight);
    if header(&request, "Host") != Some(state.listen.as_str()) {
        rpc_error(request, 403, Value::Null, "invalid loopback Host");
        return;
    }
    if request.method() == &Method::Get && request.url() == "/health" {
        let body = json!({
            "active_provider": state.active.load(Ordering::Acquire),
            "failovers": state.failovers.load(Ordering::Relaxed),
            "failbacks": state.failbacks.load(Ordering::Relaxed),
            "errors": state.errors.load(Ordering::Relaxed),
            "provider_healthy": [state.healthy[0].load(Ordering::Acquire), state.healthy[1].load(Ordering::Acquire)],
            "confirmed_high_water": state.confirmed_high_water.load(Ordering::Acquire),
        });
        reply(request, 200, body.to_string().into_bytes());
        return;
    }
    if request.method() != &Method::Post || request.url() != "/" {
        rpc_error(request, 404, Value::Null, "unknown RPC endpoint");
        return;
    }
    if !header(&request, "Content-Type")
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json"))
    {
        rpc_error(request, 415, Value::Null, "application/json required");
        return;
    }
    if !request
        .body_length()
        .is_some_and(|length| length <= MAX_REQUEST_BYTES)
    {
        rpc_error(
            request,
            413,
            Value::Null,
            "RPC request too large or length missing",
        );
        return;
    }
    let mut body = Vec::new();
    if request
        .as_reader()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .is_err()
        || body.len() > MAX_REQUEST_BYTES
    {
        rpc_error(request, 413, Value::Null, "RPC request body invalid");
        return;
    }
    let Ok(parsed) = serde_json::from_slice::<Value>(&body) else {
        rpc_error(request, 400, Value::Null, "invalid JSON-RPC request");
        return;
    };
    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
    if !parsed.is_object() || parsed["jsonrpc"] != "2.0" || !parsed["method"].is_string() {
        rpc_error(request, 400, id, "single JSON-RPC 2.0 request required");
        return;
    }
    match forward(&state, &parsed, &body) {
        Ok((status, bytes)) => reply(request, status, bytes),
        Err(error) => {
            eprintln!("RPC failover: {error}");
            rpc_error(request, 503, id, "all configured RPC providers unavailable");
        }
    }
}

fn validate_provider_url(raw: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(raw).map_err(|_| "invalid RPC URL")?;
    let host = url.host_str().ok_or("RPC URL has no host")?;
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err("remote RPC providers must use HTTPS".into());
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 1 {
        return Err("usage: gf-rpc-failover PRIVATE_CONFIG_JSON".into());
    }
    let config = read_private_config(Path::new(&args[0]))?;
    let listen = config.listen.clone();
    if !listen.starts_with("127.0.0.1:") && !listen.starts_with("[::1]:") {
        return Err("RPC failover must listen on loopback only".into());
    }
    if config.primary_rpc == config.secondary_rpc {
        return Err("primary and secondary RPC URLs must differ".into());
    }
    validate_provider_url(&config.primary_rpc)?;
    validate_provider_url(&config.secondary_rpc)?;
    if !(100..=MAX_HOT_ATTEMPT_MS).contains(&config.timeout_ms) {
        return Err("RPC timeout_ms must be 100..=900 to fit the worker RPC deadline".into());
    }
    let read_client = Client::builder()
        .timeout(Duration::from_millis(config.timeout_ms))
        .connect_timeout(Duration::from_secs(1))
        .redirect(Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(16)
        .build()
        .map_err(|e| e.to_string())?;
    let send_client = Client::builder()
        .timeout(Duration::from_millis(config.timeout_ms))
        .connect_timeout(Duration::from_secs(1))
        .redirect(Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(16)
        .build()
        .map_err(|e| e.to_string())?;
    let probe_client = Client::builder()
        .timeout(Duration::from_secs(3))
        .connect_timeout(Duration::from_secs(1))
        .redirect(Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(16)
        .build()
        .map_err(|e| e.to_string())?;
    let state = Arc::new(State {
        read_client,
        send_client,
        probe_client,
        providers: [config.primary_rpc, config.secondary_rpc],
        genesis: config.expected_genesis,
        listen: config.listen,
        active: AtomicUsize::new(0),
        failovers: AtomicU64::new(0),
        failbacks: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        in_flight: AtomicUsize::new(0),
        confirmed_high_water: AtomicU64::new(0),
        started: Instant::now(),
        primary_quarantine_until_ms: AtomicU64::new(0),
        healthy: [AtomicBool::new(false), AtomicBool::new(false)],
    });
    let primary_ok = probe_provider(&state, 0);
    let secondary_ok = probe_provider(&state, 1);
    if !primary_ok && !secondary_ok {
        return Err("neither RPC provider matches the expected genesis".into());
    }
    state.healthy[0].store(primary_ok, Ordering::Release);
    state.healthy[1].store(secondary_ok, Ordering::Release);
    if !primary_ok {
        state.active.store(1, Ordering::Release);
    }
    let monitor = Arc::clone(&state);
    thread::Builder::new()
        .name("rpc-provider-health".into())
        .spawn(move || {
            let mut primary_good_streak = 0u8;
            loop {
                thread::sleep(Duration::from_secs(10));
                let (primary, secondary) = thread::scope(|scope| {
                    let first = scope.spawn(|| probe_provider(&monitor, 0));
                    let second = scope.spawn(|| probe_provider(&monitor, 1));
                    (
                        first.join().unwrap_or(false),
                        second.join().unwrap_or(false),
                    )
                });
                monitor.healthy[0].store(primary, Ordering::Release);
                monitor.healthy[1].store(secondary, Ordering::Release);
                primary_good_streak = if primary {
                    primary_good_streak.saturating_add(1)
                } else {
                    0
                };
                let active = monitor.active.load(Ordering::Acquire).min(1);
                let quarantine_expired = (monitor.started.elapsed().as_millis() as u64)
                    >= monitor.primary_quarantine_until_ms.load(Ordering::Acquire);
                let preferred =
                    if active == 1 && primary && primary_good_streak >= 3 && quarantine_expired {
                        Some(0)
                    } else if active == 0 && !primary && secondary {
                        Some(1)
                    } else {
                        None
                    };
                if let Some(preferred) = preferred {
                    if active != preferred {
                        switch_provider(&monitor, active, preferred);
                    }
                }
            }
        })
        .map_err(|e| format!("cannot start RPC health monitor: {e}"))?;
    let server = Server::http(&listen).map_err(|e| e.to_string())?;
    for request in server.incoming_requests() {
        if state.in_flight.fetch_add(1, Ordering::AcqRel) >= MAX_IN_FLIGHT {
            state.in_flight.fetch_sub(1, Ordering::Release);
            rpc_error(
                request,
                503,
                Value::Null,
                "RPC failover request capacity exceeded",
            );
            continue;
        }
        let worker_state = Arc::clone(&state);
        if thread::Builder::new()
            .spawn(move || serve(request, worker_state))
            .is_err()
        {
            state.in_flight.fetch_sub(1, Ordering::Release);
            // The request object is dropped by spawn on failure. Keep the
            // listener alive so the next request can still be served.
            eprintln!("RPC failover: worker thread unavailable");
        }
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn only_transient_http_failures_trigger_provider_switch() {
        assert!(retryable(429, b"{}"));
        assert!(retryable(503, b"{}"));
        assert!(retryable(200, br#"{"error":{"code":-32005}}"#));
        assert!(!retryable(400, b"{}"));
        assert!(!retryable(200, b"{}"));
    }

    #[test]
    fn secret_rpc_urls_require_a_private_regular_config() {
        let root = std::env::temp_dir().join(format!(
            "gf-rpc-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("rpc.json");
        fs::write(&path, br#"{"listen":"127.0.0.1:8898","primary_rpc":"https://provider.invalid/secret","secondary_rpc":"https://backup.invalid/secret","expected_genesis":"hash"}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_config(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_config(&path).is_ok());
        let link = root.join("link.json");
        symlink(&path, &link).unwrap();
        assert!(read_private_config(&link).is_err());
        fs::remove_file(link).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
