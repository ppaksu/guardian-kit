use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Coordinate Ack submission with CLI policy writers. The lock is held until
/// sendTransaction returns; a writer that wins first makes the Ack re-read
/// the new bytes, while an Ack that wins first is ordered before the revoke.
/// External writers must use the same lock for this ordering to hold.
pub(crate) fn try_lock_policy(path: &Path) -> Result<File, String> {
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("cannot resolve policy {} for locking: {e}", path.display()))?;
    let mut name = canonical.into_os_string();
    name.push(".gf-lock");
    let lock_path = std::path::PathBuf::from(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("cannot open policy lock {}: {e}", lock_path.display()))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "policy update in progress: {}",
            lock_path.display()
        ));
    }
    Ok(file)
}

/// Used by an explicit operator revoke: wait briefly for an Ack already in
/// flight instead of making the emergency command fail on a transient lock.
#[allow(dead_code)] // This module is compiled into both the worker and CLI binaries.
pub(crate) fn lock_policy_with_wait(path: &Path, timeout: Duration) -> Result<File, String> {
    let started = Instant::now();
    loop {
        match try_lock_policy(path) {
            Ok(lock) => return Ok(lock),
            Err(error) if error.starts_with("policy update in progress:") => {
                if started.elapsed() >= timeout {
                    return Err(format!("{error}; timed out waiting for policy lock"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_survives_atomic_policy_rename() {
        let root = std::env::temp_dir().join(format!(
            "guardian-policy-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("policy.json");
        fs::write(&path, "old").unwrap();
        let held = try_lock_policy(&path).unwrap();
        let replacement = root.join("replacement.json");
        fs::write(&replacement, "new").unwrap();
        fs::rename(replacement, &path).unwrap();
        assert!(try_lock_policy(&path).is_err());
        drop(held);
        // A concurrently forked CLI test may briefly inherit this descriptor
        // before exec closes it. The lock must become available promptly, but
        // need not do so in the exact same scheduler tick as drop(held).
        let reopened = lock_policy_with_wait(&path, Duration::from_secs(1));
        assert!(reopened.is_ok(), "{reopened:?}");
        drop(reopened);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn waiting_revoke_enters_after_in_flight_ack() {
        let root = std::env::temp_dir().join(format!(
            "guardian-policy-wait-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("policy.json");
        fs::write(&path, "old").unwrap();
        let held = try_lock_policy(&path).unwrap();
        let child_path = path.clone();
        let waiter = std::thread::spawn(move || {
            lock_policy_with_wait(&child_path, Duration::from_secs(1)).is_ok()
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(!waiter.is_finished());
        drop(held);
        assert!(waiter.join().unwrap());
        fs::remove_dir_all(&root).unwrap();
    }
}
