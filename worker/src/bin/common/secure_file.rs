use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::SystemTime,
};

fn private_temp(destination: &Path) -> Result<std::path::PathBuf, String> {
    let name = destination
        .file_name()
        .ok_or("transaction path has no file name")?
        .to_string_lossy();
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    Ok(destination.with_file_name(format!(".{name}.{}.{}.tmp", std::process::id(), nonce)))
}

pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

pub fn replace_existing(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err("transaction destination must be a regular file".into());
    }
    let temp = private_temp(path)?;
    let result = (|| {
        write_new(&temp, bytes)?;
        // Reject a swapped symlink before rename. The caller must also keep
        // the parent directory private; rename is atomic, not an ACL check.
        let latest = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        if !latest.file_type().is_file() || latest.ino() != metadata.ino() {
            return Err("transaction destination changed while writing".into());
        }
        fs::rename(&temp, path).map_err(|error| error.to_string())?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("transaction replaced, but directory sync failed: {error}; verify state before retrying"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn transaction_files_are_private_and_never_follow_symlinks() {
        let directory = std::env::temp_dir().join(format!(
            "gf-secure-file-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let file = directory.join("tx.json");
        write_new(&file, b"first").unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_new(&file, b"overwrite").is_err());
        replace_existing(&file, b"second").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"second");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = directory.join("link.json");
        symlink(&file, &link).unwrap();
        assert!(write_new(&link, b"bad").is_err());
        assert!(replace_existing(&link, b"bad").is_err());
        assert_eq!(fs::read(&file).unwrap(), b"second");
        fs::remove_file(link).unwrap();
        fs::remove_file(file).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
