use solana_sdk::signature::Keypair;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

/// Read a policy or signing key from an owned, private regular file. Opening
/// with O_NOFOLLOW avoids a last-component symlink swap between checks.
pub(crate) fn read_private(path: &str) -> Result<String, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot open private file: {error}"))?;
    let meta = file
        .metadata()
        .map_err(|error| format!("cannot inspect private file: {error}"))?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(
            "private file must be a regular file owned by this user with mode 0600 or stricter"
                .into(),
        );
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|error| format!("cannot read private file: {error}"))?;
    Ok(raw)
}

pub(crate) fn read_keypair(path: &str) -> Result<Keypair, String> {
    let raw = read_private(path)?;
    let bytes: Vec<u8> = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid private keypair JSON: {error}"))?;
    Keypair::from_bytes(&bytes).map_err(|error| format!("invalid private keypair: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn rejects_world_readable_and_symlinked_private_files() {
        let temp = std::env::temp_dir().join(format!(
            "guardian-private-file-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&temp).unwrap();
        let path = temp.join("policy.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private(path.to_str().unwrap()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private(path.to_str().unwrap()).unwrap(), "{}");
        let link = temp.join("policy-link.json");
        symlink(&path, &link).unwrap();
        assert!(read_private(link.to_str().unwrap()).is_err());
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(temp).unwrap();
    }
}
