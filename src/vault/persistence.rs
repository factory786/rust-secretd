use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::store::VaultError;

pub fn read(path: &Path) -> Result<Vec<u8>, VaultError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::NotFound),
        Err(e) => Err(VaultError::Io(e)),
    }
}

/// Atomically replace `path` with `bytes`: write a private temp file, fsync it,
/// rename it into place, then fsync the parent directory.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
    let mut tmp_name = format!(".{file_name}.tmp.{}", std::process::id());
    for byte in crate::crypto::random_bytes::<8>() {
        tmp_name.push_str(&format!("{byte:02x}"));
    }
    let tmp = parent.join(tmp_name);

    let write = (|| -> Result<(), VaultError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }

    fs::rename(&tmp, path)?;
    if let Ok(dir) = OpenOptions::new().read(true).open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}
