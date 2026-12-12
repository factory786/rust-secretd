use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use tokio::net::{UnixListener, UnixStream};

/// Create the socket's parent directory (mode 0700) and remove a stale socket,
/// while refusing to touch anything that is not a socket.
pub fn prepare_socket_path(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket parent is not a directory",
            ));
        }
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket parent is not owned by the current user",
            ));
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to remove a non-socket object at the socket path",
                ));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another secretd server is already listening",
                )),
                Err(_) => {
                    fs::remove_file(path)?;
                    Ok(())
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn bind(path: &Path) -> io::Result<UnixListener> {
    prepare_socket_path(path)?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Verify that the connected peer runs as the same effective user.
pub fn verify_peer(stream: &UnixStream) -> io::Result<()> {
    let cred = stream.peer_cred()?;
    let euid = unsafe { libc::geteuid() };
    if cred.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer uid does not match daemon uid",
        ));
    }
    Ok(())
}

pub fn cleanup(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(path);
        }
    }
}
