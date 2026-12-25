//! Secure storage for the few secrets the desktop app keeps: the local lock
//! PIN's hash and, later, tunnel keys.
//!
//! [`FileStore`] is the backend every platform has: a directory only the user
//! can enter (`0700`) and files only the user can read (`0600`), written
//! atomically so a crash cannot leave half a secret. It never encrypts by
//! itself, because writing our own crypto would be the one thing this project
//! refuses to do; on a full-disk-encrypted home directory the OS protects the
//! bytes, and on shared machines the file mode protects them from other users.
//!
//! A native keychain (macOS Keychain, Windows Credential Manager, Secret
//! Service on Linux) is the intended upgrade and is tracked in
//! `docs/adr/0007-secure-storage.md`; it needs the vetted `keyring` crate and
//! a per-platform build, which this environment does not have.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::VpnError;

/// A named secret store. Keys are short identifiers (`lock-pin`), not paths.
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, VpnError>;
    fn set(&mut self, key: &str, value: &[u8]) -> Result<(), VpnError>;
    fn remove(&mut self, key: &str) -> Result<(), VpnError>;
    /// Where the secrets live, for the Diagnostics screen. Never the values.
    fn describe(&self) -> String;
}

/// A secret stored as a file under a private directory.
pub struct FileStore {
    root: PathBuf,
}

impl FileStore {
    /// Open (creating if needed) `root`, hardening it to `0700`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, VpnError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|e| VpnError::Storage(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .map_err(|e| VpnError::Storage(e.to_string()))?;
        }
        Ok(Self { root })
    }

    /// The default place: `$XDG_DATA_HOME/zeronet/secrets`, or the platform's
    /// equivalent under the user's data directory.
    pub fn open_default() -> Result<Self, VpnError> {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_default();
                home.join(".local").join("share")
            });
        Self::open(base.join("zeronet").join("secrets"))
    }

    fn path(&self, key: &str) -> Result<PathBuf, VpnError> {
        // A key is an identifier, never a path: this is the traversal guard.
        let valid = !key.is_empty()
            && key.len() <= 64
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid {
            return Err(VpnError::Storage(format!("not a secret key: {key:?}")));
        }
        Ok(self.root.join(key))
    }
}

impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore")
            .field("root", &self.root)
            .finish()
    }
}

impl SecretStore for FileStore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, VpnError> {
        match fs::read(self.path(key)?) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(VpnError::Storage(error.to_string())),
        }
    }

    fn set(&mut self, key: &str, value: &[u8]) -> Result<(), VpnError> {
        let path = self.path(key)?;
        let tmp = path.with_extension("tmp");
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| VpnError::Storage(e.to_string()))?;
        file.write_all(value)
            .map_err(|e| VpnError::Storage(e.to_string()))?;
        file.sync_all()
            .map_err(|e| VpnError::Storage(e.to_string()))?;
        fs::rename(&tmp, &path).map_err(|e| VpnError::Storage(e.to_string()))?;
        Ok(())
    }

    fn remove(&mut self, key: &str) -> Result<(), VpnError> {
        match fs::remove_file(self.path(key)?) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(VpnError::Storage(error.to_string())),
        }
    }

    fn describe(&self) -> String {
        format!("private files (0600) in {}", self.root.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> FileStore {
        let dir = std::env::temp_dir().join(format!(
            "zero-vpn-store-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        FileStore::open(&dir).unwrap()
    }

    #[test]
    fn round_trip_set_get_remove() {
        let mut store = temp();
        assert_eq!(store.get("lock-pin").unwrap(), None);
        store.set("lock-pin", b"hash-bytes").unwrap();
        assert_eq!(store.get("lock-pin").unwrap(), Some(b"hash-bytes".to_vec()));
        store.set("lock-pin", b"new").unwrap();
        assert_eq!(store.get("lock-pin").unwrap(), Some(b"new".to_vec()));
        store.remove("lock-pin").unwrap();
        assert_eq!(store.get("lock-pin").unwrap(), None);
        store.remove("lock-pin").unwrap();
    }

    #[test]
    fn keys_cannot_escape_the_directory() {
        let mut store = temp();
        for bad in ["../x", "a/b", "", "with space", &"x".repeat(65)] {
            assert!(store.set(bad, b"v").is_err(), "{bad:?} must be refused");
            assert!(store.get(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[cfg(unix)]
    #[test]
    fn files_are_0600_and_the_directory_0700() {
        use std::os::unix::fs::PermissionsExt;
        let mut store = temp();
        store.set("lock-pin", b"secret").unwrap();
        let dir_mode = fs::metadata(store.root.clone())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(store.root.join("lock-pin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    #[test]
    fn no_temporary_file_is_left_behind() {
        let mut store = temp();
        store.set("lock-pin", b"x").unwrap();
        let leftovers: Vec<_> = fs::read_dir(&store.root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn describe_names_the_location_but_no_secret() {
        let mut store = temp();
        store.set("lock-pin", b"super-secret").unwrap();
        let text = store.describe();
        assert!(text.contains("0600"));
        assert!(!text.contains("super-secret"));
    }
}
