//! On-disk state with the `Durable | Unsure` contract: a write is `Durable` only after the temp file
//! is fsynced, renamed over the target and the directory is fsynced. If the rename succeeded but the directory fsync
//! did not, the caller gets `Unsure` and decides (persist-before-effect paths fail closed).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// File content and directory entry are on stable storage.
    Durable,
    /// The rename happened but the directory fsync failed: the new content may or may not survive a crash.
    Unsure,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

/// The state directory (`~/.pipe` by default). Created 0700 on first use.
#[derive(Debug, Clone)]
pub(crate) struct StateDir {
    root: PathBuf,
}

impl StateDir {
    pub(crate) fn open(root: PathBuf) -> Result<Self, StoreError> {
        if !root.exists() {
            fs::create_dir_all(&root)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(StateDir { root })
    }

    /// `$RADAIO_STATE_DIR`, else the platform data directory for the product, else the pre-rename `~/.pipe` when
    /// that already exists (so an upgrade keeps its identity), else the platform data directory anyway.
    pub(crate) fn default_root() -> PathBuf {
        use radaio_core::brand::{LEGACY_STATE_DIR_NAME, STATE_DIR_ENV, STATE_DIR_NAME};
        if let Ok(p) = std::env::var(STATE_DIR_ENV).or_else(|_| std::env::var("PIPE_STATE_DIR")) {
            return PathBuf::from(p);
        }
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let modern = dirs::data_dir()
            .unwrap_or_else(|| home.clone())
            .join(STATE_DIR_NAME);
        let legacy = home.join(LEGACY_STATE_DIR_NAME);
        if !modern.exists() && legacy.join("identity.key").exists() {
            return legacy;
        }
        modern
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Read a file, `None` if it does not exist.
    pub(crate) fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match fs::read(self.path(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic, private (0600) replace of `name` with `bytes`.
    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> Result<Outcome, StoreError> {
        let target = self.path(name);
        let tmp = self.path(&format!(".{name}.tmp"));
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &target)?;
        // Directory fsync: the step whose failure is the third state.
        match File::open(&self.root).and_then(|d| d.sync_all()) {
            Ok(()) => Ok(Outcome::Durable),
            Err(_) => Ok(Outcome::Unsure),
        }
    }

    /// Append `bytes` to `name` (created private, 0600, if absent) and flush the data. For logs that grow one row
    /// per event (`replay.json`): rewriting the whole file per event is what review 0.2.0 N7 measured at 32 MB/s.
    pub(crate) fn append(&self, name: &str, bytes: &[u8]) -> Result<Outcome, StoreError> {
        let mut opts = OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(self.path(name))?;
        f.write_all(bytes)?;
        match f.sync_data() {
            Ok(()) => Ok(Outcome::Durable),
            Err(_) => Ok(Outcome::Unsure),
        }
    }

    #[allow(dead_code)] // used by `sc reset` (M4)
    pub(crate) fn remove(&self, name: &str) -> Result<(), StoreError> {
        match fs::remove_file(self.path(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_is_atomic_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let sd = StateDir::open(dir.path().join("state")).unwrap();
        assert_eq!(sd.read("a").unwrap(), None);
        assert_eq!(sd.write("a", b"one").unwrap(), Outcome::Durable);
        assert_eq!(sd.read("a").unwrap().unwrap(), b"one");
        assert_eq!(sd.write("a", b"two").unwrap(), Outcome::Durable);
        assert_eq!(sd.read("a").unwrap().unwrap(), b"two");
        assert!(!sd.path(".a.tmp").exists(), "temp file is gone");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(sd.path("a")).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(sd.root()).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        sd.remove("a").unwrap();
        assert_eq!(sd.read("a").unwrap(), None);
    }

    #[test]
    fn write_fails_cleanly_when_tmp_path_is_a_directory() {
        // persistence probe from the prototype review: `.name.tmp` exists as a directory → the write must error, not report success.
        let dir = tempfile::tempdir().unwrap();
        let sd = StateDir::open(dir.path().join("state")).unwrap();
        fs::create_dir(sd.path(".b.tmp")).unwrap();
        assert!(sd.write("b", b"x").is_err());
        assert_eq!(sd.read("b").unwrap(), None);
    }
}
