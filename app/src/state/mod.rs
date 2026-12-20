//! Persisted state: settings, recent files, workspaces and the session.

pub mod session;
pub mod settings;

pub use session::{SessionTab, StoredFormat, load_session, save_session};
pub use settings::{Settings, TrustPref, ValidatePrefs, ViewToggles, WorkspacePrefs};

use std::path::Path;

/// Write `contents` to `dir/name` through a temp file in the same directory and a rename,
/// creating the directory if it is missing.
pub(crate) fn write_atomic(dir: &Path, name: &str, contents: &[u8]) -> std::io::Result<()> {
    create_dir(dir)?;
    let tmp = dir.join(format!("{name}.tmp"));
    let result = write_synced(&tmp, contents).and_then(|()| std::fs::rename(&tmp, dir.join(name)));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn to_io(e: serde_json::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

/// Owner-only (0o700) on Unix.
fn create_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Create the file (owner-only, 0o600 on Unix), write, and flush it to disk.
fn write_synced(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}
