//! Persisted state: settings, recent files and the session.

pub mod session;
pub mod settings;

pub use session::{SessionTab, load_session, save_session};
pub use settings::{Settings, ViewToggles};

use std::path::Path;

/// Write `contents` to `dir/name` through a temp file in the same directory and a rename,
/// creating the directory if it is missing.
pub(crate) fn write_atomic(dir: &Path, name: &str, contents: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{name}.tmp"));
    let result = std::fs::write(&tmp, contents).and_then(|()| std::fs::rename(&tmp, dir.join(name)));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn to_io(e: serde_json::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}
