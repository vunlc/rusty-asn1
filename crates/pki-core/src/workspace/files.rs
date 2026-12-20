//! Writing and deleting workspace files. New files never replace existing
//! ones; `workspace.json` is replaced atomically.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use super::meta::{META_FILE, Meta, MetaStamp};
use super::{SUBFOLDERS, WorkspaceError};

const MAX_SLUG: usize = 64;
/// `name-2` … `name-10000`, then the name counts as taken.
const MAX_SUFFIX: u32 = 10_000;

/// A file name stem from a user's name: lowercase ASCII letters and digits
/// and `.`, `_`, `-` are kept, each run of anything else becomes `-`, and
/// leading or trailing `-` and `.` are trimmed (a leading dot would hide the
/// file from the scan). At most 64 characters; nothing left gives `item`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for c in name.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
            out.push(c);
            in_run = false;
        } else if !in_run {
            out.push('-');
            in_run = true;
        }
    }
    let edge = |c: char| c == '-' || c == '.';
    let trimmed = out.trim_matches(edge);
    // Only ASCII is left, so bytes are characters.
    let short = trimmed[..trimmed.len().min(MAX_SLUG)].trim_matches(edge);
    if short.is_empty() {
        return "item".to_string();
    }
    // Windows opens a device for these names, whatever the extension.
    let (base, rest) = short.split_at(short.find('.').unwrap_or(short.len()));
    if is_device_name(base) {
        format!("{base}-item{rest}")
    } else {
        short.to_string()
    }
}

/// CON, PRN, AUX, NUL, COM0–COM9 and LPT0–LPT9, in lowercase.
fn is_device_name(base: &str) -> bool {
    match base.as_bytes() {
        b"con" | b"prn" | b"aux" | b"nul" => true,
        [b'c', b'o', b'm', d] | [b'l', b'p', b't', d] => d.is_ascii_digit(),
        _ => false,
    }
}

/// Writes `contents` to a new file `sub/{slug(name)}{ext}`, or `-2`, `-3`, …
/// when that name is taken, and returns its path relative to `root`. An
/// existing file is never opened for writing. `private` files are 0600 on
/// Unix; `keys/` is created 0700.
pub fn write_new(
    root: &Path,
    sub: &str,
    name: &str,
    ext: &str,
    contents: &[u8],
    private: bool,
) -> Result<PathBuf, WorkspaceError> {
    if !SUBFOLDERS.contains(&sub) {
        return Err(WorkspaceError::Refused(format!(
            "{sub} isn't a workspace folder."
        )));
    }
    if ext.contains(['/', '\\']) {
        return Err(WorkspaceError::Refused(format!(
            "{ext} isn't a file extension."
        )));
    }
    create_folder(root, sub)?;
    let stem = slug(name);
    for n in 1..=MAX_SUFFIX {
        let file_name = if n == 1 {
            format!("{stem}{ext}")
        } else {
            format!("{stem}-{n}{ext}")
        };
        let rel = Path::new(sub).join(&file_name);
        let path = root.join(&rel);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(not_written(&rel, &e)),
        };
        // Whatever was opened isn't ours to remove unless it is a new file.
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(WorkspaceError::Refused(format!(
                "{} isn't a file, so nothing was written.",
                rel.display()
            )));
        }
        if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(not_written(&rel, &e));
        }
        return Ok(rel);
    }
    Err(WorkspaceError::Refused(format!(
        "{sub}/ already has {MAX_SUFFIX} files named after {stem}. Choose another name."
    )))
}

fn not_written(rel: &Path, e: &io::Error) -> WorkspaceError {
    WorkspaceError::Io(format!("{} couldn't be written: {e}.", rel.display()))
}

/// Deletes `rel`, a file directly inside one of the workspace folders.
pub fn delete_file(root: &Path, rel: &Path) -> Result<(), WorkspaceError> {
    let parts: Vec<Component> = rel.components().collect();
    let inside = matches!(
        parts.as_slice(),
        [Component::Normal(sub), Component::Normal(_)]
            if SUBFOLDERS.iter().any(|s| *sub == *s)
    );
    if !inside {
        return Err(WorkspaceError::Refused(format!(
            "{} isn't a file in a workspace folder.",
            crate::escape_text(&rel.to_string_lossy())
        )));
    }
    fs::remove_file(root.join(rel)).map_err(|e| {
        WorkspaceError::Io(format!(
            "{} couldn't be deleted: {e}.",
            crate::escape_text(&rel.to_string_lossy())
        ))
    })
}

/// Replaces `workspace.json`: a new temporary file, written and synced, is
/// renamed over it. Returns the version written.
pub(super) fn save_meta(root: &Path, meta: &Meta) -> Result<MetaStamp, WorkspaceError> {
    let not_saved = |e: &dyn std::fmt::Display| {
        WorkspaceError::Io(format!("{META_FILE} couldn't be saved: {e}."))
    };
    let mut json = serde_json::to_vec_pretty(meta).map_err(|e| not_saved(&e))?;
    json.push(b'\n');
    let mut attempt = 0;
    let (tmp, mut file) = loop {
        let tmp = root.join(format!(".{META_FILE}.{}-{attempt}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => attempt += 1,
            Err(e) => return Err(not_saved(&e)),
        }
    };
    let written = file
        .write_all(&json)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp, root.join(META_FILE))
        });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(not_saved(&e));
    }
    // Make the rename itself durable.
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(root) {
        let _ = dir.sync_all();
    }
    Ok(MetaStamp::of(&json))
}

/// Creates `root/sub` if it is missing (0700 for `keys/` on Unix).
pub(super) fn create_folder(root: &Path, sub: &str) -> Result<(), WorkspaceError> {
    let dir = root.join(sub);
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    if sub == "keys" {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(WorkspaceError::Io(format!(
            "The folder {sub}/ couldn't be created: {e}."
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::Workspace;
    use std::fs;

    /// File names in messages are escaped exactly once.
    #[test]
    fn messages_escape_file_names_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        Workspace::open(root).unwrap();
        let outside = delete_file(root, Path::new("x\\\u{202e}y"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            outside,
            r"x\\\E2\80\AEy isn't a file in a workspace folder."
        );
        let missing = delete_file(root, Path::new("certs/x\\\u{202e}y"))
            .unwrap_err()
            .to_string();
        assert!(
            missing.starts_with(r"certs/x\\\E2\80\AEy couldn't be deleted: "),
            "{missing}"
        );
    }

    #[test]
    fn new_files_never_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        Workspace::open(root).unwrap();
        fs::write(root.join("keys/api.pem"), b"original").unwrap();
        let rel = write_new(root, "keys", "api", ".pem", b"x", true).unwrap();
        assert_eq!(rel, Path::new("keys/api-2.pem"));
        assert_eq!(fs::read(root.join("keys/api.pem")).unwrap(), b"original");
        assert_eq!(fs::read(root.join(&rel)).unwrap(), b"x");
        let rel = write_new(root, "keys", "API", ".pem", b"y", true).unwrap();
        assert_eq!(rel, Path::new("keys/api-3.pem"));
        assert_eq!(fs::read(root.join("keys/api-2.pem")).unwrap(), b"x");
        assert!(matches!(
            write_new(root, "../elsewhere", "api", ".pem", b"x", false),
            Err(WorkspaceError::Refused(_))
        ));
        assert!(matches!(
            write_new(root, "certs", "api", "/../x.pem", b"x", false),
            Err(WorkspaceError::Refused(_))
        ));
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("Api Example/Prod*"), "api-example-prod");
        assert_eq!(slug("root_ca.v2"), "root_ca.v2");
        assert_eq!(slug(""), "item");
        assert_eq!(slug("…"), "item");
        assert_eq!(slug("../.."), "item");
        assert_eq!(slug(".hidden"), "hidden");
        assert_eq!(slug("Ünïcode name"), "n-code-name");
        assert_eq!(slug(&"a".repeat(100)).len(), 64);
        assert_eq!(slug(&format!("{}-b", "a".repeat(63))), "a".repeat(63));
        // Windows device names, with or without an extension.
        assert_eq!(slug("CON"), "con-item");
        assert_eq!(slug("nul.txt"), "nul-item.txt");
        assert_eq!(slug("Com1"), "com1-item");
        assert_eq!(slug("lpt9.tar.gz"), "lpt9-item.tar.gz");
        assert_eq!(slug("aux"), "aux-item");
        assert_eq!(slug("prn"), "prn-item");
        assert_eq!(slug("console"), "console");
        assert_eq!(slug("com10"), "com10");
        assert_eq!(slug("aux-1"), "aux-1");
    }

    #[test]
    fn delete_stays_inside_the_folders() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        Workspace::open(root).unwrap();
        let rel = write_new(root, "certs", "x", ".pem", b"x", false).unwrap();
        delete_file(root, &rel).unwrap();
        assert!(!root.join(&rel).exists());
        for bad in [
            "workspace.json",
            "certs/../workspace.json",
            "/etc/hosts",
            "certs",
        ] {
            assert!(
                matches!(
                    delete_file(root, Path::new(bad)),
                    Err(WorkspaceError::Refused(_))
                ),
                "{bad}"
            );
        }
        assert!(root.join("workspace.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_owner_only() {
        use crate::privkey::{KeyAlgorithm, PrivateKey};
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (mut ws, _) = Workspace::open(root).unwrap();
        assert_eq!(mode(&root.join("keys")), 0o700);
        let pem = PrivateKey::generate(KeyAlgorithm::P256)
            .unwrap()
            .storage_pem()
            .unwrap();
        let rel = write_new(root, "keys", "own", ".pem", pem.as_bytes(), true).unwrap();
        assert_eq!(mode(&root.join(&rel)), 0o600);
        let shared = PrivateKey::generate(KeyAlgorithm::P256)
            .unwrap()
            .storage_pem()
            .unwrap();
        let path = root.join("keys/shared.pem");
        fs::write(&path, shared.as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        // Any group or other bit counts, not only read.
        let group = PrivateKey::generate(KeyAlgorithm::P256)
            .unwrap()
            .storage_pem()
            .unwrap();
        let path = root.join("keys/group.pem");
        fs::write(&path, group.as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).unwrap();
        let notices = ws.rescan();
        let notice = |file: &str| {
            format!(
                "keys/{file} can be read by other users. Rusty ASN.1 keeps key files \
                 owner-only (0600)."
            )
        };
        assert_eq!(notices, vec![notice("group.pem"), notice("shared.pem")]);
        let modes: Vec<_> = ws
            .keys
            .iter()
            .map(|k| (k.file.path.clone(), k.mode))
            .collect();
        assert_eq!(
            modes,
            vec![
                (PathBuf::from("keys/group.pem"), Some(0o620)),
                (PathBuf::from("keys/own.pem"), Some(0o600)),
                (PathBuf::from("keys/shared.pem"), Some(0o644)),
            ]
        );
    }
}
