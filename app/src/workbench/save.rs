//! Writing documents and elements to disk, atomically.

use super::DocTab;
use asn1_core::convert::{BinaryFormat, encode_as};
use asn1_core::input::InputFormat;
use asn1_core::tree::Tree;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The formats a document or element can be saved in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveFormat {
    Der,
    /// One PEM block with this label.
    Pem(String),
    /// One PEM block per top-level element, with these labels in order. Only for documents whose
    /// top-level elements line up with the labels they were read with.
    PemBlocks(Vec<String>),
    /// Uppercase hex, spaced, 16 bytes per line.
    Hex,
    Base64,
}

impl SaveFormat {
    /// The usual file extension.
    pub fn extension(&self) -> &'static str {
        match self {
            SaveFormat::Der => "der",
            SaveFormat::Pem(_) | SaveFormat::PemBlocks(_) => "pem",
            SaveFormat::Hex => "hex",
            SaveFormat::Base64 => "txt",
        }
    }

    fn input_format(&self) -> InputFormat {
        match self {
            SaveFormat::Der => InputFormat::Der,
            SaveFormat::Pem(_) | SaveFormat::PemBlocks(_) => InputFormat::Pem,
            SaveFormat::Hex => InputFormat::Hex,
            SaveFormat::Base64 => InputFormat::Base64,
        }
    }

    fn labels(&self) -> Vec<String> {
        match self {
            SaveFormat::Pem(label) => vec![label.clone()],
            SaveFormat::PemBlocks(labels) => labels.clone(),
            _ => Vec::new(),
        }
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Wrap at 64 characters, each line ending in a newline.
fn wrap64(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 64 + 1);
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// The file contents for `bytes` in `format`. `tree` splits the bytes into blocks for `PemBlocks`.
pub fn encode_for_save(
    bytes: &[u8],
    tree: Option<&Tree>,
    format: &SaveFormat,
) -> io::Result<Vec<u8>> {
    let text = |f: &BinaryFormat| encode_as(bytes, f).map_err(|e| invalid(e.to_string()));
    Ok(match format {
        SaveFormat::Der => bytes.to_vec(),
        SaveFormat::Pem(label) => text(&BinaryFormat::Pem(label.clone()))?.into_bytes(),
        SaveFormat::Hex => {
            let mut out = text(&BinaryFormat::HexSpaced)?;
            if !out.is_empty() {
                out.push('\n');
            }
            out.into_bytes()
        }
        SaveFormat::Base64 => wrap64(&text(&BinaryFormat::Base64)?).into_bytes(),
        SaveFormat::PemBlocks(labels) => {
            let tree = tree.filter(|t| roots_line_up(t, bytes.len(), labels.len()));
            let Some(tree) = tree else {
                return Err(invalid(
                    "the top-level elements no longer match the PEM blocks",
                ));
            };
            let mut out = String::new();
            for (&root, label) in tree.roots.iter().zip(labels) {
                let node = tree.node(root);
                let block = encode_as(
                    &bytes[node.start..node.end],
                    &BinaryFormat::Pem(label.clone()),
                )
                .map_err(|e| invalid(e.to_string()))?;
                out.push_str(&block);
            }
            out.into_bytes()
        }
    })
}

/// Whether the top-level elements cover the bytes end to end, one per PEM label.
fn roots_line_up(tree: &Tree, len: usize, labels: usize) -> bool {
    let mut at = 0;
    for &root in &tree.roots {
        let node = tree.node(root);
        if node.start != at {
            return false;
        }
        at = node.end;
    }
    tree.roots.len() == labels && at == len && tree.trailing_padding == 0
}

/// The format "Save" writes: the format the document was read in. `None` when it can't be kept (PEM whose
/// top-level elements no longer line up one for one with its labels), so Save must ask like Save As.
pub fn original_format(tab: &DocTab) -> Option<SaveFormat> {
    Some(match tab.format {
        InputFormat::Der => SaveFormat::Der,
        InputFormat::Hex => SaveFormat::Hex,
        InputFormat::Base64 => SaveFormat::Base64,
        InputFormat::Pem => match tab.pem_labels.as_slice() {
            [] => SaveFormat::Pem("DATA".into()),
            [label] => {
                if tab.doc.as_ref()?.tree().roots.len() != 1 {
                    return None;
                }
                SaveFormat::Pem(label.clone())
            }
            labels => {
                let doc = tab.doc.as_ref()?;
                if !roots_line_up(doc.tree(), doc.bytes().len(), labels.len()) {
                    return None;
                }
                SaveFormat::PemBlocks(labels.to_vec())
            }
        },
    })
}

/// The label Save As suggests for PEM: the original one, or `DATA`.
pub fn default_pem_label(tab: &DocTab) -> String {
    tab.pem_labels
        .first()
        .cloned()
        .unwrap_or_else(|| "DATA".into())
}

/// Write the tab's document to `path` in `format`. On success the tab is clean and points at the file.
pub fn save_tab(tab: &mut DocTab, path: &Path, format: SaveFormat) -> io::Result<()> {
    let Some(doc) = &tab.doc else {
        return Err(invalid("there is no parsed document to save"));
    };
    let contents = encode_for_save(doc.bytes(), Some(doc.tree()), &format)?;
    let private = tab.holds_private_key();
    write_file_atomic(path, &contents, private)?;
    if let Some(doc) = tab.doc.as_mut() {
        doc.mark_saved();
    }
    tab.dirty_outside_history = false;
    tab.restore_failed = None;
    tab.path = Some(std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()));
    tab.name = file_name(path);
    tab.format = format.input_format();
    tab.pem_labels = format.labels();
    Ok(())
}

/// Write one element's bytes; the tab is not changed.
pub fn save_element(
    bytes: &[u8],
    path: &Path,
    format: &SaveFormat,
    private: bool,
) -> io::Result<()> {
    let contents = encode_for_save(bytes, None, format)?;
    write_file_atomic(path, &contents, private)
}

pub fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Where the bytes really go: a symlink's target, so the link itself survives the rename.
fn resolve_target(path: &Path) -> PathBuf {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    }
}

/// A new, empty temp file next to `target`. Owner-only on Unix until the final permissions are set.
fn create_temp(target: &Path, restrictive: bool) -> io::Result<(PathBuf, fs::File)> {
    let dir = target
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stem = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    for attempt in 0..32u32 {
        let tmp = dir.join(format!(
            ".{stem}.{}.{nanos}.{attempt}.tmp",
            std::process::id()
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if restrictive {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = restrictive;
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "couldn't create a temporary file",
    ))
}

/// Write `contents` to `path` through a temp file in the same directory, flushed to disk, then renamed over
/// the target, so the target is never left half-written. When `private` (the contents can hold a private
/// key) the file is owner-only on Unix, even when it replaces a file others could read: the temp file is
/// created 0600 and keeps that, so the key is never readable by others, not even for a moment. Otherwise an
/// existing file keeps its permissions and a new file gets the default ones.
pub fn write_file_atomic(path: &Path, contents: &[u8], private: bool) -> io::Result<()> {
    let target = resolve_target(path);
    let existing = fs::metadata(&target)
        .ok()
        .filter(|m| m.is_file() && !private)
        .map(|m| m.permissions());
    let (tmp, mut file) = create_temp(&target, private || existing.is_some())?;
    let result = (|| {
        file.write_all(contents)?;
        if let Some(permissions) = existing {
            file.set_permissions(permissions)?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &target)?;
        #[cfg(unix)]
        if let Some(dir) = target.parent().filter(|d| !d.as_os_str().is_empty()) {
            // Make the rename itself durable; not all file systems allow this, so it is best effort.
            let _ = fs::File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workbench::DocTab;

    const GOOD: [u8; 5] = [0x30, 3, 2, 1, 1];

    fn tab(bytes: &[u8]) -> DocTab {
        DocTab::from_bytes(
            "x",
            bytes.to_vec(),
            None,
            &asn1_core::schema::SchemaSet::bundled(),
        )
    }

    #[test]
    fn save_pem_keeps_label() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.pem");
        let mut tab = DocTab::from_bytes(
            "x",
            vec![0x30, 3, 2, 1, 1],
            None,
            &asn1_core::schema::SchemaSet::bundled(),
        );
        save_tab(&mut tab, &p, SaveFormat::Pem("CERTIFICATE".into())).unwrap();
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n"
        );
        assert!(!tab.doc.as_ref().unwrap().is_dirty());
    }

    #[test]
    fn save_der_hex_and_base64_are_byte_exact() {
        let d = tempfile::tempdir().unwrap();
        let cases: [(SaveFormat, &[u8]); 3] = [
            (SaveFormat::Der, &GOOD),
            (SaveFormat::Hex, b"30 03 02 01 01\n"),
            (SaveFormat::Base64, b"MAMCAQE=\n"),
        ];
        for (format, want) in cases {
            let p = d.path().join(format!("x.{}", format.extension()));
            let mut t = tab(&GOOD);
            save_tab(&mut t, &p, format.clone()).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), want, "{format:?}");
            // What was written reads back as the same document.
            let back = tab(&std::fs::read(&p).unwrap());
            assert_eq!(back.doc.unwrap().bytes(), &GOOD);
            assert_eq!(back.format, t.format);
        }
    }

    #[test]
    fn hex_wraps_at_sixteen_bytes() {
        let bytes: Vec<u8> = (0..20).collect();
        let text =
            String::from_utf8(encode_for_save(&bytes, None, &SaveFormat::Hex).unwrap()).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.starts_with("00 01 02") && text.ends_with("13\n"));
    }

    #[test]
    fn save_updates_the_tab() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("out.pem");
        let mut t = tab(&GOOD);
        t.dirty_outside_history = true;
        save_tab(&mut t, &p, SaveFormat::Pem("THING".into())).unwrap();
        assert!(!t.is_dirty());
        assert_eq!(t.name, "out.pem");
        assert_eq!(t.path.as_deref(), Some(p.as_path()));
        assert_eq!(t.format, InputFormat::Pem);
        assert_eq!(t.pem_labels, vec!["THING".to_owned()]);
        assert_eq!(original_format(&t), Some(SaveFormat::Pem("THING".into())));
    }

    #[test]
    fn multi_block_pem_saves_as_blocks_while_roots_line_up() {
        let pem = "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n-----BEGIN B-----\nMAMCAQI=\n-----END B-----\n";
        let mut t = tab(pem.as_bytes());
        let format = original_format(&t).unwrap();
        assert_eq!(format, SaveFormat::PemBlocks(vec!["A".into(), "B".into()]));
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("two.pem");
        save_tab(&mut t, &p, format).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), pem);
        // Three roots for two labels: Save has to ask.
        let doc = t.doc.as_mut().unwrap();
        doc.insert(asn1_core::document::InsertPos::After(0), vec![0x05, 0x00])
            .unwrap();
        assert_eq!(original_format(&t), None);
    }

    #[test]
    fn failed_save_leaves_the_tab_dirty() {
        let d = tempfile::tempdir().unwrap();
        let mut t = tab(&GOOD);
        t.dirty_outside_history = true;
        let missing = d.path().join("no/such/dir/x.der");
        assert!(save_tab(&mut t, &missing, SaveFormat::Der).is_err());
        assert!(t.is_dirty());
        assert!(t.path.is_none());
    }

    #[test]
    fn overwrite_replaces_contents_and_leaves_no_temp_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.der");
        std::fs::write(&p, b"old contents that are longer").unwrap();
        write_file_atomic(&p, &GOOD, false).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), GOOD);
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn existing_file_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.der");
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_file_atomic(&p, &GOOD, false).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_contents_over_a_readable_file_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("key.pem");
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_file_atomic(&p, &GOOD, true).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&p).unwrap(), GOOD);
    }

    #[cfg(unix)]
    #[test]
    fn new_private_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("key.der");
        write_file_atomic(&p, &GOOD, true).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let p = d.path().join("public.der");
        write_file_atomic(&p, &GOOD, false).unwrap();
        assert_ne!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o077,
            0,
            "default permissions"
        );
    }

    #[cfg(unix)]
    #[test]
    fn saving_through_a_symlink_keeps_the_link() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real.der");
        std::fs::write(&real, b"x").unwrap();
        let link = d.path().join("link.der");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_file_atomic(&link, &GOOD, false).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&real).unwrap(), GOOD);
    }
}
