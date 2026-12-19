#[test]
fn workspace_has_no_c_crypto_dependencies() {
    let out = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--workspace",
            "--prefix",
            "none",
            "-e",
            "normal,build,dev",
            // Every platform's dependencies, not only the host's.
            "--target",
            "all",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("cargo tree runs");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8_lossy(&out.stdout);
    assert!(!tree.trim().is_empty(), "cargo tree produced no output");
    // Windows and Linux dependencies must be in the tree, whatever the host is.
    for other_platform in ["windows-sys ", "x11rb "] {
        assert!(
            tree.lines().any(|l| l.starts_with(other_platform)),
            "cargo tree did not list {other_platform}for other platforms"
        );
    }
    for banned in [
        "openssl-sys ",
        "openssl ",
        "ring ",
        "aws-lc-sys ",
        "aws-lc-rs ",
        "native-tls ",
        // No TLS stack: M2 fetches over plain http only.
        "rustls ",
        "rustls-webpki ",
        "webpki-roots ",
    ] {
        assert!(
            !tree.lines().any(|l| l.starts_with(banned)),
            "banned dependency: {banned}"
        );
    }
    for required in ["pki-core ", "ureq ", "rustls-native-certs "] {
        assert!(
            tree.lines().any(|l| l.starts_with(required)),
            "{required}missing from the tree"
        );
    }
}
