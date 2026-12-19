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
    for banned in [
        "openssl-sys ",
        "openssl ",
        "ring ",
        "aws-lc-sys ",
        "aws-lc-rs ",
        "native-tls ",
    ] {
        assert!(
            !tree.lines().any(|l| l.starts_with(banned)),
            "banned dependency: {banned}"
        );
    }
}
