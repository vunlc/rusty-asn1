#[test]
fn workspace_has_no_c_crypto_dependencies() {
    let out = std::process::Command::new(env!("CARGO"))
        .args(["tree", "--workspace", "--prefix", "none", "-e", "normal,build"])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output().expect("cargo tree runs");
    let tree = String::from_utf8_lossy(&out.stdout);
    for banned in ["openssl-sys ", "openssl ", "ring ", "aws-lc-sys ", "aws-lc-rs ", "native-tls "] {
        assert!(!tree.lines().any(|l| l.starts_with(banned)), "banned dependency: {banned}");
    }
}
