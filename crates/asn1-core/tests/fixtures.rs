use asn1_core::input::decode_input;
use asn1_core::parse::parse;
use std::path::PathBuf;

#[test]
fn asn1viewer_fixtures_match() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tsv = std::fs::read_to_string(manifest.join("tests/fixtures/samples.tsv")).unwrap();
    let mut failures = Vec::new();
    let mut rows = 0;
    for line in tsv
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        rows += 1;
        let c: Vec<&str> = line.split('|').collect();
        let path = if let Some(f) = c[0].strip_prefix("samples/") {
            manifest.join("../../assets/samples").join(f)
        } else {
            manifest.join("tests/fixtures").join(c[0])
        };
        let want: Vec<usize> = c[1..].iter().map(|s| s.parse().unwrap()).collect();
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let got = decode_input(&raw).map_err(|e| e.to_string()).and_then(|d| {
            let t = parse(&d.bytes).map_err(|e| e.message)?;
            let r = t.node(t.roots[0]);
            let mut total = 0;
            let mut stack = vec![t.roots[0]];
            while let Some(id) = stack.pop() {
                total += 1;
                stack.extend(t.node(id).children.iter().copied());
            }
            Ok(vec![
                d.bytes.len(),
                d.bytes[r.start] as usize,
                r.children.len(),
                total,
                r.end,
            ])
        });
        if got.as_ref() != Ok(&want) {
            failures.push(format!("{}: want {want:?}, got {got:?}", c[0]));
        }
    }
    assert_eq!(rows, 22, "expected 22 fixture rows");
    assert!(
        failures.is_empty(),
        "fixture mismatches:\n{}",
        failures.join("\n")
    );
}
