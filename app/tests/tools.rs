use asn1_core::oid::OidRegistry;
use asn1_core::tree::NodePath;
use egui_kittest::kittest::{NodeT, Queryable};
use rusty_asn1::app::{RustyApp, Screen, ToolKind};

type Harness = egui_kittest::Harness<'static, RustyApp>;

fn dir_harness(dir: std::path::PathBuf) -> Harness {
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, dir))
}

fn harness() -> Harness {
    dir_harness(tempfile::tempdir().unwrap().keep())
}

fn tool(h: &mut Harness, kind: ToolKind) {
    h.run();
    h.state_mut().screen = Screen::Tool(kind);
    h.run();
}

fn open(h: &mut Harness, name: &str, bytes: &[u8]) {
    h.run();
    h.state_mut().open_bytes(name.into(), bytes.to_vec(), None);
    h.run();
}

const SMALL: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x01];
const SMALL2: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x02];

fn toast_texts(h: &Harness) -> Vec<String> {
    h.state().toasts.iter().map(|t| t.text.clone()).collect()
}

#[test]
fn converter_hex_to_pem() {
    let mut h = harness();
    tool(&mut h, ToolKind::Converter);
    {
        use rusty_asn1::tools::converter::FormatKind;
        let st = &mut h.state_mut().tools.converter;
        st.input_kind = FormatKind::Hex;
        st.output_kind = FormatKind::Pem;
        st.label = "TEST".into();
    }
    h.run();
    h.get_by_label("Converter input").click();
    h.run();
    h.get_by_label("Converter input")
        .type_text("30 03 02 01 01");
    h.run();
    h.run();
    let output = h
        .get_by_label("Converter output")
        .value()
        .unwrap_or_default();
    assert!(output.contains("MAMCAQE="), "output was {output:?}");
    assert!(output.contains("BEGIN TEST"));
}

#[test]
fn converter_invalid_pem_label_shows_an_error() {
    let mut h = harness();
    tool(&mut h, ToolKind::Converter);
    {
        use rusty_asn1::tools::converter::FormatKind;
        let st = &mut h.state_mut().tools.converter;
        st.input = "30 03 02 01 01".into();
        st.output_kind = FormatKind::Pem;
        st.label = "BAD-LABEL".into();
    }
    h.run();
    h.get_by_label("PEM label").click();
    h.run();
    h.get_by_label("PEM label").type_text("X");
    h.run();
    h.get_by_label("The label can't contain dashes.");
    assert_eq!(
        h.get_by_label("Converter output")
            .value()
            .unwrap_or_default(),
        ""
    );
}

#[test]
fn converter_open_in_workbench_creates_a_tab() {
    let mut h = harness();
    tool(&mut h, ToolKind::Converter);
    assert!(
        h.get_by_label("Open in workbench")
            .accesskit_node()
            .is_disabled()
    );
    h.state_mut().tools.converter.input = "30 03 02 01 01".into();
    h.get_by_label("Converter input").click();
    h.get_by_label("Converter input").type_text(" ");
    h.run();
    h.get_by_label("Open in workbench").click();
    h.run();
    assert_eq!(h.state().tabs[0].name, "Converted");
    assert_eq!(h.state().screen, Screen::Workbench);
}

#[test]
fn oid_user_entry_persists() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    tool(&mut h, ToolKind::OidDictionary);
    h.get_by_label("Add OID").click();
    h.run();
    h.get_by_label("New OID").click();
    h.get_by_label("New OID").type_text("1.2.3.4");
    h.run();
    h.get_by_label("New OID name").click();
    h.get_by_label("New OID name").type_text("my test oid");
    h.run();
    h.get_by_label("Add").click();
    h.run();
    h.run();
    let h2 = dir_harness(dir.path().to_path_buf());
    assert_eq!(h2.state().oids.name("1.2.3.4"), Some("my test oid"));
    let mut oids = OidRegistry::builtin();
    oids.load_user(&dir.path().join("oids.user.json")).unwrap();
    assert_eq!(oids.name("1.2.3.4"), Some("my test oid"));
}

#[test]
fn oid_invalid_entry_shows_an_error() {
    let mut h = harness();
    tool(&mut h, ToolKind::OidDictionary);
    h.get_by_label("Add OID").click();
    h.run();
    h.get_by_label("New OID").click();
    h.get_by_label("New OID").type_text("nonsense");
    h.get_by_label("New OID name").click();
    h.get_by_label("New OID name").type_text("x");
    h.run();
    h.get_by_label("Add").click();
    h.run();
    h.get_by_label("Enter an OID such as 1.2.840.113549.1.1.11.");
    assert!(h.state().oids.user_entries().is_empty());
}

#[test]
fn oid_delete_removes_a_user_entry() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    h.state_mut()
        .oids
        .set_user("1.2.3.4", "my test oid")
        .unwrap();
    tool(&mut h, ToolKind::OidDictionary);
    h.get_by_label("Delete 1.2.3.4").click();
    h.run();
    assert_eq!(h.state().oids.name("1.2.3.4"), None);
    let saved = std::fs::read_to_string(dir.path().join("oids.user.json")).unwrap();
    assert!(!saved.contains("1.2.3.4"));
}

#[test]
fn hashes_show_sha256_of_the_selected_node() {
    let mut h = harness();
    open(&mut h, "t", &SMALL);
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0]));
    tool(&mut h, ToolKind::Hashes);
    // SHA-256 of 30 03 02 01 01.
    h.get_by_label("1b65f68a522c858715f5dd951cd0402dc16691778814bf0759822b7a257421d0");
    h.get_by_label("Copy SHA-256 whole element").click();
    h.run();
    assert!(toast_texts(&h).contains(&"Copied".to_owned()));
}

#[test]
fn hashes_without_a_selection_show_the_empty_state() {
    let mut h = harness();
    open(&mut h, "t", &SMALL);
    tool(&mut h, ToolKind::Hashes);
    h.get_by_label("Select an element in the workbench to see its hashes.");
}

#[test]
fn tool_input_is_dropped_when_the_selection_changes() {
    let mut h = harness();
    open(&mut h, "t", &SMALL);
    h.state_mut()
        .set_tool_input("t › INTEGER".into(), vec![0x02, 0x01, 0x01]);
    tool(&mut h, ToolKind::Hashes);
    h.get_by_label("t › INTEGER");
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0]));
    h.run();
    assert!(h.state().tool_input.is_none());
}

#[test]
fn dump_shows_text_and_empty_state() {
    let mut h = harness();
    tool(&mut h, ToolKind::Dump);
    h.get_by_label("Open a file in the workbench to see its text dump.");
    open(&mut h, "t", &SMALL);
    tool(&mut h, ToolKind::Dump);
    h.get_by_label_contains("INTEGER");
}

#[test]
fn tool_status_bar_shows_the_active_document() {
    let mut h = harness();
    tool(&mut h, ToolKind::Dump);
    assert!(h.query_by_label("DER · 5 bytes").is_none());
    open(&mut h, "small.der", &SMALL);
    tool(&mut h, ToolKind::Dump);
    h.get_by_label("DER · 5 bytes");
}

#[test]
fn modules_apply_failure_toasts() {
    let mut h = harness();
    open(&mut h, "t", &SMALL);
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0]));
    select_type(&mut h, "Certificate");
    tool(&mut h, ToolKind::Modules);
    h.get_by_label("Apply to selection").click();
    h.run();
    assert!(toast_texts(&h).contains(&"This element doesn't match Certificate.".to_owned()));
}

#[test]
fn modules_apply_success_replaces_labels() {
    let mut h = harness();
    let (_, cert) = rusty_asn1::workbench::open::SAMPLES
        .iter()
        .find(|(n, _)| *n == "X509.cer")
        .unwrap();
    open(&mut h, "X509.cer", cert);
    h.state_mut().tabs[0].labels = None;
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0]));
    select_type(&mut h, "Certificate");
    tool(&mut h, ToolKind::Modules);
    h.get_by_label("Apply to selection").click();
    h.run();
    assert!(toast_texts(&h).contains(&"Applied Certificate".to_owned()));
    assert_eq!(
        h.state().tabs[0].labels.as_ref().unwrap().type_name,
        "Certificate"
    );
}

#[test]
fn modules_columns_are_clickable() {
    // The three columns stack their entries top to bottom. Laid out left to right, the module list ran
    // off the window, hiding the later modules and the Types and Fields columns.
    let mut h = harness();
    tool(&mut h, ToolKind::Modules);
    h.get_by_label("PKIX1Explicit88").click();
    h.run();
    let app = h.state();
    let module = app
        .tools
        .modules
        .module
        .expect("clicking a module selects it");
    assert_eq!(app.schemas.modules[module].name, "PKIX1Explicit88");
    h.get_by_label("PKCS-10").click();
    h.run();
    h.get_by_label("CertificationRequest").click();
    h.run();
    assert!(
        h.state().tools.modules.ty.is_some(),
        "clicking a type selects it"
    );
    h.get_by_label("certificationRequestInfo");
    h.snapshot("schema_modules");
}

#[test]
fn modules_without_types_say_so() {
    // NIST-SHA2 only declares object identifier values, so its Types column explains that.
    let mut h = harness();
    tool(&mut h, ToolKind::Modules);
    h.get_by_label("NIST-SHA2").click();
    h.run();
    h.get_by_label("This module defines no types.");
}

#[test]
fn module_names_stay_on_one_line() {
    // The longest bundled module name used to wrap mid-word; every entry is one line high.
    let mut h = harness();
    tool(&mut h, ToolKind::Modules);
    let short = h.get_by_label("PKCS-10").rect().height();
    let long = h
        .get_by_label("CryptographicMessageSyntax2004")
        .rect()
        .height();
    assert_eq!(long, short, "the long module name wrapped");
}

fn select_type(h: &mut Harness, name: &str) {
    h.run();
    let app = h.state_mut();
    let (m, t) = app
        .schemas
        .modules
        .iter()
        .enumerate()
        .find_map(|(m, module)| {
            module
                .types
                .iter()
                .position(|(n, _)| n == name)
                .map(|t| (m, t))
        })
        .unwrap();
    app.tools.modules.module = Some(m);
    app.tools.modules.ty = Some(t);
}

#[test]
fn compare_shows_difference_count() {
    let mut h = harness();
    open(&mut h, "a", &SMALL);
    open(&mut h, "b", &SMALL2);
    tool(&mut h, ToolKind::Compare);
    h.get_by_label("1 difference");
}

#[test]
fn compare_identical_documents_has_no_differences() {
    let mut h = harness();
    open(&mut h, "a", &SMALL);
    open(&mut h, "b", &SMALL);
    tool(&mut h, ToolKind::Compare);
    h.get_by_label("No differences");
}

#[test]
fn compare_needs_two_documents() {
    let mut h = harness();
    open(&mut h, "a", &SMALL);
    tool(&mut h, ToolKind::Compare);
    h.get_by_label("Open two documents in the workbench to compare them.");
}

#[test]
fn tool_list_switches_tools() {
    let mut h = harness();
    tool(&mut h, ToolKind::Dump);
    h.get_by_label("Converter").click();
    h.run();
    assert_eq!(h.state().screen, Screen::Tool(ToolKind::Converter));
}

#[test]
fn tool_converter_snapshot() {
    let mut h = harness();
    tool(&mut h, ToolKind::Converter);
    {
        use rusty_asn1::tools::converter::FormatKind;
        let st = &mut h.state_mut().tools.converter;
        st.input = "30 03 02 01 01".into();
        st.input_kind = FormatKind::HexSpaced;
        st.output_kind = FormatKind::Pem;
        st.label = "TEST".into();
    }
    h.get_by_label("Converter input").click();
    h.get_by_label("Converter input").type_text(" ");
    h.run();
    h.run();
    h.snapshot("tool_converter");
}

#[test]
fn tool_compare_snapshot() {
    let mut h = harness();
    let (_, a) = rusty_asn1::workbench::open::SAMPLES
        .iter()
        .find(|(n, _)| *n == "X509.cer")
        .unwrap();
    let (_, b) = rusty_asn1::workbench::open::SAMPLES
        .iter()
        .find(|(n, _)| *n == "Test_MultiBytesTag.crt")
        .unwrap();
    open(&mut h, "X509.cer", a);
    open(&mut h, "Test_MultiBytesTag.crt", b);
    tool(&mut h, ToolKind::Compare);
    h.snapshot("tool_compare");
}

#[test]
fn hashes_of_an_unparsable_element_show_a_dash_for_the_value() {
    let mut h = harness();
    open(&mut h, "t", &SMALL);
    h.state_mut().set_tool_input("bad".into(), vec![0xFF]);
    tool(&mut h, ToolKind::Hashes);
    assert_eq!(h.get_all_by_label("—").count(), 5);
    assert!(h.query_by_label("Copy SHA-256 value only").is_none());
    h.get_by_label("Copy SHA-256 whole element");
}

#[test]
fn converted_private_key_stays_private_and_out_of_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    tool(&mut h, ToolKind::Converter);
    {
        use rusty_asn1::tools::converter::FormatKind;
        let st = &mut h.state_mut().tools.converter;
        st.input_kind = FormatKind::Pem;
        st.output_kind = FormatKind::Hex;
        st.input = "-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n-----END PRIVATE KEY-----\n".into();
    }
    h.get_by_label("Converter input").click();
    h.get_by_label("Converter input").type_text(" ");
    h.run();
    h.get_by_label("Open in workbench").click();
    h.run();
    assert!(h.state().tabs[0].holds_private_key());
    h.state_mut().save_session_now();
    assert!(
        rusty_asn1::state::load_session(dir.path())
            .iter()
            .all(|t| t.unsaved_b64.is_none())
    );
}

#[test]
fn applying_a_type_keeps_a_private_key_private() {
    let mut h = harness();
    let (_, key) = rusty_asn1::workbench::open::SAMPLES
        .iter()
        .find(|(n, _)| *n == "PKCS8_RSA_PRIVATE.pem")
        .unwrap();
    open(&mut h, "k.pem", key);
    assert!(h.state().tabs[0].holds_private_key());
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0]));
    select_type(&mut h, "Certificate");
    tool(&mut h, ToolKind::Modules);
    h.get_by_label("Apply to selection").click();
    h.run();
    // Whatever the match did, the tab is still private.
    assert!(h.state().tabs[0].holds_private_key());
    // Force a successful apply of a non-key type to a key tab.
    let app = h.state_mut();
    let tab = &mut app.tabs[0];
    tab.pem_labels.clear();
    tab.input_text.clear();
    tab.labels = Some(asn1_core::schema::Labels {
        type_name: "PrivateKeyInfo".into(),
        fields: Default::default(),
    });
    assert!(tab.holds_private_key());
    select_type(&mut h, "AlgorithmIdentifier");
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0, 1]));
    h.run();
    h.get_by_label("Apply to selection").click();
    h.run();
    assert!(toast_texts(&h).contains(&"Applied AlgorithmIdentifier".to_owned()));
    assert_eq!(
        h.state().tabs[0].labels.as_ref().unwrap().type_name,
        "AlgorithmIdentifier"
    );
    assert!(h.state().tabs[0].holds_private_key());
}

fn sample_doc(h: &mut Harness) {
    let (_, bytes) = rusty_asn1::workbench::open::SAMPLES
        .iter()
        .find(|(n, _)| *n == "X509.cer")
        .unwrap();
    open(h, "X509.cer", bytes);
}

#[test]
fn tool_dump_snapshot() {
    let mut h = harness();
    sample_doc(&mut h);
    tool(&mut h, ToolKind::Dump);
    h.run();
    h.snapshot("tool_dump");
}

#[test]
fn tool_hashes_snapshot() {
    let mut h = harness();
    sample_doc(&mut h);
    h.state_mut().tabs[0].selected = Some(NodePath(vec![0, 1]));
    tool(&mut h, ToolKind::Hashes);
    h.run();
    h.snapshot("tool_hashes");
}

#[test]
fn tool_oids_snapshot() {
    let mut h = harness();
    tool(&mut h, ToolKind::OidDictionary);
    h.get_by_label("Search OIDs").focus();
    h.run();
    h.get_by_label("Search OIDs").type_text("sha256");
    h.run();
    h.run();
    h.snapshot("tool_oids");
}
