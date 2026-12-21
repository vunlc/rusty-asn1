//! The details pane under the hex view: the selected element's header and value editor, the add-element
//! form, and the context menu of tree rows.

use super::actions::{NodeAction, Place};
use super::editors::{EditorState, commit, editor_for, editor_for_tag, retag, show_editor};
use super::tab::DocTab;
use super::tree_view::{EXPAND_ALL_LIMIT, ViewCtx};
use crate::icons;
use asn1_core::encode::encode_tlv;
use asn1_core::tag::{Tag, TagClass};
use asn1_core::tree::{NodeId, NodePath, Tree};
use egui::{Button, Image, RichText, Ui, vec2};

/// The value editor of the selected element, rebuilt when the document or the selection changes.
pub struct EditorSlot {
    key: (u64, NodePath),
    pub state: EditorState,
    original: EditorState,
}

/// The common types offered by "Add element…": name, universal tag number, constructed, initial content.
const COMMON_TYPES: [(&str, u32, bool, &[u8]); 13] = [
    ("SEQUENCE", 16, true, &[]),
    ("SET", 17, true, &[]),
    ("INTEGER", 2, false, &[0x00]),
    ("BOOLEAN", 1, false, &[0x00]),
    ("NULL", 5, false, &[]),
    ("OBJECT IDENTIFIER", 6, false, &[0x55, 0x04, 0x03]),
    ("OCTET STRING", 4, false, &[]),
    ("BIT STRING", 3, false, &[0x00]),
    ("UTF8String", 12, false, &[]),
    ("PrintableString", 19, false, &[]),
    ("IA5String", 22, false, &[]),
    ("UTCTime", 23, false, b"250101000000Z"),
    ("GeneralizedTime", 24, false, b"20250101000000Z"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddChoice {
    Common(usize),
    Custom,
}

/// The "Add element…" form: a tag and a value, inserted next to or inside `target`.
pub struct AddForm {
    target: NodePath,
    generation: u64,
    choice: AddChoice,
    class: TagClass,
    number: u32,
    constructed: bool,
    editor: EditorState,
}

impl AddForm {
    pub fn new(target: NodePath, generation: u64) -> Self {
        let mut form = Self {
            target,
            generation,
            choice: AddChoice::Common(0),
            class: TagClass::Context,
            number: 0,
            constructed: true,
            editor: EditorState::Null,
        };
        form.reset_editor();
        form
    }

    fn tag(&self) -> Tag {
        match self.choice {
            AddChoice::Common(i) => {
                let (_, number, constructed, _) = COMMON_TYPES[i];
                Tag {
                    class: TagClass::Universal,
                    constructed,
                    number,
                }
            }
            AddChoice::Custom => Tag {
                class: self.class,
                constructed: self.constructed,
                number: self.number,
            },
        }
    }

    fn reset_editor(&mut self) {
        let content = match self.choice {
            AddChoice::Common(i) => COMMON_TYPES[i].3,
            AddChoice::Custom => &[],
        };
        self.editor = editor_for_tag(&self.tag(), content);
    }

    /// The element the form describes, or why it can't be built. Constructed elements start empty.
    fn element(&self) -> Result<Vec<u8>, String> {
        let tag = self.tag();
        if tag.constructed {
            return Ok(encode_tlv(&tag, &[]));
        }
        commit(&self.editor).map(|content| encode_tlv(&tag, &content))
    }
}

/// What the details pane asks the app to do.
#[derive(Debug, Default)]
pub struct DetailsOutput {
    pub actions: Vec<NodeAction>,
}

fn tag_hex(tree: &Tree, bytes: &[u8], id: NodeId) -> String {
    let node = tree.node(id);
    bytes
        .get(node.tag_bytes.clone())
        .unwrap_or_default()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// `Tag 0x30  Len 30  Offset 0x00A3`.
pub fn header_line(tree: &Tree, bytes: &[u8], id: NodeId) -> String {
    let node = tree.node(id);
    format!(
        "Tag 0x{}  Len {}  Offset 0x{:04X}",
        tag_hex(tree, bytes, id),
        node.content_len(),
        node.start
    )
}

/// The label a node is known by: its schema field name, else its type name.
pub fn node_title(tab: &DocTab, tree: &Tree, id: NodeId) -> String {
    tab.labels
        .as_ref()
        .and_then(|l| l.fields.get(&id).cloned())
        .unwrap_or_else(|| tree.node(id).tag.display_name())
}

pub fn show_details(ui: &mut Ui, tab: &mut DocTab, ctx: &ViewCtx) -> DetailsOutput {
    let mut out = DetailsOutput::default();
    let Some(doc) = &tab.doc else { return out };
    let (tree, bytes) = (doc.tree(), doc.bytes());
    let Some((path, id)) = tab
        .selected
        .clone()
        .and_then(|p| tree.by_path(&p).map(|id| (p, id)))
    else {
        ui.add_space(8.0);
        ui.weak("Select an element to see its details.");
        return out;
    };
    let node = tree.node(id);

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add(Image::new(icons::node(node.family())).fit_to_exact_size(vec2(18.0, 18.0)));
        ui.label(crate::pki::detail::semibold(node.tag.display_name(), 16.0));
        let label_path = tab
            .labels
            .as_ref()
            .map(|l| l.path(tree, id))
            .unwrap_or_default();
        if !label_path.is_empty() {
            ui.label(RichText::new(label_path).weak());
        }
    });
    ui.label(
        RichText::new(header_line(tree, bytes, id))
            .monospace()
            .weak(),
    );
    ui.separator();
    // A malformed element says what is wrong with it before anything else.
    if let Some(error) = &node.error {
        ui.add_space(2.0);
        crate::shell::error_banner(ui, error);
        ui.add_space(4.0);
    }

    if tab
        .add_form
        .as_ref()
        .is_some_and(|f| f.target != path || f.generation != tab.doc_generation)
    {
        tab.add_form = None;
    }
    if let Some(form) = &mut tab.add_form {
        let container = node.tag.constructed || node.encapsulated;
        let area = egui::ScrollArea::vertical()
            .id_salt(("add_form", ctx.tab_id))
            .auto_shrink([false, false]);
        if area
            .show(ui, |ui| add_form(ui, form, container, ctx, &mut out))
            .inner
        {
            tab.add_form = None;
        }
        return out;
    }

    if node.tag.constructed {
        let text = match node.children.len() {
            1 => "This element has 1 child. Select it to edit its value.".to_owned(),
            n => format!("This element has {n} children. Select one to edit its value."),
        };
        ui.weak(text);
        return out;
    }

    let key = (tab.doc_generation, path.clone());
    if tab.editor.as_ref().is_none_or(|s| s.key != key) {
        let state = editor_for(node, doc.content_bytes(id));
        tab.editor = Some(EditorSlot {
            key,
            original: state.clone(),
            state,
        });
    }
    let Some(slot) = &mut tab.editor else {
        return out;
    };
    let editable = slot.state.is_editable();
    // Apply and Revert always stay in view: the value scrolls in what is left above them, so a small panel
    // or a malformed element's error never pushes them out of sight.
    let actions_height = if editable {
        ui.spacing().interact_size.y + ui.spacing().item_spacing.y + 6.0
    } else {
        0.0
    };
    egui::ScrollArea::vertical()
        .id_salt(("editor", ctx.tab_id))
        .max_height((ui.available_height() - actions_height).max(0.0))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.push_id(("value", &slot.key.1), |ui| {
                show_editor(ui, &mut slot.state, ctx.oids);
            });
            if let Some(error) = slot.state.error() {
                ui.label(RichText::new(error).color(ui.visuals().error_fg_color));
            }
        });
    if !editable {
        return out;
    }
    ui.add_space(6.0);
    let changed = slot.state != slot.original;
    let committed = commit(&slot.state);
    ui.horizontal(|ui| {
        // Apply is the primary action once there is something to apply.
        let enabled = changed && committed.is_ok();
        let button = if enabled {
            Button::new(egui::RichText::new("Apply").color(egui::Color32::WHITE))
                .fill(crate::theme::Palette::PATINA.rust)
        } else {
            Button::new("Apply")
        };
        let apply = ui.add_enabled(enabled, button);
        if apply.clicked()
            && let Ok(content) = committed
        {
            out.actions.push(NodeAction::Apply {
                path: path.clone(),
                tag: retag(&slot.state),
                content,
            });
        }
        if ui.add_enabled(changed, Button::new("Revert")).clicked() {
            slot.state = slot.original.clone();
        }
    });
    out
}

/// Returns true when the form should close.
fn add_form(
    ui: &mut Ui,
    form: &mut AddForm,
    container: bool,
    ctx: &ViewCtx,
    out: &mut DetailsOutput,
) -> bool {
    ui.label(RichText::new("Add element").strong());
    let mut retype = false;
    ui.horizontal(|ui| {
        ui.label("Type");
        let selected = match form.choice {
            AddChoice::Common(i) => COMMON_TYPES[i].0,
            AddChoice::Custom => "Custom tag",
        };
        let combo = egui::ComboBox::from_id_salt("add_type")
            .selected_text(selected)
            .show_ui(ui, |ui| {
                for (i, (name, ..)) in COMMON_TYPES.iter().enumerate() {
                    retype |= ui
                        .selectable_value(&mut form.choice, AddChoice::Common(i), *name)
                        .changed();
                }
                retype |= ui
                    .selectable_value(&mut form.choice, AddChoice::Custom, "Custom tag")
                    .changed();
            });
        combo.response.accessible_name("Type");
    });
    if form.choice == AddChoice::Custom {
        ui.horizontal(|ui| {
            ui.label("Class");
            let combo = egui::ComboBox::from_id_salt("add_class")
                .selected_text(class_name(form.class))
                .show_ui(ui, |ui| {
                    for class in [
                        TagClass::Universal,
                        TagClass::Application,
                        TagClass::Context,
                        TagClass::Private,
                    ] {
                        retype |= ui
                            .selectable_value(&mut form.class, class, class_name(class))
                            .changed();
                    }
                });
            combo.response.accessible_name("Class");
            ui.label("Number");
            let number = ui
                .add(egui::DragValue::new(&mut form.number).range(0..=0x0FFF_FFFF))
                .accessible_name("Number");
            retype |= number.changed();
            retype |= ui.checkbox(&mut form.constructed, "Constructed").changed();
        });
    }
    if retype {
        form.reset_editor();
    }
    if form.tag().constructed {
        ui.weak("Starts empty. Add or paste its children afterwards.");
    } else {
        ui.push_id("add_value", |ui| {
            show_editor(ui, &mut form.editor, ctx.oids)
        });
    }
    let element = form.element();
    if let Err(error) = &element {
        ui.label(RichText::new(error).color(ui.visuals().error_fg_color));
    }
    ui.add_space(4.0);
    let mut close = false;
    ui.horizontal(|ui| {
        let ok = element.is_ok();
        let mut insert = |place: Place| {
            if let Ok(bytes) = &element {
                out.actions.push(NodeAction::Insert(
                    place,
                    form.target.clone(),
                    bytes.clone(),
                ));
            }
        };
        if ui.add_enabled(ok, Button::new("Insert before")).clicked() {
            insert(Place::Before);
        }
        if ui.add_enabled(ok, Button::new("Insert after")).clicked() {
            insert(Place::After);
        }
        if container
            && ui
                .add_enabled(ok, Button::new("Insert as last child"))
                .clicked()
        {
            insert(Place::LastChild);
        }
        close = ui.button("Cancel").clicked();
    });
    close
}

fn class_name(class: TagClass) -> &'static str {
    match class {
        TagClass::Universal => "Universal",
        TagClass::Application => "Application",
        TagClass::Context => "Context-specific",
        TagClass::Private => "Private",
    }
}

fn menu_item(ui: &mut Ui, icon: &str, text: &str, enabled: bool) -> bool {
    let image = Image::new(icons::ui(ui.ctx(), icon)).fit_to_exact_size(vec2(14.0, 14.0));
    ui.add_enabled(enabled, Button::new((image, text)))
        .clicked()
}

/// Whether "Parse as ASN.1" applies: a primitive OCTET STRING or BIT STRING not already shown as encapsulated.
pub fn can_parse_nested(tree: &Tree, id: NodeId) -> bool {
    let node = tree.node(id);
    node.tag.class == TagClass::Universal
        && !node.tag.constructed
        && !node.encapsulated
        && matches!(node.tag.number, 3 | 4)
        && node.content_len() > usize::from(node.tag.number == 3)
}

/// The context menu of a tree row.
pub fn node_menu(
    ui: &mut Ui,
    tree: &Tree,
    id: NodeId,
    has_clipboard: bool,
    actions: &mut Vec<NodeAction>,
) {
    let node = tree.node(id);
    let path = tree.path_of(id);
    let mut act = |action: NodeAction| actions.push(action);
    if !node.children.is_empty() {
        let small = subtree_size(tree, id) <= EXPAND_ALL_LIMIT;
        if menu_item(ui, "expand-all", "Expand subtree", small) {
            act(NodeAction::Expand(path.clone()));
        }
        if menu_item(ui, "collapse-all", "Collapse subtree", true) {
            act(NodeAction::Collapse(path.clone()));
        }
        ui.separator();
    }
    if menu_item(ui, "hex-view", "Copy as hex", true) {
        act(NodeAction::CopyHex(path.clone()));
    }
    if menu_item(ui, "convert", "Copy as Base64", true) {
        act(NodeAction::CopyBase64(path.clone()));
    }
    if menu_item(ui, "copy", "Copy element", true) {
        act(NodeAction::CopyElement(path.clone()));
    }
    let only_root = node.parent.is_none() && tree.roots.len() == 1;
    if menu_item(ui, "cut", "Cut", !only_root) {
        act(NodeAction::Cut(path.clone()));
    }
    ui.separator();
    let can_paste = has_clipboard;
    if menu_item(ui, "paste", "Paste before", can_paste) {
        act(NodeAction::Paste(Place::Before, path.clone()));
    }
    if menu_item(ui, "paste", "Paste after", can_paste) {
        act(NodeAction::Paste(Place::After, path.clone()));
    }
    if (node.tag.constructed || node.encapsulated)
        && menu_item(ui, "paste", "Paste as last child", can_paste)
    {
        act(NodeAction::Paste(Place::LastChild, path.clone()));
    }
    if menu_item(ui, "add-child", "Add element…", true) {
        act(NodeAction::AddElement(path.clone()));
    }
    if menu_item(ui, "delete", "Delete", !only_root) {
        act(NodeAction::Delete(path.clone()));
    }
    ui.separator();
    if can_parse_nested(tree, id) && menu_item(ui, "parse-nested", "Parse as ASN.1", true) {
        act(NodeAction::ParseNested(path.clone()));
    }
    if menu_item(ui, "save-as", "Save element as…", true) {
        act(NodeAction::SaveElementAs(path.clone()));
    }
    if menu_item(ui, "hash", "View hashes", true) {
        act(NodeAction::ViewHashes(path));
    }
}

/// Nodes in the subtree of `id`, itself included. Node ids are in pre-order, so the subtree is contiguous.
fn subtree_size(tree: &Tree, id: NodeId) -> usize {
    let end = tree.node(id).end;
    tree.nodes[id..]
        .iter()
        .take_while(|n| n.start < end)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(hex: &str) -> (Tree, Vec<u8>) {
        let b = asn1_core::input::decode_text(hex).unwrap().bytes;
        (asn1_core::parse::parse(&b).unwrap(), b)
    }

    #[test]
    fn header_line_format() {
        let (t, b) = tree("30 05 02 01 2A 05 00");
        assert_eq!(header_line(&t, &b, 0), "Tag 0x30  Len 5  Offset 0x0000");
        assert_eq!(header_line(&t, &b, 2), "Tag 0x05  Len 0  Offset 0x0005");
        let (t, b) = tree("BF 85 3D 01 00");
        assert_eq!(header_line(&t, &b, 0), "Tag 0xBF853D  Len 1  Offset 0x0000");
    }

    #[test]
    fn parse_nested_only_for_plain_octet_and_bit_strings() {
        let (t, _) = tree("30 0B 04 02 05 00 03 03 00 05 00 04 00");
        // The OCTET STRING and the BIT STRING holding 05 00 parse as encapsulated; the empty one has nothing.
        assert!(t.node(1).encapsulated && t.node(3).encapsulated);
        assert!(!can_parse_nested(&t, 0));
        assert!(!can_parse_nested(&t, 1));
        assert!(!can_parse_nested(&t, 3));
        assert!(!can_parse_nested(&t, 5));
        let (t, _) = tree("30 08 04 02 41 42 03 02 00 41");
        assert!(can_parse_nested(&t, 1));
        assert!(can_parse_nested(&t, 2));
        let (t, _) = tree("03 01 00");
        assert!(
            !can_parse_nested(&t, 0),
            "nothing after the unused-bits byte"
        );
    }

    #[test]
    fn subtree_sizes() {
        let (t, _) = tree("30 07 30 03 02 01 01 05 00 05 00");
        assert_eq!(t.roots.len(), 2);
        assert_eq!(subtree_size(&t, 0), 4);
        assert_eq!(subtree_size(&t, 1), 2);
        assert_eq!(subtree_size(&t, 4), 1);
    }

    #[test]
    fn add_form_builds_elements() {
        let mut form = AddForm::new(NodePath(vec![0]), 0);
        assert_eq!(form.element().unwrap(), vec![0x30, 0x00]);
        form.choice = AddChoice::Common(2);
        form.reset_editor();
        assert_eq!(form.element().unwrap(), vec![0x02, 0x01, 0x00]);
        form.choice = AddChoice::Custom;
        form.class = TagClass::Context;
        form.number = 3;
        form.constructed = false;
        form.reset_editor();
        if let EditorState::Raw { hex, .. } = &mut form.editor {
            *hex = "01 02".into()
        } else {
            panic!()
        }
        assert_eq!(form.element().unwrap(), vec![0x83, 0x02, 0x01, 0x02]);
    }
}
