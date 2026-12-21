//! The hex view: 16 bytes per row, colour-coded by the selected node's tag, length and value bytes.

use super::tab::DocTab;
use crate::theme;
use asn1_core::input::InputFormat;
use asn1_core::tree::Node;
use egui::{Align2, Color32, FontId, Sense, Ui, pos2, vec2};

const BYTES_PER_ROW: usize = 16;
/// Characters in the hex column: 16 bytes of 3 characters, one extra space between the groups of 8.
const HEX_CHARS: usize = BYTES_PER_ROW * 3 + 1;
const OFFSET_CHARS: usize = 8;
const PAD: f32 = 10.0;

/// What a byte is within the selected node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRole {
    Tag,
    Length,
    Value,
    Outside,
}

/// The role of the byte at `offset` in `node`. The end-of-contents marker of an indefinite node counts as length.
pub fn byte_role(node: &Node, offset: usize) -> ByteRole {
    if node.tag_bytes.contains(&offset) {
        ByteRole::Tag
    } else if offset >= node.tag_bytes.end && offset < node.content_start {
        ByteRole::Length
    } else if offset >= node.content_start && offset < node.content_end {
        ByteRole::Value
    } else if node.indefinite && offset >= node.content_end && offset < node.end {
        ByteRole::Length
    } else {
        ByteRole::Outside
    }
}

fn format_name(format: InputFormat) -> &'static str {
    match format {
        InputFormat::Der => "DER",
        InputFormat::Pem => "PEM",
        InputFormat::Base64 => "Base64",
        InputFormat::Hex => "Hex",
    }
}

/// The status bar text on the tool screens: the format and size of the document the tools work on.
pub fn document_text(tab: &DocTab) -> Option<String> {
    let doc = tab.doc.as_ref()?;
    Some(format!(
        "{} · {} bytes",
        format_name(tab.format),
        doc.bytes().len()
    ))
}

/// The status bar text for the tab's selection.
pub fn status_text(tab: &DocTab) -> String {
    let format = format_name(tab.format);
    let Some(doc) = &tab.doc else {
        return format.to_owned();
    };
    let total = doc.bytes().len();
    match tab.selected_id() {
        Some(id) => {
            let node = doc.tree().node(id);
            format!(
                "offset 0x{:X} · header {} · content {} · depth {} · {format} · {total} bytes",
                node.start,
                node.content_start.saturating_sub(node.start),
                node.content_end.saturating_sub(node.content_start),
                node.depth,
            )
        }
        None => format!("{format} · {total} bytes"),
    }
}

fn tint_for(role: ByteRole, tints: &[Color32; 3]) -> Option<Color32> {
    match role {
        ByteRole::Tag => Some(tints[0]),
        ByteRole::Length => Some(tints[1]),
        ByteRole::Value => Some(tints[2]),
        ByteRole::Outside => None,
    }
}

/// Character column of byte `i` within the hex column.
fn hex_char(i: usize) -> usize {
    i * 3 + usize::from(i >= 8)
}

/// Which byte of a row a click at `dx` characters from the hex column start hits.
fn hex_byte_at(chars: usize) -> usize {
    (if chars < 24 {
        chars / 3
    } else {
        (chars - 1) / 3
    })
    .min(BYTES_PER_ROW - 1)
}

fn row_strings(chunk: &[u8]) -> (String, String) {
    let mut hex = String::with_capacity(HEX_CHARS);
    let mut ascii = String::with_capacity(BYTES_PER_ROW);
    for (i, &b) in chunk.iter().enumerate() {
        if i > 0 {
            hex.push(' ');
            if i == 8 {
                hex.push(' ');
            }
        }
        hex.push_str(&format!("{b:02X}"));
        ascii.push(if (0x20..0x7F).contains(&b) {
            b as char
        } else {
            '.'
        });
    }
    (hex, ascii)
}

/// Draw the hex view. Returns true when a click changed the selection.
/// The legend (which tint is the tag, the length and the value) and, when the rows fit the pane without
/// scrolling sideways, the column headings: Offset, the byte numbers 0 to F, and ASCII.
#[allow(clippy::too_many_arguments)]
fn header(
    ui: &mut Ui,
    font: &FontId,
    cw: f32,
    row_h: f32,
    hex_x: f32,
    ascii_x: f32,
    width: f32,
    tints: &[Color32; 3],
) {
    let weak = ui.visuals().weak_text_color();
    // The first line: the pane's title, and the legend at the right edge.
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), row_h + 6.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let ty = rect.center().y;
    let strong = ui.visuals().strong_text_color();
    painter.text(
        pos2(rect.min.x + PAD, ty),
        Align2::LEFT_CENTER,
        "Hex",
        FontId::new(13.0, crate::fonts::semibold()),
        strong,
    );
    let body = FontId::proportional(12.5);
    let mut x = rect.right() - PAD;
    for (label, tint) in [("Value", tints[2]), ("Length", tints[1]), ("Tag", tints[0])] {
        let galley = painter.layout_no_wrap(label.to_owned(), body.clone(), weak);
        x -= galley.size().x;
        painter.galley(pos2(x, ty - galley.size().y / 2.0), galley, weak);
        x -= 16.0;
        let swatch = egui::Rect::from_min_size(pos2(x, ty - 5.0), vec2(10.0, 10.0));
        painter.rect_filled(swatch, 2.0, tint.gamma_multiply(2.0));
        x -= 12.0;
    }
    // The second line, when the rows fit without scrolling sideways (else the headings would not stay
    // over their columns): Offset, the byte numbers 0 to F, and ASCII.
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), row_h), Sense::hover());
    if rect.width() >= width {
        let painter = ui.painter_at(rect);
        let (x0, ty) = (rect.min.x, rect.center().y);
        painter.text(
            pos2(x0 + PAD, ty),
            Align2::LEFT_CENTER,
            "Offset",
            font.clone(),
            weak,
        );
        for i in 0..BYTES_PER_ROW {
            painter.text(
                pos2(x0 + hex_x + hex_char(i) as f32 * cw + cw / 2.0, ty),
                Align2::LEFT_CENTER,
                format!("{i:X}"),
                font.clone(),
                weak,
            );
        }
        painter.text(
            pos2(x0 + ascii_x, ty),
            Align2::LEFT_CENTER,
            "ASCII",
            font.clone(),
            weak,
        );
    }
}

pub fn show_hex(ui: &mut Ui, tab: &mut DocTab) -> bool {
    let Some(doc) = &tab.doc else { return false };
    let total = doc.bytes().len();
    let font = FontId::monospace(12.5);
    let (cw, line) = ui.fonts_mut(|f| (f.glyph_width(&font, '0'), f.row_height(&font)));
    let row_h = (line + 3.0).ceil();
    let hex_x = PAD + (OFFSET_CHARS as f32 + 2.0) * cw;
    let ascii_x = hex_x + (HEX_CHARS as f32 + 2.0) * cw;
    let width = ascii_x + BYTES_PER_ROW as f32 * cw + PAD;
    let rows = total.div_ceil(BYTES_PER_ROW);

    let dark = ui.visuals().dark_mode;
    let tints = theme::tlv_tints(dark);
    let text_color = ui.visuals().text_color();
    let weak = ui.visuals().weak_text_color();
    let divider = ui.visuals().widgets.noninteractive.bg_stroke;
    let selected = tab.selected_id();

    header(ui, &font, cw, row_h, hex_x, ascii_x, width, &tints);

    let mut area = egui::ScrollArea::both()
        .id_salt("hex")
        .auto_shrink([false, false]);
    if let Some(offset) = tab.hex_pending_scroll.take() {
        area = area.vertical_scroll_offset(offset);
    }
    let mut clicked_offset = None;
    let output = ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        area.show_rows(ui, row_h, rows, |ui, range| {
            let Some(doc) = &tab.doc else { return };
            let (tree, bytes) = (doc.tree(), doc.bytes());
            let node = selected.map(|id| tree.node(id));
            for row in range {
                let from = row * BYTES_PER_ROW;
                let chunk = &bytes[from.min(total)..(from + BYTES_PER_ROW).min(total)];
                let (rect, response) = ui.allocate_exact_size(
                    vec2(width.max(ui.available_width()), row_h),
                    Sense::click(),
                );
                let painter = ui.painter_at(rect);
                let (x0, y0) = (rect.min.x, rect.min.y);
                let ty = y0 + (row_h - line) / 2.0;
                let roles: Vec<ByteRole> = (0..chunk.len())
                    .map(|i| node.map_or(ByteRole::Outside, |n| byte_role(n, from + i)))
                    .collect();
                for (i, &role) in roles.iter().enumerate() {
                    let Some(tint) = tint_for(role, &tints) else {
                        continue;
                    };
                    // Bridge the gap to the next byte when it has the same role.
                    let joined = roles.get(i + 1) == Some(&role);
                    let span = if joined {
                        if i == 7 { 4.0 } else { 3.0 }
                    } else {
                        2.0
                    };
                    let hx = x0 + hex_x + hex_char(i) as f32 * cw;
                    painter.rect_filled(
                        egui::Rect::from_min_size(pos2(hx - 0.5, y0), vec2(span * cw + 1.0, row_h)),
                        0.0,
                        tint,
                    );
                    let ax = x0 + ascii_x + i as f32 * cw;
                    painter.rect_filled(
                        egui::Rect::from_min_size(pos2(ax, y0), vec2(cw, row_h)),
                        0.0,
                        tint,
                    );
                }
                painter.text(
                    pos2(x0 + PAD, ty),
                    Align2::LEFT_TOP,
                    format!("{from:08X}"),
                    font.clone(),
                    weak,
                );
                let (hex, ascii) = row_strings(chunk);
                painter.text(
                    pos2(x0 + hex_x, ty),
                    Align2::LEFT_TOP,
                    hex,
                    font.clone(),
                    text_color,
                );
                painter.text(
                    pos2(x0 + ascii_x, ty),
                    Align2::LEFT_TOP,
                    ascii,
                    font.clone(),
                    text_color,
                );
                for x in [hex_x - cw, ascii_x - cw] {
                    painter.vline(x0 + x, rect.y_range(), divider);
                }
                if response.clicked()
                    && let Some(p) = response.interact_pointer_pos()
                {
                    let dx = p.x - x0;
                    let col = if dx >= ascii_x {
                        Some(((dx - ascii_x) / cw) as usize)
                    } else if dx >= hex_x - cw / 2.0 {
                        Some(hex_byte_at(((dx - hex_x).max(0.0) / cw) as usize))
                    } else {
                        None
                    };
                    clicked_offset = col.map(|c| from + c).filter(|&o| o < from + chunk.len());
                }
            }
        })
    });
    let output = output.inner;

    let mut changed = false;
    if let Some(offset) = clicked_offset
        && let Some(id) = tab.doc.as_ref().and_then(|d| d.tree().node_at(offset))
    {
        tab.select(id);
        // The click is already in view; don't scroll to the node's first row.
        tab.hex_scrolled = tab.selected.clone();
        changed = tab.selected_id() != selected;
    } else if tab.hex_scrolled != tab.selected {
        tab.hex_scrolled = tab.selected.clone();
        if let Some(node) = selected.and_then(|id| {
            tab.doc
                .as_ref()
                .map(|d| d.tree().node(id).start.min(total.saturating_sub(1)))
        }) {
            let top = (node / BYTES_PER_ROW) as f32 * row_h;
            let view = output.inner_rect.height();
            let offset = output.state.clamped_offset().y;
            let wanted = if top < offset {
                Some(top)
            } else if top + row_h > offset + view {
                Some(top + row_h - view)
            } else {
                None
            };
            if let Some(y) = wanted {
                tab.hex_pending_scroll = Some(y);
                ui.ctx().request_repaint();
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(text: &str) -> asn1_core::tree::Tree {
        let b = asn1_core::input::decode_text(text).unwrap().bytes;
        asn1_core::parse::parse(&b).unwrap()
    }

    #[test]
    fn roles() {
        let t = tree("30 03 02 01 2A");
        let int = t.node(1);
        assert_eq!(
            [2, 3, 4].map(|o| byte_role(int, o)),
            [ByteRole::Tag, ByteRole::Length, ByteRole::Value]
        );
        assert_eq!(byte_role(int, 0), ByteRole::Outside);
        assert_eq!(byte_role(int, 5), ByteRole::Outside);
    }

    #[test]
    fn indefinite_eoc_is_length() {
        let t = tree("30 80 02 01 2A 00 00");
        let seq = t.node(0);
        assert_eq!(
            [0, 1, 2, 4, 5, 6].map(|o| byte_role(seq, o)),
            [
                ByteRole::Tag,
                ByteRole::Length,
                ByteRole::Value,
                ByteRole::Value,
                ByteRole::Length,
                ByteRole::Length
            ]
        );
    }

    #[test]
    fn byte_columns_map_back() {
        assert_eq!(
            (0..16)
                .map(|i| hex_byte_at(hex_char(i)))
                .collect::<Vec<_>>(),
            (0..16).collect::<Vec<_>>()
        );
    }

    #[test]
    fn row_text_groups_by_eight() {
        let (hex, ascii) = row_strings(&(0x41..0x51).collect::<Vec<u8>>());
        assert_eq!(hex.len(), HEX_CHARS - 1);
        assert_eq!(&hex[..11], "41 42 43 44");
        assert_eq!(&hex[21..27], "48  49");
        assert_eq!(ascii, "ABCDEFGHIJKLMNOP");
    }

    fn lenient_tab(text: &str) -> DocTab {
        let bytes = asn1_core::input::decode_text(text).unwrap().bytes;
        let mut tab = DocTab::new_input("t");
        tab.doc = Some(asn1_core::document::Document::from_bytes(bytes).unwrap());
        tab.select(0);
        tab
    }

    #[test]
    fn truncated_node_has_sensible_roles() {
        // The SEQUENCE declares 5 content bytes but only 2 follow.
        let t = tree("30 05 02 01");
        let seq = t.node(0);
        assert!(seq.truncated);
        let roles: Vec<_> = (0..8).map(|o| byte_role(seq, o)).collect();
        assert_eq!(roles[0], ByteRole::Tag);
        assert_eq!(roles[1], ByteRole::Length);
        assert_eq!(roles[2], ByteRole::Value);
        assert_eq!(
            roles[7],
            ByteRole::Outside,
            "bytes past the node are outside"
        );
    }

    #[test]
    fn content_end_past_the_buffer_does_not_panic() {
        let t = tree("30 03 02 01 2A");
        let mut seq = t.node(0).clone();
        seq.content_end = 1000;
        seq.end = 1000;
        assert_eq!(byte_role(&seq, 4), ByteRole::Value);
        assert_eq!(byte_role(&seq, 999), ByteRole::Value);
        assert_eq!(byte_role(&seq, 1000), ByteRole::Outside);
        let tab = lenient_tab("30 05 02 01");
        let text = status_text(&tab);
        assert!(text.starts_with("offset 0x0 · header 2"), "{text}");
    }

    #[test]
    fn indefinite_node_without_end_marker() {
        // No 00 00 follows the content.
        let t = tree("30 80 02 01 2A");
        let seq = t.node(0);
        assert!(seq.indefinite);
        let roles: Vec<_> = (0..7).map(|o| byte_role(seq, o)).collect();
        assert_eq!(roles[0], ByteRole::Tag);
        assert_eq!(roles[1], ByteRole::Length);
        assert_eq!(roles[2], ByteRole::Value);
        assert_eq!(roles[6], ByteRole::Outside);
        let tab = lenient_tab("30 80 02 01 2A");
        assert!(status_text(&tab).starts_with("offset 0x0 · header 2"));
    }
}
