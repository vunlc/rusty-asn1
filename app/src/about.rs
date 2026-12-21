//! The About screen: the app, its version and the third-party notices.

use crate::shell::heading;
use egui::{Grid, Image, RichText, ScrollArea, Ui, vec2};

const NOTICE: &str = include_str!("../../NOTICE.md");

enum Block {
    Heading(String),
    Paragraph(String),
    Table(Vec<Vec<String>>),
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|c| c.trim().replace('`', ""))
        .collect()
}

fn is_rule(row: &[String]) -> bool {
    row.iter()
        .all(|c| !c.is_empty() && c.chars().all(|ch| matches!(ch, '-' | ':' | ' ')))
}

/// A tiny Markdown reader: `#` headings, paragraphs and pipe tables.
fn parse(markdown: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut paragraph: Vec<&str> = Vec::new();
    let mut table: Vec<Vec<String>> = Vec::new();
    let flush =
        |blocks: &mut Vec<Block>, paragraph: &mut Vec<&str>, table: &mut Vec<Vec<String>>| {
            if !paragraph.is_empty() {
                blocks.push(Block::Paragraph(paragraph.join(" ").replace('`', "")));
                paragraph.clear();
            }
            if !table.is_empty() {
                blocks.push(Block::Table(std::mem::take(table)));
            }
        };
    for line in markdown.lines() {
        let line = line.trim();
        if line.is_empty() {
            flush(&mut blocks, &mut paragraph, &mut table);
        } else if line.starts_with('#') {
            flush(&mut blocks, &mut paragraph, &mut table);
            blocks.push(Block::Heading(
                line.trim_start_matches('#').trim().replace('`', ""),
            ));
        } else if line.starts_with('|') {
            if !paragraph.is_empty() {
                flush(&mut blocks, &mut paragraph, &mut table);
            }
            let row = cells(line);
            if !is_rule(&row) {
                table.push(row);
            }
        } else {
            if !table.is_empty() {
                flush(&mut blocks, &mut paragraph, &mut table);
            }
            paragraph.push(line);
        }
    }
    flush(&mut blocks, &mut paragraph, &mut table);
    blocks
}

pub fn show(ui: &mut Ui) {
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // The same left margin as the other screens.
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(8, 0))
                .show(ui, contents);
        });
}

fn contents(ui: &mut Ui) {
    ui.vertical_centered(|ui| {
        ui.add_space(24.0);
        ui.add(
            Image::new(egui::include_image!(
                "../../assets/brand/generated/app-icon-512.png"
            ))
            .fit_to_exact_size(vec2(96.0, 96.0)),
        );
        ui.add_space(8.0);
        heading(ui, "Rusty ASN.1");
        ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
        ui.label("An ASN.1 workbench written in Rust.");
        ui.add_space(16.0);
    });
    ui.separator();
    ui.add_space(8.0);
    for (index, block) in parse(NOTICE).into_iter().enumerate() {
        match block {
            Block::Heading(text) => {
                let color = ui.visuals().strong_text_color();
                ui.label(
                    RichText::new(text)
                        .font(egui::FontId::new(16.0, crate::fonts::semibold()))
                        .color(color),
                );
            }
            Block::Paragraph(text) => {
                ui.label(text);
            }
            Block::Table(rows) => {
                // Room for the cells: the width minus the two gaps between three columns and the scrollbar.
                let width = (ui.available_width() - 2.0 * 16.0 - 16.0).max(300.0);
                let (first, second) = (width * 0.2, width * 0.27);
                let last = width - first - second;
                // One id per table: two grids with the same id clash.
                Grid::new(("notice_table", index))
                    .striped(true)
                    .spacing(vec2(16.0, 6.0))
                    .show(ui, |ui| {
                        for (r, row) in rows.iter().enumerate() {
                            for (c, cell) in row.iter().enumerate() {
                                let text = if r == 0 {
                                    RichText::new(cell)
                                        .font(egui::FontId::new(13.0, crate::fonts::semibold()))
                                        .color(ui.visuals().weak_text_color())
                                } else {
                                    RichText::new(cell)
                                };
                                let max = match c {
                                    0 => first,
                                    1 => second,
                                    _ => last,
                                };
                                ui.scope(|ui| {
                                    ui.set_max_width(max);
                                    ui.add(egui::Label::new(text).wrap());
                                });
                            }
                            ui.end_row();
                        }
                    });
            }
        }
        ui.add_space(8.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_parses_into_heading_table_and_paragraphs() {
        let blocks = parse(NOTICE);
        assert!(matches!(blocks[0], Block::Heading(_)));
        let table = blocks
            .iter()
            .find_map(|b| {
                if let Block::Table(t) = b {
                    Some(t)
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(table[0][0], "Item");
        assert!(table.iter().all(|r| !is_rule(r)));
        assert!(table.iter().flatten().all(|c| !c.contains('`')));
    }
}
