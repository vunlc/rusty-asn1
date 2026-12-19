//! The "Patina" palette and how it is applied on top of egui's default visuals.

use egui::Color32;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemePref {
    #[default]
    System,
    Light,
    Dark,
}

/// Brand and semantic colours. Hex values come from `assets/README.md`.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub rust: Color32,
    pub steel: Color32,
    pub verdigris: Color32,
    pub brass: Color32,
    pub bluing: Color32,
    pub teal: Color32,
    pub slate: Color32,
    pub pewter: Color32,
    pub crimson: Color32,
    pub iron: Color32,
}

impl Palette {
    pub const PATINA: Palette = Palette {
        rust: Color32::from_rgb(0xC8, 0x51, 0x2B),
        steel: Color32::from_rgb(0x4F, 0x74, 0xA8),
        verdigris: Color32::from_rgb(0x2E, 0x93, 0x7F),
        brass: Color32::from_rgb(0xB9, 0x8A, 0x26),
        bluing: Color32::from_rgb(0x74, 0x61, 0xB5),
        teal: Color32::from_rgb(0x23, 0x7A, 0x8A),
        slate: Color32::from_rgb(0x5E, 0x6B, 0x80),
        pewter: Color32::from_rgb(0x8A, 0x93, 0xA3),
        crimson: Color32::from_rgb(0xCF, 0x3A, 0x4C),
        iron: Color32::from_rgb(0x1A, 0x1F, 0x29),
    };
}

/// Apply the theme preference and the Patina accents to both egui styles.
pub fn apply(ctx: &egui::Context, pref: ThemePref) {
    ctx.set_theme(match pref {
        ThemePref::System => egui::ThemePreference::System,
        ThemePref::Light => egui::ThemePreference::Light,
        ThemePref::Dark => egui::ThemePreference::Dark,
    });
    let p = Palette::PATINA;
    ctx.all_styles_mut(|style| {
        let v = &mut style.visuals;
        v.selection.bg_fill = p.steel;
        v.selection.stroke = egui::Stroke::new(1.0, Color32::WHITE);
        v.hyperlink_color = p.teal;
        v.error_fg_color = p.crimson;
        v.warn_fg_color = p.brass;
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
    });
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.visuals.panel_fill = p.iron;
    });
}

/// Background tints for tag, length and value bytes.
pub fn tlv_tints(dark: bool) -> [Color32; 3] {
    let a = if dark { 90 } else { 64 };
    let p = Palette::PATINA;
    [p.rust, p.steel, p.verdigris].map(|c| Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a))
}

/// The current foreground (text) colour.
pub fn fg(ctx: &egui::Context) -> Color32 {
    ctx.global_style().visuals.text_color()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tints_use_theme_alpha() {
        assert_eq!(
            tlv_tints(false)[0],
            Color32::from_rgba_unmultiplied(0xC8, 0x51, 0x2B, 64)
        );
        assert_eq!(tlv_tints(true)[2].a(), 90);
    }
}
