//! Bundled typefaces: Inter (proportional, semibold) and JetBrains Mono.

use egui::{FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut add = |name: &str, bytes: &'static [u8]| {
        fonts
            .font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
    };
    add(
        "Inter-Regular",
        include_bytes!("../../assets/fonts/Inter-Regular.ttf"),
    );
    add(
        "Inter-SemiBold",
        include_bytes!("../../assets/fonts/Inter-SemiBold.ttf"),
    );
    add(
        "JetBrainsMono-Regular",
        include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf"),
    );

    // Keep egui's defaults behind ours as fallbacks for missing glyphs.
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "Inter-Regular".into());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "JetBrainsMono-Regular".into());
    let mut semibold = vec!["Inter-SemiBold".to_owned()];
    semibold.extend(fonts.families[&FontFamily::Proportional].iter().cloned());
    fonts
        .families
        .insert(FontFamily::Name("semibold".into()), semibold);
    ctx.set_fonts(fonts);
}

/// The semibold family used for headings and the wordmark.
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}
