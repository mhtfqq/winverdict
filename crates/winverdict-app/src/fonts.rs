//! Thai glyphs come from a font that ships with Windows, which keeps the executable small.

use egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;
use std::sync::Arc;

/// In order of preference. Segoe UI has no Thai glyphs on every edition but beats nothing.
const CANDIDATES: [&str; 3] = ["leelawui.ttf", "tahoma.ttf", "segoeui.ttf"];
const FALLBACK_NAME: &str = "windows-thai";

/// egui's default fonts, followed by the first Thai-capable Windows font that can be read.
pub fn definitions(fonts_dir: &Path) -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let Some(bytes) = CANDIDATES
        .iter()
        .find_map(|name| std::fs::read(fonts_dir.join(name)).ok())
    else {
        tracing::warn!("no Thai font found in {}", fonts_dir.display());
        return fonts;
    };
    fonts.font_data.insert(
        FALLBACK_NAME.to_string(),
        Arc::new(FontData::from_owned(bytes)),
    );
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push(FALLBACK_NAME.to_string());
    }
    fonts
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use egui::FontId;
    use egui::epaint::text::{Fonts, TextOptions};
    use winverdict_core::{FindingKey, Locale, Msg};

    #[test]
    fn every_translated_text_has_glyphs() {
        let dir = winverdict_collectors::windows_dir().join("Fonts");
        let mut fonts = Fonts::new(TextOptions::default(), definitions(&dir));
        let mut fonts = fonts.with_pixels_per_point(1.0);
        let messages = Msg::ALL.iter().map(|m| (format!("{m:?}"), *m));
        for (name, msg) in messages {
            for locale in Locale::ALL {
                for font in [FontId::proportional(14.0), FontId::monospace(14.0)] {
                    assert_glyphs(&mut |t| fonts.has_glyphs(&font, t), &name, msg.text(locale));
                }
            }
        }
        for key in FindingKey::ALL {
            for part in [
                FindingKey::title,
                FindingKey::summary,
                FindingKey::recommendation,
            ] {
                for locale in Locale::ALL {
                    let font = FontId::proportional(14.0);
                    let text = part(*key, locale);
                    assert_glyphs(&mut |t| fonts.has_glyphs(&font, t), key.as_str(), text);
                }
            }
        }
    }

    fn assert_glyphs(has: &mut dyn FnMut(&str) -> bool, name: &str, text: &str) {
        for ch in text.chars() {
            assert!(has(&ch.to_string()), "{name}: no glyph for {ch:?}");
        }
    }

    #[test]
    fn missing_fonts_keep_the_defaults() {
        let fonts = definitions(Path::new(r"C:\does-not-exist"));
        assert_eq!(fonts, FontDefinitions::default());
    }
}
