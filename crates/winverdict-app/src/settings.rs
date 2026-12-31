//! User preferences in `%LOCALAPPDATA%\WinVerdict\settings.json`.

use serde::Serialize;
use serde_json::Value;
use std::io;
use std::path::{Path, PathBuf};
use winverdict_core::Locale;
use winverdict_core::fsutil::{app_data_dir, atomic_write, read_to_string_limited};
use winverdict_engine::history::DEFAULT_RETENTION;

const MAX_SETTINGS_BYTES: u64 = 64 * 1024;

/// Selectable history lengths; 0 turns recording off.
pub const RETENTION_CHOICES: [usize; 4] = [0, 10, DEFAULT_RETENTION, 90];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Settings {
    pub language: Locale,
    pub dark_mode: bool,
    pub history_retention: usize,
    /// Closing or minimizing the window keeps the app in the notification area.
    pub tray_enabled: bool,
    pub tray_notifications: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: Locale::En,
            dark_mode: true,
            history_retention: DEFAULT_RETENTION,
            tray_enabled: false,
            tray_notifications: false,
        }
    }
}

impl Settings {
    pub fn default_path() -> Option<PathBuf> {
        app_data_dir().map(|dir| dir.join("settings.json"))
    }

    /// Reads settings field by field, so one unknown value does not reset the others.
    pub fn load(path: &Path) -> Self {
        let mut settings = Self::default();
        let Some(Value::Object(stored)) = read_to_string_limited(path, MAX_SETTINGS_BYTES)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
        else {
            return settings;
        };
        if let Some(locale) = stored
            .get("language")
            .and_then(Value::as_str)
            .and_then(Locale::from_code)
        {
            settings.language = locale;
        }
        for (key, field) in [
            ("dark_mode", &mut settings.dark_mode),
            ("tray_enabled", &mut settings.tray_enabled),
            ("tray_notifications", &mut settings.tray_notifications),
        ] {
            if let Some(value) = stored.get(key).and_then(Value::as_bool) {
                *field = value;
            }
        }
        if let Some(count) = stored.get("history_retention").and_then(Value::as_u64) {
            settings.history_retention = usize::try_from(count).unwrap_or(1000).min(1000);
        }
        settings
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        atomic_write(path, &serde_json::to_vec_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!(
                "winverdict_settings_{name}_{}.json",
                std::process::id()
            )))
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn settings_round_trip() {
        let file = TempFile::new("round_trip");
        let settings = Settings {
            language: Locale::Th,
            dark_mode: false,
            history_retention: 90,
            tray_enabled: true,
            tray_notifications: true,
        };
        settings.save(&file.0).unwrap();
        assert_eq!(Settings::load(&file.0), settings);
    }

    #[test]
    fn unknown_values_only_affect_their_own_field() {
        let file = TempFile::new("partial");
        assert_eq!(Settings::load(&file.0), Settings::default());

        let text = r#"{"language":"xx","dark_mode":false,"history_retention":-4,"future":[1]}"#;
        std::fs::write(&file.0, text).unwrap();
        assert_eq!(
            Settings::load(&file.0),
            Settings {
                dark_mode: false,
                ..Default::default()
            }
        );

        std::fs::write(&file.0, "{broken").unwrap();
        assert_eq!(Settings::load(&file.0), Settings::default());
    }
}
