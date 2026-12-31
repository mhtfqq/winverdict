//! Fixed allowlist of Windows Settings pages WinVerdict may open.

pub const SETTINGS_URIS: &[&str] = &[
    "ms-settings:about",
    "ms-settings:appsfeatures",
    "ms-settings:batterysaver",
    "ms-settings:batterysaver-usagedetails",
    "ms-settings:display-advanced",
    "ms-settings:display-advancedgraphics",
    "ms-settings:disksandvolumes",
    "ms-settings:network-status",
    "ms-settings:powersleep",
    "ms-settings:startupapps",
    "ms-settings:storagesense",
    "ms-settings:windowsupdate",
    "windowsdefender://coreisolation",
];

/// Exact match only: no query strings, fragments or other suffixes.
pub fn is_allowed_settings_uri(uri: &str) -> bool {
    SETTINGS_URIS.contains(&uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_uris_are_allowed() {
        assert!(is_allowed_settings_uri("ms-settings:startupapps"));
        for bad in [
            "ms-settings:startupapps?x=1",
            "ms-settings:network-proxy",
            "windowsdefender://threat",
            "https://example.com",
            "MS-SETTINGS:STARTUPAPPS",
            "",
        ] {
            assert!(!is_allowed_settings_uri(bad), "{bad}");
        }
    }
}
