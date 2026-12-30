#[cfg(windows)]
mod wslconfig_parser_tests {
    use winverdict_collectors::network_reliability::parse_wslconfig_str;
    use winverdict_core::NetworkReliabilityTelemetry;

    #[test]
    fn parses_memory_cap_and_auto_reclaim() {
        let sample = r#"
# User WSL2 tuning
[wsl2]
memory=8GB # cap RAM
processors=6

[experimental]
autoMemoryReclaim = gradual
"#;
        let mut tel = NetworkReliabilityTelemetry::default();
        parse_wslconfig_str(sample, &mut tel);
        assert_eq!(tel.wslconfig_memory_cap.as_deref(), Some("8GB"));
        assert_eq!(tel.wslconfig_auto_reclaim.as_deref(), Some("gradual"));
    }

    #[test]
    fn handles_empty_or_comment_only_wslconfig() {
        let mut tel = NetworkReliabilityTelemetry::default();
        parse_wslconfig_str("# nothing configured\n[wsl2]\n", &mut tel);
        assert_eq!(tel.wslconfig_memory_cap, None);
        assert_eq!(tel.wslconfig_auto_reclaim, None);
    }
}
