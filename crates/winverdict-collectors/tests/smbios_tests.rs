#[cfg(windows)]
mod smbios_parser_tests {
    use winverdict_collectors::memory::parse_smbios_table_bytes;

    /// Builds a minimal valid raw SMBIOS buffer containing two Type 17 entries:
    /// one populated 16 GB DDR5 DIMM (rated 6000, configured 4800) and one empty slot.
    fn build_sample_smbios() -> Vec<u8> {
        let mut table = Vec::new();

        // Entry 1: Type 17, length 0x22 (34 bytes), populated 16384 MB DDR5
        let mut d1 = vec![0u8; 0x22];
        d1[0] = 17; // Type 17 (Memory Device)
        d1[1] = 0x22; // Length
        d1[0x0C..0x0E].copy_from_slice(&16384u16.to_le_bytes()); // Size: 16384 MB
        d1[0x10] = 1; // Device Locator string #1
        d1[0x11] = 2; // Bank Locator string #2
        d1[0x12] = 0x22; // DDR5
        d1[0x15..0x17].copy_from_slice(&6000u16.to_le_bytes()); // Rated 6000 MT/s
        d1[0x17] = 3; // Manufacturer string #3
        d1[0x20..0x22].copy_from_slice(&4800u16.to_le_bytes()); // Configured 4800 MT/s
        table.extend_from_slice(&d1);
        table.extend_from_slice(b"DIMM_A2\0BANK 0\0Crucial\0\0");

        // Entry 2: Type 17, empty slot (size = 0)
        let mut d2 = vec![0u8; 0x22];
        d2[0] = 17;
        d2[1] = 0x22;
        d2[0x0C..0x0E].copy_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&d2);
        table.extend_from_slice(b"\0\0");

        // End of table (Type 127)
        table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);

        let mut raw = vec![0u8; 8];
        raw[1] = 3; // Major 3
        raw[2] = 4; // Minor 4
        raw[4..8].copy_from_slice(&(table.len() as u32).to_le_bytes());
        raw.extend_from_slice(&table);
        raw
    }

    #[test]
    fn parses_type17_dimms_and_empty_slots() {
        let raw = build_sample_smbios();
        let (slots, dimms) = parse_smbios_table_bytes(&raw);
        assert_eq!(slots, Some(2));
        assert_eq!(dimms.len(), 1);
        assert_eq!(dimms[0].device_locator, "DIMM_A2");
        assert_eq!(dimms[0].bank_locator, "BANK 0");
        assert_eq!(dimms[0].manufacturer, "Crucial");
        assert_eq!(dimms[0].size_mb, 16384);
        assert_eq!(dimms[0].memory_type, "DDR5");
        assert_eq!(dimms[0].rated_speed_mts, Some(6000));
        assert_eq!(dimms[0].configured_speed_mts, Some(4800));
    }

    #[test]
    fn malformed_smbios_buffer_never_panics() {
        assert_eq!(parse_smbios_table_bytes(&[]), (None, vec![]));
        assert_eq!(parse_smbios_table_bytes(&[1, 2, 3]), (None, vec![]));
        assert_eq!(
            parse_smbios_table_bytes(&[0, 3, 0, 0, 99, 0, 0, 0, 17, 2]),
            (None, vec![])
        );
    }
}
