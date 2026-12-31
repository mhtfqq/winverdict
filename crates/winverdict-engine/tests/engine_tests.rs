use chrono::Utc;
use std::collections::BTreeSet;
use winverdict_core::{
    AppReliabilityCluster, AuditReport, BootDegradationEvent, BootTelemetry, BugCheck,
    CpuTelemetry, DisplayModeInfo, Finding, FindingKey, GpuAdapterInfo, GpuTelemetry,
    KernelCrashEvent, KernelTelemetry, Locale, MemoryDimmInfo, MemoryTelemetry, MetricKind,
    NetworkAdapterInfo, NetworkReliabilityTelemetry, PhysicalDriveInfo, PowerTelemetry,
    PrivilegeLevel, ProbeOutcome, ProbeStatus, ProcessResourceOutlier, ProcessSample,
    ProcessTelemetry, ReclaimableBucket, SNAPSHOT_SCHEMA_VERSION, ScheduledTaskEntry, ServiceEntry,
    Severity, ShellExtensionEntry, ShellExtensionKind, StartupItem, StartupSource,
    StorageTelemetry, SystemIdentity, TelemetrySnapshot, VerdictBand, VolumeInfo,
};
use winverdict_engine::{
    ExportOptions, HistoryEntry, HistoryStore, compare_reports, evaluate_snapshot, export_html,
    export_json, export_markdown, summary_markdown,
};

const GB: u64 = 1024 * 1024 * 1024;

fn healthy_snapshot() -> TelemetrySnapshot {
    TelemetrySnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        captured_at: Utc::now(),
        elevated: true,
        quick_mode: Some(true),
        system: SystemIdentity {
            computer_name: "DEV-WORKSTATION".to_string(),
            username: "alex_dev".to_string(),
            os_name: "Windows 11 Pro".to_string(),
            os_build: "24H2 (Build 26100.1)".to_string(),
            architecture: "x86_64".to_string(),
            uptime_seconds: 3600,
        },
        boot: ProbeOutcome::ok(
            BootTelemetry {
                last_boot_total_ms: Some(14_200),
                main_path_boot_ms: Some(8_100),
                post_boot_ms: Some(6_100),
                last_boot_time: Some(Utc::now()),
                boot_degradations: vec![],
                startup_items: vec![StartupItem {
                    name: "SecurityHealth".to_string(),
                    command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
                    source: StartupSource::HklmRun,
                    enabled: true,
                }],
                third_party_auto_services: vec![],
                scheduled_tasks: vec![],
                shell_extensions: vec![],
            },
            120,
            PrivilegeLevel::Standard,
        ),
        cpu: ProbeOutcome::ok(
            CpuTelemetry {
                brand_name: "AMD Ryzen 9 7950X".to_string(),
                physical_cores: 16,
                logical_processors: 32,
                performance_cores: None,
                efficiency_cores: None,
                numa_nodes: 1,
                current_mhz: Some(4500),
                max_mhz: Some(4500),
                mhz_limit: Some(4500),
                worst_core_limit_pct: None,
                utilization_pct: Some(5.2),
                pct_max_frequency: Some(100.0),
                processor_queue_length: Some(1.0),
                context_switches_per_sec: Some(12_000.0),
                vbs_enabled: Some(false),
                hvci_enabled: Some(false),
            },
            450,
            PrivilegeLevel::Standard,
        ),
        memory: ProbeOutcome::ok(
            MemoryTelemetry {
                total_physical_bytes: 32 * 1024 * 1024 * 1024,
                available_physical_bytes: 22 * 1024 * 1024 * 1024,
                memory_load_pct: 31,
                commit_total_bytes: 12 * 1024 * 1024 * 1024,
                commit_limit_bytes: 38 * 1024 * 1024 * 1024,
                kernel_paged_bytes: 400 * 1024 * 1024,
                kernel_nonpaged_bytes: 350 * 1024 * 1024,
                system_handle_count: 85_000,
                system_process_count: 145,
                page_reads_per_sec: Some(0.5),
                pages_input_per_sec: Some(1.2),
                modified_page_list_bytes: Some(120 * 1024 * 1024),
                total_dimm_slots: Some(4),
                smbios_dimms: vec![
                    MemoryDimmInfo {
                        device_locator: "DIMM_A2".to_string(),
                        bank_locator: "BANK 0".to_string(),
                        size_mb: 16384,
                        rated_speed_mts: Some(6000),
                        configured_speed_mts: Some(6000),
                        memory_type: "DDR5".to_string(),
                        manufacturer: "G.Skill".to_string(),
                    },
                    MemoryDimmInfo {
                        device_locator: "DIMM_B2".to_string(),
                        bank_locator: "BANK 1".to_string(),
                        size_mb: 16384,
                        rated_speed_mts: Some(6000),
                        configured_speed_mts: Some(6000),
                        memory_type: "DDR5".to_string(),
                        manufacturer: "G.Skill".to_string(),
                    },
                ],
                handle_outliers: vec![],
            },
            460,
            PrivilegeLevel::Standard,
        ),
        process: ProbeOutcome::ok(
            ProcessTelemetry {
                sample_duration_ms: 2000,
                total_processes_seen: 145,
                accessible_processes: 140,
                processes: vec![ProcessSample {
                    pid: 1234,
                    name: "explorer.exe".to_string(),
                    path: Some(r"C:\Windows\explorer.exe".to_string()),
                    cpu_pct: 0.4,
                    working_set_bytes: 120 * 1024 * 1024,
                    private_bytes: 90 * 1024 * 1024,
                    io_read_bytes_per_sec: 1024.0,
                    io_write_bytes_per_sec: 512.0,
                    handle_count: 1400,
                    gdi_objects: 220,
                    user_objects: 180,
                    eco_qos_enabled: Some(false),
                }],
            },
            2050,
            PrivilegeLevel::Standard,
        ),
        storage: ProbeOutcome::ok(
            StorageTelemetry {
                volumes: vec![VolumeInfo {
                    mount_point: r"C:\".to_string(),
                    label: "System".to_string(),
                    filesystem: "NTFS".to_string(),
                    total_bytes: 1000 * 1024 * 1024 * 1024,
                    free_bytes: 540 * 1024 * 1024 * 1024,
                    is_os_volume: true,
                    is_dev_drive: false,
                }],
                physical_drives: vec![PhysicalDriveInfo {
                    drive_index: 0,
                    model: "Samsung 990 PRO".to_string(),
                    bus_type: "NVMe".to_string(),
                    is_os_drive: true,
                    incurs_seek_penalty: Some(false),
                    trim_supported: Some(true),
                    temperature_celsius: Some(41),
                    temperature_needs_admin: false,
                    avg_read_latency_ms: Some(0.4),
                    avg_write_latency_ms: Some(0.5),
                    avg_queue_length: Some(0.1),
                    disk_time_pct: Some(2.0),
                }],
                reclaimable_buckets: vec![ReclaimableBucket {
                    category: "User Temporary Files".to_string(),
                    path: r"C:\Users\alex_dev\AppData\Local\Temp".to_string(),
                    total_bytes: 250 * 1024 * 1024,
                    file_count: 42,
                    oldest_file_days: Some(3),
                    safe_to_clean: true,
                }],
                trim_global_disabled: Some(false),
            },
            600,
            PrivilegeLevel::Standard,
        ),
        kernel: ProbeOutcome::ok(
            KernelTelemetry {
                dpc_time_pct: Some(0.3),
                interrupt_time_pct: Some(0.2),
                dpcs_queued_per_sec: Some(1800.0),
                timer_min_res_ms: Some(15.625),
                timer_max_res_ms: Some(0.5),
                timer_current_res_ms: Some(15.625),
                loaded_driver_count: 195,
                whea_error_count_30d: 0,
                whea_corrected_count_30d: 0,
                unexpected_shutdown_count_30d: 0,
                bugcheck_count_30d: 0,
                minidump_count_30d: 0,
                live_kernel_report_count_30d: 0,
                recent_kernel_events: vec![],
            },
            420,
            PrivilegeLevel::Standard,
        ),
        gpu: ProbeOutcome::ok(
            GpuTelemetry {
                adapters: vec![GpuAdapterInfo {
                    name: "NVIDIA GeForce RTX 4080".to_string(),
                    vendor_id: 0x10DE,
                    device_id: 0x2704,
                    dedicated_vram_bytes: 16 * 1024 * 1024 * 1024,
                    shared_system_memory_bytes: 16 * 1024 * 1024 * 1024,
                    local_usage_bytes: 1_200 * 1024 * 1024,
                    local_budget_bytes: 15_000 * 1024 * 1024,
                    non_local_usage_bytes: 64 * 1024 * 1024,
                    non_local_budget_bytes: 15_000 * 1024 * 1024,
                }],
                displays: vec![DisplayModeInfo {
                    device_name: r"\\.\DISPLAY1".to_string(),
                    monitor_name: "LG UltraGear 27".to_string(),
                    is_primary: true,
                    width: 2560,
                    height: 1440,
                    current_refresh_hz: 165,
                    max_supported_refresh_hz: 165,
                }],
                hags_enabled: Some(true),
                tdr_reset_count_30d: 0,
                dwm_private_bytes: Some(110 * 1024 * 1024),
                dwm_working_set_bytes: Some(150 * 1024 * 1024),
            },
            50,
            PrivilegeLevel::Standard,
        ),
        power: ProbeOutcome::ok(
            PowerTelemetry {
                active_scheme_name: "Balanced".to_string(),
                active_scheme_guid: "381b4222-f694-41f0-9685-ff5bb260df2e".to_string(),
                on_ac_power: Some(true),
                battery_present: false,
                ..Default::default()
            },
            40,
            PrivilegeLevel::Standard,
        ),
        network_reliability: ProbeOutcome::ok(
            NetworkReliabilityTelemetry {
                adapters: vec![NetworkAdapterInfo {
                    alias: "Ethernet".to_string(),
                    description: "Intel I226-V".to_string(),
                    is_up: true,
                    is_wireless: false,
                    link_speed_mbps: 2500,
                    in_errors: 0,
                    in_discards: 0,
                    out_errors: 0,
                    out_discards: 0,
                    in_packets: Some(9_000_000),
                    out_packets: Some(4_000_000),
                }],
                active_tcp_connections: 34,
                network_bytes_per_sec: Some(45_000.0),
                disk_error_events_14d: 0,
                app_reliability_clusters: vec![],
                defender_cpu_pct: Some(0.2),
                defender_io_bytes_per_sec: Some(1024.0),
                wsl_memory_bytes: None,
                wslconfig_exists: false,
                wslconfig_memory_cap: None,
                wslconfig_auto_reclaim: None,
            },
            400,
            PrivilegeLevel::Standard,
        ),
    }
}

#[test]
fn healthy_system_scores_100_across_all_9_domains() {
    let report = evaluate_snapshot(healthy_snapshot(), "0.2.0");
    assert_eq!(report.overall_score, 100);
    assert!(report.findings.is_empty());
    assert_eq!(report.domain_scores.len(), 9);
    for ds in &report.domain_scores {
        assert_eq!(ds.status, ProbeStatus::Ok);
        assert_eq!(ds.score, Some(100));
    }
}

#[test]
fn degraded_system_triggers_all_v01_and_v02_rules_and_diff_tracks_recovery() {
    let mut bad = healthy_snapshot();

    // v0.1 Core rules
    let boot = bad.boot.data.as_mut().unwrap();
    boot.last_boot_total_ms = Some(72_000);
    boot.boot_degradations.push(BootDegradationEvent {
        name: "HeavyUpdater.exe".to_string(),
        path: Some(r"C:\Program Files\Heavy\HeavyUpdater.exe".to_string()),
        total_time_ms: 9_000,
        degradation_ms: 4_200,
        timestamp: Some(Utc::now()),
    });
    for i in 0..12 {
        boot.third_party_auto_services.push(ServiceEntry {
            service_name: format!("Svc{i}"),
            display_name: format!("Third Party Service {i}"),
            binary_path: format!(r"C:\Program Files\App{i}\svc.exe"),
            running: true,
        });
    }
    boot.scheduled_tasks.push(ScheduledTaskEntry {
        name: "FastPoll".to_string(),
        path: r"\Vendor\FastPoll".to_string(),
        trigger_summary: "Repeats every 5m".to_string(),
        repeat_interval_minutes: Some(5),
        command: r"C:\Program Files\Vendor\poll.exe".to_string(),
        enabled: true,
    });

    let cpu = bad.cpu.data.as_mut().unwrap();
    cpu.mhz_limit = Some(2000);
    cpu.vbs_enabled = Some(true);

    let mem = bad.memory.data.as_mut().unwrap();
    mem.available_physical_bytes = 1_500 * 1024 * 1024;
    mem.page_reads_per_sec = Some(140.0);
    mem.kernel_nonpaged_bytes = 2_400 * 1024 * 1024;
    mem.smbios_dimms.truncate(1);
    mem.handle_outliers.push(ProcessResourceOutlier {
        pid: 9999,
        name: "leaky.exe".to_string(),
        path: None,
        handle_count: 15_000,
        gdi_objects: 4_500,
        user_objects: 100,
    });

    let proc_tel = bad.process.data.as_mut().unwrap();
    proc_tel.processes.push(ProcessSample {
        pid: 4242,
        name: "indexer_hog.exe".to_string(),
        path: None,
        cpu_pct: 44.0,
        working_set_bytes: 900 * 1024 * 1024,
        private_bytes: 800 * 1024 * 1024,
        io_read_bytes_per_sec: 35.0 * 1024.0 * 1024.0,
        io_write_bytes_per_sec: 10.0 * 1024.0 * 1024.0,
        handle_count: 500,
        gdi_objects: 20,
        user_objects: 10,
        eco_qos_enabled: Some(false),
    });

    let stor = bad.storage.data.as_mut().unwrap();
    stor.physical_drives[0].incurs_seek_penalty = Some(true);
    stor.volumes[0].free_bytes = 50 * 1024 * 1024 * 1024;
    stor.reclaimable_buckets[0].total_bytes = 9 * 1024 * 1024 * 1024;

    // v0.2 Deep Scan rules
    let kern = bad.kernel.data.as_mut().unwrap();
    kern.dpc_time_pct = Some(9.5);
    kern.interrupt_time_pct = Some(4.2);
    kern.timer_current_res_ms = Some(0.5);
    kern.whea_error_count_30d = 2;

    let gpu = bad.gpu.data.as_mut().unwrap();
    gpu.adapters[0].local_usage_bytes = 14_600 * 1024 * 1024;
    gpu.adapters[0].non_local_usage_bytes = 2 * 1024 * 1024 * 1024;
    gpu.displays[0].current_refresh_hz = 60;
    gpu.tdr_reset_count_30d = 3;
    gpu.dwm_private_bytes = Some(850 * 1024 * 1024);

    let pwr = bad.power.data.as_mut().unwrap();
    pwr.active_scheme_name = "Power Saver".to_string();
    pwr.on_ac_power = Some(true);
    pwr.battery_present = true;
    pwr.health_pct = Some(58.0);
    pwr.discharge_rate_mw = Some(24_000);
    pwr.modern_standby_exits_7d = 34;

    let nr = bad.network_reliability.data.as_mut().unwrap();
    nr.adapters[0].link_speed_mbps = 100;
    nr.adapters[0].in_errors = 95;
    nr.disk_error_events_14d = 4;
    nr.app_reliability_clusters.push(AppReliabilityCluster {
        app_name: "crashy_helper.exe".to_string(),
        crash_count_14d: 7,
        hang_count_14d: 1,
        latest_timestamp: Some(Utc::now()),
    });
    nr.wsl_memory_bytes = Some(14 * 1024 * 1024 * 1024);
    nr.defender_cpu_pct = Some(18.0);

    let before_report = evaluate_snapshot(bad, "0.2.0");
    let after_report = evaluate_snapshot(healthy_snapshot(), "0.2.0");

    assert!(before_report.overall_score < 50);
    let ids: Vec<&str> = before_report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in [
        "BOOT-001", "BOOT-002", "BOOT-003", "BOOT-004", "CPU-001", "CPU-003", "MEM-001", "MEM-003",
        "MEM-004", "MEM-005", "PROC-001", "PROC-002", "STOR-001", "STOR-002", "STOR-005",
        "KERN-001", "KERN-002", "KERN-003", "GPU-001", "GPU-002", "GPU-003", "GPU-004", "PWR-001",
        "PWR-002", "PWR-003", "NET-001", "REL-001", "REL-002", "REL-003",
    ] {
        assert!(ids.contains(&expected), "Missing expected rule {expected}");
    }

    assert_eq!(before_report.findings[0].severity, Severity::Critical);

    let diff = compare_reports(&before_report, &after_report);
    assert!(diff.overall_score_after > diff.overall_score_before);
    assert!(!diff.resolved_findings.is_empty());
    assert!(diff.new_findings.is_empty());
    assert!(
        diff.metric_deltas
            .iter()
            .any(|m| m.label == "Kernel DPC + ISR Overhead" && m.improved())
    );
}

#[test]
fn v01_snapshot_without_v02_fields_deserializes_cleanly() {
    let report = evaluate_snapshot(healthy_snapshot(), "0.2.0");
    let mut val = serde_json::to_value(&report).unwrap();
    // Simulate a v0.1 JSON snapshot missing kernel/gpu/power/network_reliability keys
    let snap_obj = val.get_mut("snapshot").unwrap().as_object_mut().unwrap();
    snap_obj.remove("kernel");
    snap_obj.remove("gpu");
    snap_obj.remove("power");
    snap_obj.remove("network_reliability");

    let parsed: winverdict_core::AuditReport = serde_json::from_value(val).unwrap();
    assert_eq!(parsed.snapshot.kernel.status, ProbeStatus::Unsupported);
    assert_eq!(parsed.snapshot.gpu.status, ProbeStatus::Unsupported);
    assert_eq!(parsed.snapshot.power.status, ProbeStatus::Unsupported);
    assert_eq!(
        parsed.snapshot.network_reliability.status,
        ProbeStatus::Unsupported
    );
    assert_eq!(parsed.snapshot.boot.status, ProbeStatus::Ok);
}

#[test]
fn exporters_anonymize_username_and_computer_name() {
    let mut snapshot = healthy_snapshot();
    let boot = snapshot.boot.data.as_mut().unwrap();
    // Differs in case from the reported name, and an 8.3 short name.
    boot.startup_items[0].command =
        r#""C:\Users\Alex_Dev\app.exe" --log C:\Users\ALEX_D~1\log"#.to_string();
    snapshot.storage.data.as_mut().unwrap().volumes[0].label = "ALEX_DEV".to_string();
    snapshot.storage.data.as_mut().unwrap().reclaimable_buckets[0].total_bytes = 9 * GB;
    let report = evaluate_snapshot(snapshot, "1.1.0");

    let assert_clean = |text: &str| {
        let lower = text.to_lowercase();
        for secret in ["alex_d", "dev-workstation"] {
            assert!(!lower.contains(secret), "{secret} leaked:\n{text}");
        }
    };
    for locale in Locale::ALL {
        let opts = ExportOptions {
            anonymize: true,
            locale,
        };
        let md = export_markdown(&report, opts).unwrap();
        assert_clean(&md);
        assert!(md.contains("`<COMPUTER>`"));
        assert!(md.contains(r"C:\Users\<USER>\AppData"));

        let html = export_html(&report, opts).unwrap();
        assert_clean(&html);
        assert!(html.contains(r"C:\Users\&lt;USER&gt;\AppData"));
        assert!(!html.contains("<USER>"));

        assert_clean(&summary_markdown(&report, locale).unwrap());
        let json = export_json(&report, opts).unwrap();
        assert_clean(&json);
        let parsed: AuditReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.findings.len(), report.findings.len());
    }
}

#[test]
fn anonymized_reports_stay_readable_for_unfortunate_user_names() {
    // Every one of these is also an enum value or key somewhere in the report.
    for name in [
        "storage", "healthy", "ok", "process", "standard", "BOOT-001",
    ] {
        let mut snapshot = healthy_snapshot();
        snapshot.system.username = name.to_string();
        snapshot.boot.data.as_mut().unwrap().last_boot_total_ms = Some(45_000);
        let report = evaluate_snapshot(snapshot, "1.1.0");
        let opts = ExportOptions {
            anonymize: true,
            ..Default::default()
        };
        let parsed: AuditReport =
            serde_json::from_str(&export_json(&report, opts).unwrap()).unwrap();
        assert_eq!(parsed.findings[0].rule_id, "BOOT-001");
        assert_eq!(parsed.snapshot.system.username, "<USER>");
    }
}

#[test]
fn reports_are_localized_but_json_and_diff_are_not() {
    let mut snapshot = healthy_snapshot();
    snapshot.boot.data.as_mut().unwrap().last_boot_total_ms = Some(45_000);
    let report = evaluate_snapshot(snapshot, "1.1.0");
    let export = |locale| {
        let opts = ExportOptions {
            anonymize: false,
            locale,
        };
        (
            export_markdown(&report, opts).unwrap(),
            export_html(&report, opts).unwrap(),
            export_json(&report, opts).unwrap(),
        )
    };
    let [en, id, th] = Locale::ALL.map(export);
    assert!(en.0.contains("Slow Windows Boot Detected (45.0"));
    assert!(id.0.contains("Boot Windows Lambat Terdeteksi (45.0"));
    assert!(th.0.contains("Windows เริ่มระบบช้า"));
    assert!(!th.0.contains("Overall Verdict") && !th.0.contains("Recommendation"));
    assert!(en.1.contains("lang=\"en\"") && th.1.contains("lang=\"th\""));
    for text in [&en.0, &id.0, &th.0] {
        assert!(text.contains("`BOOT-001`"));
    }
    assert_eq!(en.2, id.2);
    assert_eq!(en.2, th.2);
}

#[test]
fn markdown_escapes_syntax_from_collected_data() {
    let mut snapshot = healthy_snapshot();
    snapshot.boot.note = Some("a|b\n<script>".to_string());
    snapshot.boot.status = ProbeStatus::Partial;
    let report = evaluate_snapshot(snapshot, "1.1.0");
    let md = export_markdown(&report, ExportOptions::default()).unwrap();
    assert!(md.contains(r"a\|b \<script>"));
    let html = export_html(&report, ExportOptions::default()).unwrap();
    assert!(!html.contains("<script>"));
}

fn finding<'a>(report: &'a AuditReport, variant: &str) -> Option<&'a Finding> {
    report.findings.iter().find(|f| f.variant == variant)
}

fn shell_ext(kind: ShellExtensionKind, n: usize) -> ShellExtensionEntry {
    ShellExtensionEntry {
        kind,
        name: format!("Ext{n}"),
        clsid: format!("{{{n:08}-0000-0000-0000-000000000000}}"),
        scopes: vec!["*".to_string()],
        dll_path: Some(format!(r"C:\Program Files\Ext{n}\ext.dll")),
        vendor: Some("Vendor Inc.".to_string()),
        third_party: true,
        dll_missing: false,
    }
}

#[test]
fn shell_extension_rule_covers_footprint_overlays_and_orphans() {
    let evaluate = |extensions: Vec<ShellExtensionEntry>| {
        let mut snapshot = healthy_snapshot();
        snapshot.boot.data.as_mut().unwrap().shell_extensions = extensions;
        evaluate_snapshot(snapshot, "1.1.0")
    };
    let menus = |count| (0..count).map(|n| shell_ext(ShellExtensionKind::ContextMenu, n));
    let overlays = |count| (0..count).map(|n| shell_ext(ShellExtensionKind::IconOverlay, n));

    assert!(
        evaluate(menus(9).chain(overlays(15)).collect())
            .findings
            .is_empty()
    );

    let report = evaluate(menus(10).chain(overlays(16)).collect());
    let menu = finding(&report, "SHELL-001/footprint").unwrap();
    assert_eq!(
        (menu.severity, menu.rule_id.as_str()),
        (Severity::Advisory, "SHELL-001")
    );
    assert_eq!(menu.params, ["10"]);
    assert!(finding(&report, "SHELL-001/overlay_slots").is_some());

    // Handlers shipped with Windows never count as third-party load.
    let microsoft = menus(30).map(|mut e| {
        e.third_party = false;
        e
    });
    assert!(evaluate(microsoft.collect()).findings.is_empty());

    let mut orphan = shell_ext(ShellExtensionKind::ContextMenu, 1);
    orphan.dll_missing = true;
    let report = evaluate(vec![orphan]);
    let finding = finding(&report, "SHELL-001/orphaned").unwrap();
    assert_eq!(
        (finding.severity, finding.score_impact),
        (Severity::Info, 0)
    );
    assert_eq!(report.overall_score, 100);
}

/// Applies `change` to a healthy snapshot and returns the resulting verdict keys.
fn verdicts(change: impl FnOnce(&mut TelemetrySnapshot)) -> Vec<String> {
    let mut snapshot = healthy_snapshot();
    change(&mut snapshot);
    evaluate_snapshot(snapshot, "1.1.0")
        .findings
        .into_iter()
        .map(|f| f.variant)
        .collect()
}

#[test]
fn known_false_positives_stay_quiet() {
    assert!(
        verdicts(|s| {
            // Large drive below 15% but with 400 GB left.
            let volume = &mut s.storage.data.as_mut().unwrap().volumes[0];
            volume.total_bytes = 8_000 * GB;
            volume.free_bytes = 400 * GB;
        })
        .is_empty()
    );
    assert!(
        verdicts(|s| {
            // Busy SSD with a deep queue but no added latency.
            let drive = &mut s.storage.data.as_mut().unwrap().physical_drives[0];
            drive.avg_queue_length = Some(9.0);
        })
        .is_empty()
    );
    assert!(
        verdicts(|s| {
            // Integrated GPU: tiny carve-out, everything else shared.
            let adapter = &mut s.gpu.data.as_mut().unwrap().adapters[0];
            adapter.dedicated_vram_bytes = GB / 8;
            adapter.local_budget_bytes = GB / 8;
            adapter.local_usage_bytes = GB / 8;
            adapter.non_local_usage_bytes = 3 * GB;
        })
        .is_empty()
    );
    assert!(
        verdicts(|s| {
            // Kernel pseudo-processes and VM workers are not leaking applications.
            for (pid, name) in [
                (4, "System"),
                (3000, "vmmemWSL"),
                (200, "Memory Compression"),
            ] {
                let processes = &mut s.process.data.as_mut().unwrap().processes;
                let mut p = processes[0].clone();
                p.pid = pid;
                p.name = name.to_string();
                p.private_bytes = 6 * GB;
                p.io_read_bytes_per_sec = 1e9;
                processes.push(p);
            }
        })
        .is_empty()
    );
    assert!(
        verdicts(|s| {
            // 95 errors among 13 million packets.
            s.network_reliability.data.as_mut().unwrap().adapters[0].in_errors = 95;
        })
        .is_empty()
    );
    assert!(
        verdicts(|s| {
            // The last recorded boot is stale because Windows stopped logging.
            let boot = s.boot.data.as_mut().unwrap();
            boot.last_boot_total_ms = Some(90_000);
            boot.last_boot_time = Some(s.captured_at - chrono::TimeDelta::days(200));
        })
        .is_empty()
    );
    assert!(
        verdicts(|s| {
            // P-core and E-core maxima differ although no core is limited.
            let cpu = s.cpu.data.as_mut().unwrap();
            cpu.mhz_limit = Some(2000);
            cpu.worst_core_limit_pct = Some(100.0);
        })
        .is_empty()
    );
}

#[test]
fn context_decides_between_problem_and_information() {
    let corrected = verdicts(|s| s.kernel.data.as_mut().unwrap().whea_corrected_count_30d = 3);
    assert_eq!(corrected, ["KERN-003/corrected"]);

    let slow_display = |on_ac| {
        let mut s = healthy_snapshot();
        s.gpu.data.as_mut().unwrap().displays[0].current_refresh_hz = 60;
        let power = s.power.data.as_mut().unwrap();
        power.battery_present = true;
        power.on_ac_power = Some(on_ac);
        evaluate_snapshot(s, "1.1.0").findings[0].severity
    };
    assert_eq!(slow_display(true), Severity::Warning);
    assert_eq!(slow_display(false), Severity::Info);

    // Windows translates plan names, so the GUID has to be enough.
    let localized_plan = verdicts(|s| {
        let power = s.power.data.as_mut().unwrap();
        power.active_scheme_name = "Höchstleistung".to_string();
        power.active_scheme_guid = "8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C".to_string();
        power.battery_present = true;
        power.on_ac_power = Some(false);
    });
    assert_eq!(localized_plan, ["PWR-001/performance_on_battery"]);
}

#[test]
fn boot_culprits_are_reported_once_per_application() {
    let mut snapshot = healthy_snapshot();
    let now = snapshot.captured_at;
    let event = |name: &str, ms, days| BootDegradationEvent {
        name: name.to_string(),
        path: None,
        total_time_ms: ms,
        degradation_ms: ms,
        timestamp: Some(now - chrono::TimeDelta::days(days)),
    };
    snapshot.boot.data.as_mut().unwrap().boot_degradations = vec![
        event("Slow.exe", 2_000, 1),
        event("slow.exe", 5_000, 2),
        event("Old.exe", 9_000, 90),
    ];
    let report = evaluate_snapshot(snapshot, "1.1.0");
    let culprits = finding(&report, "BOOT-002").unwrap();
    assert_eq!(culprits.evidence.len(), 1);
    assert!(culprits.title.starts_with("1 Application"));
    assert!(culprits.summary.contains("+5.0"), "{}", culprits.summary);
}

#[test]
fn a_critical_finding_prevents_a_healthy_verdict() {
    let mut snapshot = healthy_snapshot();
    snapshot.kernel.data.as_mut().unwrap().whea_error_count_30d = 1;
    let report = evaluate_snapshot(snapshot, "1.1.0");
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.overall_score, 89);
    assert_eq!(report.verdict_band, VerdictBand::MinorBottlenecks);
}

#[test]
fn a_report_without_any_data_is_not_healthy() {
    let mut snapshot = healthy_snapshot();
    snapshot.boot = ProbeOutcome::failed(1, "x");
    snapshot.cpu = ProbeOutcome::failed(1, "x");
    snapshot.memory = ProbeOutcome::failed(1, "x");
    snapshot.process = ProbeOutcome::failed(1, "x");
    snapshot.storage = ProbeOutcome::failed(1, "x");
    snapshot.kernel = ProbeOutcome::failed(1, "x");
    snapshot.gpu = ProbeOutcome::failed(1, "x");
    snapshot.power = ProbeOutcome::failed(1, "x");
    snapshot.network_reliability = ProbeOutcome::failed(1, "x");
    assert_eq!(evaluate_snapshot(snapshot, "1.1.0").overall_score, 0);
}

#[test]
fn diff_matches_problems_despite_changed_measurements() {
    let report = |boot_ms, free_c, free_d| {
        let mut s = healthy_snapshot();
        s.boot.data.as_mut().unwrap().last_boot_total_ms = Some(boot_ms);
        let volumes = &mut s.storage.data.as_mut().unwrap().volumes;
        let mut d = volumes[0].clone();
        d.mount_point = r"D:\".to_string();
        d.is_os_volume = false;
        volumes[0].free_bytes = free_c * GB;
        d.free_bytes = free_d * GB;
        volumes.push(d);
        evaluate_snapshot(s, "1.1.0")
    };
    let before = report(45_000, 90, 500);
    let after = report(38_000, 500, 90);
    let keys = |findings: &[Finding]| -> Vec<String> {
        findings
            .iter()
            .map(|f| format!("{}{}", f.rule_id, f.instance.as_deref().unwrap_or("")))
            .collect()
    };
    let diff = compare_reports(&before, &after);
    assert_eq!(keys(&diff.persisting_findings), ["BOOT-001"]);
    assert_eq!(keys(&diff.resolved_findings), [r"STOR-002C:\"]);
    assert_eq!(keys(&diff.new_findings), [r"STOR-002D:\"]);

    // Version 1.0 snapshots lack variant and instance.
    let mut old = before.clone();
    for f in &mut old.findings {
        f.variant.clear();
        f.instance = None;
    }
    let diff = compare_reports(&old, &after);
    assert!(diff.new_findings.is_empty() && diff.resolved_findings.is_empty());
}

#[test]
fn reclaimable_delta_is_comparable_between_scan_modes() {
    let report = |quick: Option<bool>, npm_gb| {
        let mut s = healthy_snapshot();
        s.quick_mode = quick;
        let buckets = &mut s.storage.data.as_mut().unwrap().reclaimable_buckets;
        buckets[0].total_bytes = 2 * GB;
        if npm_gb > 0 {
            let mut npm = buckets[0].clone();
            npm.category = "npm Cache".to_string();
            npm.total_bytes = npm_gb * GB;
            buckets.push(npm);
        }
        evaluate_snapshot(s, "1.1.0")
    };
    let after = |a: &AuditReport, b: &AuditReport| {
        compare_reports(a, b)
            .metric_deltas
            .into_iter()
            .find(|m| m.kind == MetricKind::ReclaimableStorage)
            .unwrap()
            .after
    };
    let quick = report(Some(true), 0);
    let full = report(Some(false), 7);
    assert_eq!(after(&quick, &full), 2.0);
    assert_eq!(after(&full, &full), 9.0);
    assert_eq!(after(&report(None, 0), &full), 2.0);
}

#[test]
fn every_rule_has_a_catalog_entry_and_every_entry_a_rule() {
    let rules: BTreeSet<&str> = winverdict_engine::rules::all_rules()
        .iter()
        .map(|r| r.rule_id())
        .collect();
    let catalog: BTreeSet<&str> = FindingKey::ALL.iter().map(|k| k.rule_id()).collect();
    assert_eq!(rules, catalog);
}

struct TempHistory(HistoryStore);

impl TempHistory {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("winverdict_history_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(HistoryStore::new(dir))
    }
}

impl Drop for TempHistory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.dir());
    }
}

fn history_entry(day: i64) -> HistoryEntry {
    let mut snapshot = healthy_snapshot();
    snapshot.captured_at =
        chrono::DateTime::from_timestamp(1_790_000_000 + day * 86_400, 0).unwrap();
    snapshot.boot.data.as_mut().unwrap().last_boot_time = None;
    snapshot.boot.data.as_mut().unwrap().last_boot_total_ms = Some(31_000 + day as u64);
    snapshot.power.data.as_mut().unwrap().health_pct = Some(81.5);
    HistoryEntry::from_report(&evaluate_snapshot(snapshot, "1.1.0"))
}

#[test]
fn history_round_trips_and_keeps_only_the_newest_scans() {
    let history = TempHistory::new("retention");
    let store = &history.0;
    assert!(store.load().is_empty());

    for day in [3, 1, 4, 2, 5] {
        store.record(&history_entry(day), 3).unwrap();
    }
    let loaded = store.load();
    assert_eq!(loaded, [3, 4, 5].map(history_entry));
    assert_eq!(loaded[0].boot_duration_ms, Some(31_003));
    assert_eq!(loaded[0].battery_health_pct, Some(81.5));
    assert_eq!(loaded[0].reclaimable_bytes, Some(250 * 1024 * 1024));
    assert_eq!(
        loaded[0].findings[0],
        ("BOOT-001".to_string(), Severity::Warning)
    );

    store.prune(1).unwrap();
    assert_eq!(store.load().len(), 1);
    store.record(&history_entry(9), 0).unwrap();
    assert_eq!(store.load().len(), 1, "retention 0 records nothing");
}

#[test]
fn history_skips_damaged_files_and_never_touches_foreign_ones() {
    let history = TempHistory::new("damaged");
    let store = &history.0;
    store.record(&history_entry(1), 30).unwrap();
    std::fs::write(store.dir().join("scan-20200101T000000000Z.json"), "{oops").unwrap();
    std::fs::write(store.dir().join("notes.txt"), "mine").unwrap();
    assert_eq!(store.load().len(), 1);
    store.clear().unwrap();
    let left: Vec<_> = std::fs::read_dir(store.dir()).unwrap().flatten().collect();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].file_name(), "notes.txt");
}

#[test]
fn history_contains_no_personal_data() {
    let json = serde_json::to_string(&history_entry(1)).unwrap();
    assert!(!json.contains("alex_dev") && !json.contains("DEV-WORKSTATION"));
    assert!(json.len() < 2_000);
}

#[test]
fn crash_finding_names_the_stop_code_and_the_graphics_card() {
    let mut snapshot = healthy_snapshot();
    let captured_at = snapshot.captured_at;
    let kernel = snapshot.kernel.data.as_mut().unwrap();
    let crash = |event_id, device| KernelCrashEvent {
        provider: "test".to_string(),
        event_id,
        timestamp: Some(captured_at),
        summary: String::new(),
        bug_check: Some(BugCheck {
            code: 0x113,
            parameters: vec![0x19, 2, 0x10DE, device],
        }),
    };
    kernel.bugcheck_count_30d = 1;
    kernel.unexpected_shutdown_count_30d = 1;
    kernel.recent_kernel_events = vec![crash(1001, 0x2704), crash(41, 0x2704)];
    let find = |snapshot: &TelemetrySnapshot| {
        let report = evaluate_snapshot(snapshot.clone(), "test");
        let mut found = report
            .findings
            .into_iter()
            .filter(|f| f.rule_id == "KERN-003");
        (found.next().unwrap(), found.count())
    };
    let (finding, others) = find(&snapshot);
    assert_eq!(others, 0);
    let title = Locale::En.finding_title(&finding);
    assert!(
        title.contains("0x113 VIDEO_DXGKRNL_FATAL_ERROR, NVIDIA GeForce RTX 4080"),
        "{title}"
    );
    let codes = |f: &Finding| {
        serde_json::to_string(f)
            .unwrap()
            .matches("Stop code")
            .count()
    };
    assert_eq!(codes(&finding), 1);

    // Another card, and only event 41.
    let kernel = snapshot.kernel.data.as_mut().unwrap();
    kernel.bugcheck_count_30d = 0;
    kernel.recent_kernel_events = vec![crash(41, 0x1C8D)];
    let title = Locale::En.finding_title(&find(&snapshot).0);
    assert!(
        title.contains("0x113") && !title.contains("NVIDIA"),
        "{title}"
    );
}
