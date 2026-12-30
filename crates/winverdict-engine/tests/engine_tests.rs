use chrono::Utc;
use winverdict_core::{
    BootDegradationEvent, BootTelemetry, CpuTelemetry, Domain, MemoryDimmInfo, MemoryTelemetry,
    PhysicalDriveInfo, PrivilegeLevel, ProbeOutcome, ProbeStatus, ProcessResourceOutlier,
    ProcessSample, ProcessTelemetry, ReclaimableBucket, SNAPSHOT_SCHEMA_VERSION,
    ScheduledTaskEntry, ServiceEntry, Severity, StartupItem, StartupSource, StorageTelemetry,
    SystemIdentity, TelemetrySnapshot, VolumeInfo,
};
use winverdict_engine::{
    ExportOptions, compare_reports, evaluate_snapshot, export_html, export_json, export_markdown,
};

fn healthy_snapshot() -> TelemetrySnapshot {
    TelemetrySnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        captured_at: Utc::now(),
        elevated: true,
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
    }
}

#[test]
fn healthy_system_scores_100_and_marks_v02_domains_unsupported() {
    let report = evaluate_snapshot(healthy_snapshot(), "0.1.0");
    assert_eq!(report.overall_score, 100);
    assert!(report.findings.is_empty());

    // All 9 domains exist; Domains 6-9 are cleanly marked Unsupported without penalizing score.
    assert_eq!(report.domain_scores.len(), 9);
    let kernel_score = report
        .domain_scores
        .iter()
        .find(|d| d.domain == Domain::Kernel)
        .unwrap();
    assert_eq!(kernel_score.status, ProbeStatus::Unsupported);
    assert_eq!(kernel_score.score, None);
}

#[test]
fn degraded_system_triggers_expected_rules_and_diff_tracks_recovery() {
    let mut bad = healthy_snapshot();
    // Trigger BOOT-001, BOOT-002, BOOT-003, BOOT-004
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

    // Trigger MEM-001, MEM-003, MEM-004, MEM-005 (single channel)
    let mem = bad.memory.data.as_mut().unwrap();
    mem.available_physical_bytes = 1_500 * 1024 * 1024; // ~4.6% of 32GB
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

    // Trigger CPU-001 & CPU-003
    let cpu = bad.cpu.data.as_mut().unwrap();
    cpu.mhz_limit = Some(2000);
    cpu.vbs_enabled = Some(true);

    // Trigger PROC-001 & PROC-002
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

    // Trigger STOR-001, STOR-002, STOR-005
    let stor = bad.storage.data.as_mut().unwrap();
    stor.physical_drives[0].incurs_seek_penalty = Some(true);
    stor.volumes[0].free_bytes = 50 * 1024 * 1024 * 1024; // 5% free
    stor.reclaimable_buckets[0].total_bytes = 9 * 1024 * 1024 * 1024;

    let before_report = evaluate_snapshot(bad, "0.1.0");
    let after_report = evaluate_snapshot(healthy_snapshot(), "0.1.0");

    assert!(before_report.overall_score < 60);
    let ids: Vec<&str> = before_report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in [
        "BOOT-001", "BOOT-002", "BOOT-003", "BOOT-004", "CPU-001", "CPU-003", "MEM-001", "MEM-003",
        "MEM-004", "MEM-005", "PROC-001", "PROC-002", "STOR-001", "STOR-002", "STOR-005",
    ] {
        assert!(ids.contains(&expected), "Missing expected rule {expected}");
    }

    // Highest severity findings must sort first
    assert_eq!(before_report.findings[0].severity, Severity::Critical);

    // Compare Before -> After
    let diff = compare_reports(&before_report, &after_report);
    assert!(diff.overall_score_after > diff.overall_score_before);
    assert!(!diff.resolved_findings.is_empty());
    assert!(diff.new_findings.is_empty());
    assert!(
        diff.metric_deltas
            .iter()
            .any(|m| m.label == "Boot Duration" && m.improved())
    );
}

#[test]
fn exporters_anonymize_username_and_computer_name() {
    let report = evaluate_snapshot(healthy_snapshot(), "0.1.0");
    let opts = ExportOptions { anonymize: true };

    let md = export_markdown(&report, opts);
    assert!(!md.contains("alex_dev"));
    assert!(!md.contains("DEV-WORKSTATION"));
    assert!(md.contains("<COMPUTER>"));

    let html = export_html(&report, opts);
    assert!(!html.contains("alex_dev"));

    let json = export_json(&report, opts).unwrap();
    assert!(!json.contains("alex_dev"));
    assert!(!json.contains("DEV-WORKSTATION"));
}
