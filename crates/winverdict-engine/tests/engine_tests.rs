use chrono::Utc;
use winverdict_core::{
    AppReliabilityCluster, BootDegradationEvent, BootTelemetry, CpuTelemetry, DisplayModeInfo,
    GpuAdapterInfo, GpuTelemetry, KernelTelemetry, MemoryDimmInfo, MemoryTelemetry,
    NetworkAdapterInfo, NetworkReliabilityTelemetry, PhysicalDriveInfo, PowerTelemetry,
    PrivilegeLevel, ProbeOutcome, ProbeStatus, ProcessResourceOutlier, ProcessSample,
    ProcessTelemetry, ReclaimableBucket, SNAPSHOT_SCHEMA_VERSION, ScheduledTaskEntry, ServiceEntry,
    Severity, StartupItem, StartupSource, StorageTelemetry, SystemIdentity, TelemetrySnapshot,
    VolumeInfo,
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
    let report = evaluate_snapshot(healthy_snapshot(), "0.2.0");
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
