use crate::{PrivilegeLevel, ProbeStatus};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 2;

/// Envelope tracking execution status and timing of a single domain collector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeOutcome<T> {
    pub status: ProbeStatus,
    pub required_privilege: PrivilegeLevel,
    pub duration_ms: u64,
    pub note: Option<String>,
    pub data: Option<T>,
}

impl<T> ProbeOutcome<T> {
    pub fn ok(data: T, duration_ms: u64, required_privilege: PrivilegeLevel) -> Self {
        Self {
            status: ProbeStatus::Ok,
            required_privilege,
            duration_ms,
            note: None,
            data: Some(data),
        }
    }

    pub fn partial(
        data: T,
        duration_ms: u64,
        required_privilege: PrivilegeLevel,
        note: impl Into<String>,
    ) -> Self {
        Self {
            status: ProbeStatus::Partial,
            required_privilege,
            duration_ms,
            note: Some(note.into()),
            data: Some(data),
        }
    }

    pub fn requires_elevation(duration_ms: u64, note: impl Into<String>) -> Self {
        Self {
            status: ProbeStatus::RequiresElevation,
            required_privilege: PrivilegeLevel::Elevated,
            duration_ms,
            note: Some(note.into()),
            data: None,
        }
    }

    pub fn unsupported(note: impl Into<String>) -> Self {
        Self {
            status: ProbeStatus::Unsupported,
            required_privilege: PrivilegeLevel::Standard,
            duration_ms: 0,
            note: Some(note.into()),
            data: None,
        }
    }

    pub fn failed(duration_ms: u64, note: impl Into<String>) -> Self {
        Self {
            status: ProbeStatus::Failed,
            required_privilege: PrivilegeLevel::Standard,
            duration_ms,
            note: Some(note.into()),
            data: None,
        }
    }
}

impl<T> Default for ProbeOutcome<T> {
    fn default() -> Self {
        Self::unsupported("Not collected in this snapshot version.")
    }
}

/// Machine hardware & OS baseline identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemIdentity {
    pub computer_name: String,
    pub username: String,
    pub os_name: String,
    pub os_build: String,
    pub architecture: String,
    pub uptime_seconds: u64,
}

impl Default for SystemIdentity {
    fn default() -> Self {
        Self {
            computer_name: "Unknown".to_string(),
            username: "Unknown".to_string(),
            os_name: "Windows 11".to_string(),
            os_build: "Unknown".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            uptime_seconds: 0,
        }
    }
}

/// Complete versioned telemetry payload captured by all domain collectors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub schema_version: u32,
    pub captured_at: DateTime<Utc>,
    pub elevated: bool,
    /// Whether slow optional cache walks were skipped; unknown for snapshots from before v1.1.
    #[serde(default)]
    pub quick_mode: Option<bool>,
    pub system: SystemIdentity,
    pub boot: ProbeOutcome<BootTelemetry>,
    pub cpu: ProbeOutcome<CpuTelemetry>,
    pub memory: ProbeOutcome<MemoryTelemetry>,
    pub process: ProbeOutcome<ProcessTelemetry>,
    pub storage: ProbeOutcome<StorageTelemetry>,
    #[serde(default)]
    pub kernel: ProbeOutcome<KernelTelemetry>,
    #[serde(default)]
    pub gpu: ProbeOutcome<GpuTelemetry>,
    #[serde(default)]
    pub power: ProbeOutcome<PowerTelemetry>,
    #[serde(default)]
    pub network_reliability: ProbeOutcome<NetworkReliabilityTelemetry>,
}

// ---------------------------------------------------------------------------
// Domain 1: Boot, Startup & Persistence
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    HkcuRun,
    HklmRun,
    HklmWow64Run,
    UserStartupFolder,
    CommonStartupFolder,
}

impl StartupSource {
    pub const fn label(&self) -> &'static str {
        match self {
            StartupSource::HkcuRun => "HKCU\\...\\Run",
            StartupSource::HklmRun => "HKLM\\...\\Run",
            StartupSource::HklmWow64Run => "HKLM\\WOW6432Node\\...\\Run",
            StartupSource::UserStartupFolder => "User Startup Folder",
            StartupSource::CommonStartupFolder => "All Users Startup Folder",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartupItem {
    pub name: String,
    pub command: String,
    pub source: StartupSource,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootDegradationEvent {
    pub name: String,
    pub path: Option<String>,
    pub total_time_ms: u64,
    pub degradation_ms: u64,
    pub timestamp: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduledTaskEntry {
    pub name: String,
    pub path: String,
    pub trigger_summary: String,
    pub repeat_interval_minutes: Option<u32>,
    pub command: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellExtensionKind {
    ContextMenu,
    IconOverlay,
}

/// One COM shell extension registered with Windows Explorer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShellExtensionEntry {
    pub kind: ShellExtensionKind,
    pub name: String,
    pub clsid: String,
    /// Registry classes the handler is attached to, e.g. `*`, `Directory`, `Drive`.
    pub scopes: Vec<String>,
    /// Resolved in-process server path, if the CLSID is registered.
    pub dll_path: Option<String>,
    /// `CompanyName` from the DLL's version resource.
    pub vendor: Option<String>,
    pub third_party: bool,
    /// The CLSID points to a DLL that does not exist on disk.
    pub dll_missing: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BootTelemetry {
    pub last_boot_total_ms: Option<u64>,
    pub main_path_boot_ms: Option<u64>,
    pub post_boot_ms: Option<u64>,
    pub last_boot_time: Option<DateTime<Utc>>,
    pub boot_degradations: Vec<BootDegradationEvent>,
    pub startup_items: Vec<StartupItem>,
    pub third_party_auto_services: Vec<ServiceEntry>,
    pub scheduled_tasks: Vec<ScheduledTaskEntry>,
    #[serde(default)]
    pub shell_extensions: Vec<ShellExtensionEntry>,
}

// ---------------------------------------------------------------------------
// Domain 2: CPU, Topology & Throttling
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuTelemetry {
    pub brand_name: String,
    pub physical_cores: u32,
    pub logical_processors: u32,
    pub performance_cores: Option<u32>,
    pub efficiency_cores: Option<u32>,
    pub numa_nodes: u32,
    pub current_mhz: Option<u32>,
    pub max_mhz: Option<u32>,
    pub mhz_limit: Option<u32>,
    /// Lowest `MhzLimit / MaxMhz` ratio of any single core, in percent. Comparing per core avoids
    /// mistaking the lower rated clock of an efficiency core for throttling.
    #[serde(default)]
    pub worst_core_limit_pct: Option<f64>,
    pub utilization_pct: Option<f64>,
    pub pct_max_frequency: Option<f64>,
    pub processor_queue_length: Option<f64>,
    pub context_switches_per_sec: Option<f64>,
    pub vbs_enabled: Option<bool>,
    pub hvci_enabled: Option<bool>,
}

// ---------------------------------------------------------------------------
// Domain 3: Memory & Leak Forensics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryDimmInfo {
    pub device_locator: String,
    pub bank_locator: String,
    pub size_mb: u64,
    pub rated_speed_mts: Option<u32>,
    pub configured_speed_mts: Option<u32>,
    pub memory_type: String,
    pub manufacturer: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessResourceOutlier {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub handle_count: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryTelemetry {
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub memory_load_pct: u32,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub kernel_paged_bytes: u64,
    pub kernel_nonpaged_bytes: u64,
    pub system_handle_count: u32,
    pub system_process_count: u32,
    pub page_reads_per_sec: Option<f64>,
    pub pages_input_per_sec: Option<f64>,
    pub modified_page_list_bytes: Option<u64>,
    pub total_dimm_slots: Option<usize>,
    pub smbios_dimms: Vec<MemoryDimmInfo>,
    pub handle_outliers: Vec<ProcessResourceOutlier>,
}

// ---------------------------------------------------------------------------
// Domain 4: Live Process & I/O Profiler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSample {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub cpu_pct: f64,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub io_read_bytes_per_sec: f64,
    pub io_write_bytes_per_sec: f64,
    pub handle_count: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub eco_qos_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessTelemetry {
    pub sample_duration_ms: u64,
    pub total_processes_seen: usize,
    pub accessible_processes: usize,
    pub processes: Vec<ProcessSample>,
}

// ---------------------------------------------------------------------------
// Domain 5: Storage Health, Latency & Hygiene
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub mount_point: String,
    pub label: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_os_volume: bool,
    pub is_dev_drive: bool,
}

impl VolumeInfo {
    pub fn free_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.free_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicalDriveInfo {
    pub drive_index: u32,
    pub model: String,
    pub bus_type: String,
    pub is_os_drive: bool,
    pub incurs_seek_penalty: Option<bool>,
    pub trim_supported: Option<bool>,
    pub temperature_celsius: Option<i32>,
    /// The temperature query was refused for lack of administrator rights.
    #[serde(default)]
    pub temperature_needs_admin: bool,
    pub avg_read_latency_ms: Option<f64>,
    pub avg_write_latency_ms: Option<f64>,
    pub avg_queue_length: Option<f64>,
    pub disk_time_pct: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReclaimableBucket {
    pub category: String,
    pub path: String,
    pub total_bytes: u64,
    pub file_count: u64,
    pub oldest_file_days: Option<u64>,
    pub safe_to_clean: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StorageTelemetry {
    pub volumes: Vec<VolumeInfo>,
    pub physical_drives: Vec<PhysicalDriveInfo>,
    pub reclaimable_buckets: Vec<ReclaimableBucket>,
    pub trim_global_disabled: Option<bool>,
}

// ---------------------------------------------------------------------------
// Domain 6: Kernel, Driver & Timer Latency
// ---------------------------------------------------------------------------

/// Stop code of a Windows crash (blue screen).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BugCheck {
    pub code: u32,
    pub parameters: Vec<u64>,
}

impl BugCheck {
    /// Official name of common stop codes.
    pub fn name(&self) -> Option<&'static str> {
        Some(match self.code {
            0xA => "IRQL_NOT_LESS_OR_EQUAL",
            0x1A => "MEMORY_MANAGEMENT",
            0x1E => "KMODE_EXCEPTION_NOT_HANDLED",
            0x24 => "NTFS_FILE_SYSTEM",
            0x3B => "SYSTEM_SERVICE_EXCEPTION",
            0x50 => "PAGE_FAULT_IN_NONPAGED_AREA",
            0x7A => "KERNEL_DATA_INPAGE_ERROR",
            0x7B => "INACCESSIBLE_BOOT_DEVICE",
            0x7E => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
            0x7F => "UNEXPECTED_KERNEL_MODE_TRAP",
            0x9F => "DRIVER_POWER_STATE_FAILURE",
            0xBE => "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
            0xC2 => "BAD_POOL_CALLER",
            0xC4 => "DRIVER_VERIFIER_DETECTED_VIOLATION",
            0xC5 => "DRIVER_CORRUPTED_EXPOOL",
            0xD1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            0xEF => "CRITICAL_PROCESS_DIED",
            0xF4 => "CRITICAL_OBJECT_TERMINATION",
            0xF7 => "DRIVER_OVERRAN_STACK_BUFFER",
            0xFC => "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
            0x101 => "CLOCK_WATCHDOG_TIMEOUT",
            0x109 => "CRITICAL_STRUCTURE_CORRUPTION",
            0x113 => "VIDEO_DXGKRNL_FATAL_ERROR",
            0x116 => "VIDEO_TDR_FAILURE",
            0x117 => "VIDEO_TDR_TIMEOUT_DETECTED",
            0x119 => "VIDEO_SCHEDULER_INTERNAL_ERROR",
            0x124 => "WHEA_UNCORRECTABLE_ERROR",
            0x12B => "FAULTY_HARDWARE_CORRUPTED_PAGE",
            0x133 => "DPC_WATCHDOG_VIOLATION",
            0x139 => "KERNEL_SECURITY_CHECK_FAILURE",
            0x13A => "KERNEL_MODE_HEAP_CORRUPTION",
            0x144 => "BUGCODE_USB3_DRIVER",
            0x154 => "UNEXPECTED_STORE_EXCEPTION",
            0x1A0 => "TTM_WATCHDOG_TIMEOUT",
            0xC000021A => "WINLOGON_FATAL_ERROR",
            _ => return None,
        })
    }
}

impl std::fmt::Display for BugCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{:X}", self.code)?;
        self.name().map_or(Ok(()), |name| write!(f, " {name}"))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KernelCrashEvent {
    pub provider: String,
    pub event_id: u32,
    pub timestamp: Option<DateTime<Utc>>,
    pub summary: String,
    #[serde(default)]
    pub bug_check: Option<BugCheck>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct KernelTelemetry {
    pub dpc_time_pct: Option<f64>,
    pub interrupt_time_pct: Option<f64>,
    pub dpcs_queued_per_sec: Option<f64>,
    pub timer_min_res_ms: Option<f64>,
    pub timer_max_res_ms: Option<f64>,
    pub timer_current_res_ms: Option<f64>,
    pub loaded_driver_count: usize,
    /// Uncorrected (fatal) hardware errors.
    pub whea_error_count_30d: u32,
    #[serde(default)]
    pub whea_corrected_count_30d: u32,
    pub unexpected_shutdown_count_30d: u32,
    pub bugcheck_count_30d: u32,
    pub minidump_count_30d: u32,
    pub live_kernel_report_count_30d: u32,
    pub recent_kernel_events: Vec<KernelCrashEvent>,
}

// ---------------------------------------------------------------------------
// Domain 7: GPU, VRAM & Display Pipeline
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuAdapterInfo {
    pub name: String,
    pub vendor_id: u32,
    /// PCI device ID, 0 in reports of older versions.
    #[serde(default)]
    pub device_id: u32,
    pub dedicated_vram_bytes: u64,
    pub shared_system_memory_bytes: u64,
    pub local_usage_bytes: u64,
    pub local_budget_bytes: u64,
    pub non_local_usage_bytes: u64,
    pub non_local_budget_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayModeInfo {
    pub device_name: String,
    pub monitor_name: String,
    pub is_primary: bool,
    pub width: u32,
    pub height: u32,
    pub current_refresh_hz: u32,
    pub max_supported_refresh_hz: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GpuTelemetry {
    pub adapters: Vec<GpuAdapterInfo>,
    pub displays: Vec<DisplayModeInfo>,
    pub hags_enabled: Option<bool>,
    pub tdr_reset_count_30d: u32,
    pub dwm_private_bytes: Option<u64>,
    pub dwm_working_set_bytes: Option<u64>,
}

// ---------------------------------------------------------------------------
// Domain 8: Power, Battery & Modern Standby
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PowerTelemetry {
    pub active_scheme_name: String,
    pub active_scheme_guid: String,
    pub on_ac_power: Option<bool>,
    pub battery_present: bool,
    pub battery_percent: Option<u8>,
    pub battery_name: Option<String>,
    pub designed_capacity_mwh: Option<u32>,
    pub full_charged_capacity_mwh: Option<u32>,
    pub cycle_count: Option<u32>,
    pub health_pct: Option<f64>,
    pub is_charging: bool,
    pub discharge_rate_mw: Option<u32>,
    pub modern_standby_entries_7d: u32,
    pub modern_standby_exits_7d: u32,
    pub recent_wake_sources: Vec<String>,
}

// ---------------------------------------------------------------------------
// Domain 9: Network & OS Reliability
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkAdapterInfo {
    pub alias: String,
    pub description: String,
    pub is_up: bool,
    pub is_wireless: bool,
    pub link_speed_mbps: u64,
    pub in_errors: u64,
    pub in_discards: u64,
    pub out_errors: u64,
    pub out_discards: u64,
    /// Total packets since the counters were reset, used to judge the error ratio.
    #[serde(default)]
    pub in_packets: Option<u64>,
    #[serde(default)]
    pub out_packets: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppReliabilityCluster {
    pub app_name: String,
    pub crash_count_14d: u32,
    pub hang_count_14d: u32,
    pub latest_timestamp: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkReliabilityTelemetry {
    pub adapters: Vec<NetworkAdapterInfo>,
    pub active_tcp_connections: usize,
    pub network_bytes_per_sec: Option<f64>,
    pub disk_error_events_14d: u32,
    pub app_reliability_clusters: Vec<AppReliabilityCluster>,
    pub defender_cpu_pct: Option<f64>,
    pub defender_io_bytes_per_sec: Option<f64>,
    pub wsl_memory_bytes: Option<u64>,
    pub wslconfig_exists: bool,
    pub wslconfig_memory_cap: Option<String>,
    pub wslconfig_auto_reclaim: Option<String>,
}
