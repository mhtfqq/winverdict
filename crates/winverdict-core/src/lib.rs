pub mod domain;
pub mod evidence;
pub mod finding;
pub mod fsutil;
pub mod i18n;
pub mod links;
pub mod paths;
pub mod report;
pub mod snapshot;
pub mod space;
pub mod traits;

pub use domain::{Domain, PrivilegeLevel, ProbeStatus, Severity};
pub use evidence::{EvidenceItem, human_bytes, human_duration_ms};
pub use finding::Finding;
pub use i18n::{FindingKey, Locale, Msg};
pub use report::{AuditReport, DomainScore, MetricDelta, MetricKind, SnapshotDiff, VerdictBand};
pub use snapshot::{
    AppReliabilityCluster, BootDegradationEvent, BootTelemetry, BugCheck, CpuTelemetry,
    DisplayModeInfo, GpuAdapterInfo, GpuTelemetry, KernelCrashEvent, KernelTelemetry,
    MemoryDimmInfo, MemoryTelemetry, NetworkAdapterInfo, NetworkReliabilityTelemetry,
    PhysicalDriveInfo, PowerTelemetry, ProbeOutcome, ProcessResourceOutlier, ProcessSample,
    ProcessTelemetry, ReclaimableBucket, SNAPSHOT_SCHEMA_VERSION, ScheduledTaskEntry, ServiceEntry,
    ShellExtensionEntry, ShellExtensionKind, StartupItem, StartupSource, StorageTelemetry,
    SystemIdentity, TelemetrySnapshot, VolumeInfo,
};
pub use traits::{CollectionContext, DiagnosticRule, ScanProgressEvent};
