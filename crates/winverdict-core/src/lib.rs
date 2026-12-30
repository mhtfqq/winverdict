pub mod domain;
pub mod evidence;
pub mod finding;
pub mod report;
pub mod snapshot;
pub mod traits;

pub use domain::{Domain, PrivilegeLevel, ProbeStatus, Severity};
pub use evidence::{EvidenceItem, human_bytes, human_duration_ms};
pub use finding::Finding;
pub use report::{AuditReport, DomainScore, FindingDelta, MetricDelta, SnapshotDiff, VerdictBand};
pub use snapshot::{
    BootDegradationEvent, BootTelemetry, CpuTelemetry, MemoryDimmInfo, MemoryTelemetry,
    PhysicalDriveInfo, ProbeOutcome, ProcessResourceOutlier, ProcessSample, ProcessTelemetry,
    ReclaimableBucket, SNAPSHOT_SCHEMA_VERSION, ScheduledTaskEntry, ServiceEntry, StartupItem,
    StartupSource, StorageTelemetry, SystemIdentity, TelemetrySnapshot, VolumeInfo,
};
pub use traits::{CollectionContext, DiagnosticRule, ScanProgressEvent};
