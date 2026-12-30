use serde::{Deserialize, Serialize};
use std::fmt;

/// The 9 diagnostic domains defined in the WinVerdict specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Domain {
    Boot,
    Cpu,
    Memory,
    Process,
    Storage,
    Kernel,
    Gpu,
    Power,
    NetworkReliability,
}

impl Domain {
    /// Ordered list of all 9 diagnostic domains.
    pub const ALL: [Domain; 9] = [
        Domain::Boot,
        Domain::Cpu,
        Domain::Memory,
        Domain::Process,
        Domain::Storage,
        Domain::Kernel,
        Domain::Gpu,
        Domain::Power,
        Domain::NetworkReliability,
    ];

    /// The 5 core domains active in v0.1.
    pub const V01_CORE: [Domain; 5] = [
        Domain::Boot,
        Domain::Cpu,
        Domain::Memory,
        Domain::Process,
        Domain::Storage,
    ];

    pub const fn display_name(self) -> &'static str {
        match self {
            Domain::Boot => "Boot, Startup & Persistence",
            Domain::Cpu => "CPU, Topology & Throttling",
            Domain::Memory => "Memory & Leak Forensics",
            Domain::Process => "Live Process & I/O Profiler",
            Domain::Storage => "Storage Health, Latency & Hygiene",
            Domain::Kernel => "Kernel, Driver & Timer Latency",
            Domain::Gpu => "GPU, VRAM & Display Pipeline",
            Domain::Power => "Power, Battery & Modern Standby",
            Domain::NetworkReliability => "Network & OS Reliability",
        }
    }

    pub const fn short_name(self) -> &'static str {
        match self {
            Domain::Boot => "Boot & Startup",
            Domain::Cpu => "CPU & Topology",
            Domain::Memory => "Memory & Leaks",
            Domain::Process => "Live Processes",
            Domain::Storage => "Storage & Disk",
            Domain::Kernel => "Kernel & Latency",
            Domain::Gpu => "GPU & Display",
            Domain::Power => "Power & Battery",
            Domain::NetworkReliability => "Network & OS",
        }
    }

    /// Relative scoring weight matching Section 7 of the specification.
    /// Automatically re-normalized over available domains during scoring.
    pub const fn weight(self) -> f64 {
        match self {
            Domain::Storage => 18.0,
            Domain::Memory => 16.0,
            Domain::Boot => 14.0,
            Domain::Process => 14.0,
            Domain::Cpu => 12.0,
            Domain::Kernel => 8.0,
            Domain::Gpu => 8.0,
            Domain::Power => 5.0,
            Domain::NetworkReliability => 5.0,
        }
    }

    pub const fn is_v01_core(self) -> bool {
        matches!(
            self,
            Domain::Boot | Domain::Cpu | Domain::Memory | Domain::Process | Domain::Storage
        )
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Diagnostic verdict severity ordered from lowest to highest impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Advisory,
    Warning,
    Critical,
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Advisory => "Advisory",
            Severity::Warning => "Warning",
            Severity::Critical => "Critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    Standard,
    Elevated,
}

impl PrivilegeLevel {
    pub const fn label(self) -> &'static str {
        match self {
            PrivilegeLevel::Standard => "Standard",
            PrivilegeLevel::Elevated => "Administrator",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    Partial,
    RequiresElevation,
    Unsupported,
    Failed,
}

impl ProbeStatus {
    pub const fn label(self) -> &'static str {
        match self {
            ProbeStatus::Ok => "Complete",
            ProbeStatus::Partial => "Partial",
            ProbeStatus::RequiresElevation => "Needs Admin",
            ProbeStatus::Unsupported => "Planned / N/A",
            ProbeStatus::Failed => "Failed",
        }
    }
}
