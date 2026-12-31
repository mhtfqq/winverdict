pub mod boot;
pub mod cpu;
pub mod gpu;
pub mod kernel;
pub mod memory;
pub mod network_reliability;
pub mod power;
pub mod process;
pub mod shell;
pub mod storage;

use winverdict_core::DiagnosticRule;

/// Kernel pseudo-processes and virtual machine workers whose counters do not describe an
/// application: they are legitimately huge and are covered by dedicated rules.
fn is_system_process(pid: u32, name: &str) -> bool {
    const NAMES: [&str; 5] = [
        "system",
        "secure system",
        "registry",
        "memory compression",
        "memcompression",
    ];
    let name = name.to_ascii_lowercase();
    pid <= 4 || NAMES.contains(&name.as_str()) || name.starts_with("vmmem")
}

/// Returns all built-in deterministic diagnostic rules across all 9 domains.
pub fn all_rules() -> Vec<Box<dyn DiagnosticRule>> {
    vec![
        // Domain 1: Boot, Startup & Persistence
        Box::new(boot::SlowBootDurationRule),
        Box::new(boot::BootDegradationCulpritsRule),
        Box::new(boot::ExcessiveStartupFootprintRule),
        Box::new(boot::FrequentScheduledTasksRule),
        Box::new(shell::ShellExtensionFootprintRule),
        // Domain 2: CPU, Topology & Throttling
        Box::new(cpu::CpuFrequencyThrottlingRule),
        Box::new(cpu::CpuQueueContentionRule),
        Box::new(cpu::VbsHvciInfoRule),
        // Domain 3: Memory & Leak Forensics
        Box::new(memory::HardPageFaultThrashingRule),
        Box::new(memory::CommitChargePressureRule),
        Box::new(memory::KernelNonPagedPoolLeakRule),
        Box::new(memory::ProcessHandleGdiLeakRule),
        Box::new(memory::SmbiosMemoryConfigRule),
        // Domain 4: Live Process & I/O Profiler
        Box::new(process::SustainedCpuHogRule),
        Box::new(process::SustainedIoHogRule),
        Box::new(process::HighMemoryNonEcoQosRule),
        // Domain 5: Storage Health, Latency & Hygiene
        Box::new(storage::OsDriveHddPenaltyRule),
        Box::new(storage::LowVolumeFreeSpaceRule),
        Box::new(storage::HighDiskLatencyRule),
        Box::new(storage::TrimAndThermalRule),
        Box::new(storage::ReclaimableStorageHygieneRule),
        // Domain 6: Kernel, Driver & Timer Latency
        Box::new(kernel::HighDpcInterruptLatencyRule),
        Box::new(kernel::LowSystemTimerResolutionRule),
        Box::new(kernel::KernelInstabilityAndWheaRule),
        // Domain 7: GPU, VRAM & Display Pipeline
        Box::new(gpu::GpuVramPressureRule),
        Box::new(gpu::DisplayRefreshMismatchRule),
        Box::new(gpu::GpuTdrDriverResetRule),
        Box::new(gpu::DwmAndHagsAuditRule),
        // Domain 8: Power, Battery & Modern Standby
        Box::new(power::SuboptimalPowerPlanRule),
        Box::new(power::BatteryHealthAndDischargeRule),
        Box::new(power::ModernStandbyChurnRule),
        // Domain 9: Network & OS Reliability
        Box::new(network_reliability::NetworkErrorsAndLinkSpeedRule),
        Box::new(network_reliability::StorageControllerErrorStormRule),
        Box::new(network_reliability::ApplicationCrashStormRule),
        Box::new(network_reliability::WslAndDefenderPressureRule),
    ]
}
