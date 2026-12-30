pub mod boot;
pub mod cpu;
pub mod memory;
pub mod process;
pub mod storage;

use winverdict_core::DiagnosticRule;

/// Returns all built-in deterministic diagnostic rules for v0.1 Core.
pub fn all_rules() -> Vec<Box<dyn DiagnosticRule>> {
    vec![
        // Domain 1: Boot, Startup & Persistence
        Box::new(boot::SlowBootDurationRule),
        Box::new(boot::BootDegradationCulpritsRule),
        Box::new(boot::ExcessiveStartupFootprintRule),
        Box::new(boot::FrequentScheduledTasksRule),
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
    ]
}
