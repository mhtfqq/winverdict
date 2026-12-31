use crate::win32::{
    AlignedBuf, PdhQuery, query_code_integrity, query_isolated_user_mode, read_reg_dword,
    read_reg_string,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use windows::Win32::System::Power::{CallNtPowerInformation, ProcessorInformation};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::SystemInformation::{
    GetLogicalProcessorInformationEx, RelationNumaNode, RelationProcessorCore,
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use winverdict_core::{CollectionContext, CpuTelemetry, PrivilegeLevel, ProbeOutcome};

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct ProcessorPowerInformation {
    number: u32,
    max_mhz: u32,
    current_mhz: u32,
    mhz_limit: u32,
    max_idle_state: u32,
    current_idle_state: u32,
}

pub fn collect(ctx: &CollectionContext) -> ProbeOutcome<CpuTelemetry> {
    let start = Instant::now();
    let mut telemetry = CpuTelemetry {
        brand_name: read_reg_string(
            HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Unknown Processor".to_string()),
        ..Default::default()
    };

    // 1. CPU Core Topology (Physical, Logical, Hybrid EfficiencyClass, NUMA)
    collect_topology(&mut telemetry);

    // 2. Processor Clock & MHz Limit via CallNtPowerInformation
    collect_power_clocks(&mut telemetry);

    // 3. PDH English Counters (short 400ms delta sample)
    if !ctx.is_cancelled() {
        collect_pdh_metrics(&mut telemetry);
    }

    // 4. Running VBS / HVCI (Memory Integrity) state. The registry only holds the configuration,
    //    which differs from reality before a reboot or on unsupported hardware.
    telemetry.hvci_enabled = query_code_integrity().or_else(|| {
        read_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        )
        .map(|v| v != 0)
    });
    telemetry.vbs_enabled = query_isolated_user_mode().or_else(|| {
        read_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
            "EnableVirtualizationBasedSecurity",
        )
        .map(|v| v != 0)
    });
    // HVCI cannot run without VBS.
    if telemetry.hvci_enabled == Some(true) {
        telemetry.vbs_enabled = Some(true);
    }

    ProbeOutcome::ok(
        telemetry,
        start.elapsed().as_millis() as u64,
        PrivilegeLevel::Standard,
    )
}

fn collect_topology(out: &mut CpuTelemetry) {
    let mut len: u32 = 0;
    let _ = unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, None, &mut len) };
    if len > 0 {
        let mut buf = AlignedBuf::new(len as usize);
        let ok = unsafe {
            GetLogicalProcessorInformationEx(
                RelationProcessorCore,
                Some(buf.as_mut_ptr::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>()),
                &mut len,
            )
        };
        if ok.is_ok() {
            let mut offset = 0usize;
            let mut eff_classes: BTreeMap<u8, u32> = BTreeMap::new();
            while offset < len as usize {
                let ptr = unsafe { buf.as_ptr::<u8>().add(offset) }
                    .cast::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();
                let info = unsafe { &*ptr };
                if info.Size == 0 {
                    break;
                }
                if info.Relationship == RelationProcessorCore {
                    out.physical_cores += 1;
                    let proc_rel = unsafe { &info.Anonymous.Processor };
                    *eff_classes.entry(proc_rel.EfficiencyClass).or_insert(0) += 1;

                    let group_count = proc_rel.GroupCount as usize;
                    for g in 0..group_count {
                        let mask = unsafe { (*proc_rel.GroupMask.as_ptr().add(g)).Mask };
                        out.logical_processors += mask.count_ones();
                    }
                }
                offset += info.Size as usize;
            }

            // On Intel Hybrid CPUs (Alder/Raptor/Meteor/Lunar Lake), EfficiencyClass has >=2 tiers:
            // highest EfficiencyClass = Performance cores, lower classes = Efficiency cores.
            if eff_classes.len() >= 2
                && let Some((&max_class, &p_count)) = eff_classes.iter().next_back()
            {
                let e_count: u32 = eff_classes
                    .iter()
                    .filter(|&(&c, _)| c < max_class)
                    .map(|(_, &cnt)| cnt)
                    .sum();
                out.performance_cores = Some(p_count);
                out.efficiency_cores = Some(e_count);
            }
        }
    }

    if out.logical_processors == 0 {
        out.logical_processors = std::thread::available_parallelism()
            .map(|p| p.get() as u32)
            .unwrap_or(1);
    }

    // Count NUMA nodes
    let mut numa_len: u32 = 0;
    let _ = unsafe { GetLogicalProcessorInformationEx(RelationNumaNode, None, &mut numa_len) };
    if numa_len > 0 {
        let mut buf = AlignedBuf::new(numa_len as usize);
        if unsafe {
            GetLogicalProcessorInformationEx(
                RelationNumaNode,
                Some(buf.as_mut_ptr::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>()),
                &mut numa_len,
            )
        }
        .is_ok()
        {
            let mut offset = 0usize;
            while offset < numa_len as usize {
                let ptr = unsafe { buf.as_ptr::<u8>().add(offset) }
                    .cast::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();
                let info = unsafe { &*ptr };
                if info.Size == 0 {
                    break;
                }
                if info.Relationship == RelationNumaNode {
                    out.numa_nodes += 1;
                }
                offset += info.Size as usize;
            }
        }
    }
    if out.numa_nodes == 0 {
        out.numa_nodes = 1;
    }
}

fn collect_power_clocks(out: &mut CpuTelemetry) {
    let n = out.logical_processors.max(1) as usize;
    let mut infos = vec![ProcessorPowerInformation::default(); n];
    let byte_len = (infos.len() * std::mem::size_of::<ProcessorPowerInformation>()) as u32;

    let status = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            None,
            0,
            Some(infos.as_mut_ptr() as *mut _),
            byte_len,
        )
    };
    if status.is_ok() && !infos.is_empty() {
        let max_mhz = infos.iter().map(|i| i.max_mhz).max().unwrap_or(0);
        let avg_curr =
            (infos.iter().map(|i| i.current_mhz as u64).sum::<u64>() / infos.len() as u64) as u32;
        let min_limit = infos.iter().map(|i| i.mhz_limit).filter(|&v| v > 0).min();
        if max_mhz > 0 {
            out.max_mhz = Some(max_mhz);
        }
        if avg_curr > 0 {
            out.current_mhz = Some(avg_curr);
        }
        out.mhz_limit = min_limit;
        out.worst_core_limit_pct = infos
            .iter()
            .filter(|i| i.max_mhz > 0 && i.mhz_limit > 0)
            .map(|i| i.mhz_limit as f64 / i.max_mhz as f64 * 100.0)
            .min_by(f64::total_cmp);
    }
}

fn collect_pdh_metrics(out: &mut CpuTelemetry) {
    let Ok(mut q) = PdhQuery::open() else {
        return;
    };
    let c_util = q
        .add_english_counter(r"\Processor Information(_Total)\% Processor Utility")
        .ok();
    let c_freq = q
        .add_english_counter(r"\Processor Information(_Total)\% of Maximum Frequency")
        .ok();
    let c_queue = q
        .add_english_counter(r"\System\Processor Queue Length")
        .ok();
    let c_cs = q.add_english_counter(r"\System\Context Switches/sec").ok();

    if q.collect().is_err() {
        return;
    }
    std::thread::sleep(Duration::from_millis(400));
    if q.collect().is_err() {
        return;
    }

    out.utilization_pct = c_util
        .and_then(|c| q.read_f64(c))
        .map(|v| v.clamp(0.0, 100.0));
    out.pct_max_frequency = c_freq.and_then(|c| q.read_f64(c));
    out.processor_queue_length = c_queue.and_then(|c| q.read_f64(c));
    out.context_switches_per_sec = c_cs.and_then(|c| q.read_f64(c));
}
