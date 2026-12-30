use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot, human_bytes,
};

pub struct SustainedCpuHogRule;

impl DiagnosticRule for SustainedCpuHogRule {
    fn rule_id(&self) -> &'static str {
        "PROC-001"
    }

    fn domain(&self) -> Domain {
        Domain::Process
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(proc_tel) = &snapshot.process.data else {
            return vec![];
        };

        let mut hogs: Vec<_> = proc_tel
            .processes
            .iter()
            .filter(|p| p.cpu_pct >= 12.0 && p.pid != 0 && p.pid != 4)
            .collect();
        hogs.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));

        if hogs.is_empty() {
            return vec![];
        }

        let top_cpu = hogs[0].cpu_pct;
        let (severity, impact) = if top_cpu >= 35.0 {
            (Severity::Warning, 16)
        } else {
            (Severity::Advisory, 8)
        };

        let evidence = hogs
            .iter()
            .take(5)
            .map(|p| {
                EvidenceItem::process(
                    p.pid,
                    &p.name,
                    p.path.clone(),
                    format!(
                        "{:.1}% CPU, {} private RAM{}",
                        p.cpu_pct,
                        human_bytes(p.private_bytes),
                        if p.eco_qos_enabled == Some(true) {
                            " [EcoQoS]"
                        } else {
                            ""
                        }
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: format!(
                "{} Process(es) Consuming High CPU During Audit",
                hogs.len()
            ),
            summary: format!(
                "Live Win32 process sampling ({} ms window) captured sustained CPU load peaking at {:.1}% from {}.",
                proc_tel.sample_duration_ms, top_cpu, hogs[0].name
            ),
            evidence,
            recommendation: "Verify whether these processes reflect intentional work (such as builds or video encoding). If unexpected, investigate runaway background tabs, indexers, or updaters.".to_string(),
            settings_deeplink: None,
            score_impact: impact,
        }]
    }
}

pub struct SustainedIoHogRule;

impl DiagnosticRule for SustainedIoHogRule {
    fn rule_id(&self) -> &'static str {
        "PROC-002"
    }

    fn domain(&self) -> Domain {
        Domain::Process
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(proc_tel) = &snapshot.process.data else {
            return vec![];
        };

        const THRESHOLD_BYTES_PER_SEC: f64 = 20.0 * 1024.0 * 1024.0; // 20 MB/s

        let mut io_hogs: Vec<_> = proc_tel
            .processes
            .iter()
            .filter(|p| {
                (p.io_read_bytes_per_sec + p.io_write_bytes_per_sec) >= THRESHOLD_BYTES_PER_SEC
            })
            .collect();
        io_hogs.sort_by(|a, b| {
            (b.io_read_bytes_per_sec + b.io_write_bytes_per_sec)
                .total_cmp(&(a.io_read_bytes_per_sec + a.io_write_bytes_per_sec))
        });

        if io_hogs.is_empty() {
            return vec![];
        }

        let evidence = io_hogs
            .iter()
            .take(5)
            .map(|p| {
                EvidenceItem::process(
                    p.pid,
                    &p.name,
                    p.path.clone(),
                    format!(
                        "Read: {}/s, Write: {}/s",
                        human_bytes(p.io_read_bytes_per_sec as u64),
                        human_bytes(p.io_write_bytes_per_sec as u64)
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Warning,
            title: format!("Heavy Background Disk I/O From {} Process(es)", io_hogs.len()),
            summary: "Sustained multi-megabyte disk reads or writes during normal usage increase storage queue depth and cause stutter in interactive applications.".to_string(),
            evidence,
            recommendation: "Confirm whether a backup, Windows Update, antivirus scan, or compiler is running. For active development directories, consider a Windows 11 ReFS Dev Drive or scoped Defender exclusions.".to_string(),
            settings_deeplink: Some("ms-settings:disksandvolumes".to_string()),
            score_impact: 12,
        }]
    }
}

pub struct HighMemoryNonEcoQosRule;

impl DiagnosticRule for HighMemoryNonEcoQosRule {
    fn rule_id(&self) -> &'static str {
        "PROC-003"
    }

    fn domain(&self) -> Domain {
        Domain::Process
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(proc_tel) = &snapshot.process.data else {
            return vec![];
        };

        const MEM_THRESHOLD: u64 = 1_536 * 1024 * 1024; // 1.5 GB private bytes

        let mut heavy: Vec<_> = proc_tel
            .processes
            .iter()
            .filter(|p| p.private_bytes >= MEM_THRESHOLD && p.eco_qos_enabled != Some(true))
            .collect();
        heavy.sort_by_key(|a| std::cmp::Reverse(a.private_bytes));

        if heavy.is_empty() {
            return vec![];
        }

        let evidence = heavy
            .iter()
            .take(5)
            .map(|p| {
                EvidenceItem::process(
                    p.pid,
                    &p.name,
                    p.path.clone(),
                    format!(
                        "Private RAM: {} (Working Set: {}, EcoQoS: {})",
                        human_bytes(p.private_bytes),
                        human_bytes(p.working_set_bytes),
                        match p.eco_qos_enabled {
                            Some(true) => "Active",
                            Some(false) => "Inactive",
                            None => "Unavailable",
                        }
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title: format!(
                "{} High-Memory Process(es) Above 1.5 GB Without EcoQoS",
                heavy.len()
            ),
            summary: "One or more processes hold over 1.5 GB of private memory without Windows 11 Efficiency Mode (EcoQoS) enabled.".to_string(),
            evidence,
            recommendation: "For idle background apps (chat clients, secondary browsers, launchers), you can enable Efficiency Mode in Task Manager or close unused workspaces to free private RAM.".to_string(),
            settings_deeplink: None,
            score_impact: 5,
        }]
    }
}
