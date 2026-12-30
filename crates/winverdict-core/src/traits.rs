use crate::{Domain, Finding, TelemetrySnapshot};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Shared runtime options and cancellation handle passed to every collector.
#[derive(Debug, Clone)]
pub struct CollectionContext {
    pub elevated: bool,
    /// Sampling interval in milliseconds for live process & PDH probes.
    pub sample_duration_ms: u64,
    /// If true, skips slower optional scans (e.g., deep developer cache walks).
    pub quick_mode: bool,
    pub cancel: Arc<AtomicBool>,
}

impl CollectionContext {
    pub fn new(elevated: bool, quick_mode: bool) -> Self {
        Self {
            elevated,
            sample_duration_ms: if quick_mode { 1500 } else { 4000 },
            quick_mode,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// Progress messages streamed from the background worker thread to the GUI.
#[derive(Debug, Clone)]
pub enum ScanProgressEvent {
    Started {
        total_steps: usize,
        quick_mode: bool,
    },
    DomainStarted {
        domain: Domain,
        step_index: usize,
        total_steps: usize,
    },
    DomainFinished {
        domain: Domain,
        step_index: usize,
        total_steps: usize,
        duration_ms: u64,
    },
    EvaluatingRules,
    Completed(Box<crate::AuditReport>),
    Cancelled,
    Error(String),
}

/// Pure, platform-agnostic diagnostic rule operating strictly on a captured snapshot.
pub trait DiagnosticRule: Send + Sync {
    fn rule_id(&self) -> &'static str;
    fn domain(&self) -> Domain;
    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding>;
}
