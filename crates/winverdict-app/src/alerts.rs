//! Low-frequency checks behind the optional tray notifications.

use std::time::{Duration, Instant};
use winverdict_core::{Locale, Msg};

pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// A condition that keeps coming and going is announced at most this often.
const REPEAT_AFTER: Duration = Duration::from_secs(30 * 60);

const HOT_DRIVE_CELSIUS: i32 = 70;
const COOLED_DOWN_CELSIUS: i32 = 65;
const FULL_MEMORY_PCT: f64 = 90.0;
/// Average over one check interval, so short bursts do not count.
const THRASHING_READS_PER_SEC: f64 = 100.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Alert {
    HotDrive { celsius: i32 },
    MemoryThrashing { load_pct: f64, reads_per_sec: f64 },
}

impl Alert {
    pub fn title(self, locale: Locale) -> String {
        match self {
            Alert::HotDrive { celsius } => locale.f(Msg::AlertDriveTitle, &[&celsius]),
            Alert::MemoryThrashing { .. } => locale.t(Msg::AlertMemoryTitle).to_string(),
        }
    }

    pub fn body(self, locale: Locale) -> String {
        match self {
            Alert::HotDrive { .. } => locale.t(Msg::AlertDriveBody).to_string(),
            Alert::MemoryThrashing {
                load_pct,
                reads_per_sec,
            } => locale.f(
                Msg::AlertMemoryBody,
                &[&format!("{load_pct:.0}"), &format!("{reads_per_sec:.0}")],
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Reading {
    pub drive_celsius: Option<i32>,
    pub memory_load_pct: f64,
    pub page_reads_per_sec: f64,
}

#[derive(Default)]
struct Condition {
    active: bool,
    announced_at: Option<Instant>,
}

impl Condition {
    /// Returns whether to announce: only when the condition begins, and not too often.
    fn update(&mut self, begins: bool, ends: bool, now: Instant) -> bool {
        if self.active {
            self.active = !ends;
            return false;
        }
        if !begins {
            return false;
        }
        self.active = true;
        let announce = self
            .announced_at
            .is_none_or(|at| now.duration_since(at) >= REPEAT_AFTER);
        if announce {
            self.announced_at = Some(now);
        }
        announce
    }
}

#[derive(Default)]
pub struct AlertMonitor {
    drive: Condition,
    memory: Condition,
}

impl AlertMonitor {
    pub fn update(&mut self, reading: Reading, now: Instant) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if let Some(celsius) = reading.drive_celsius
            && self.drive.update(
                celsius >= HOT_DRIVE_CELSIUS,
                celsius <= COOLED_DOWN_CELSIUS,
                now,
            )
        {
            alerts.push(Alert::HotDrive { celsius });
        }
        let thrashing = reading.memory_load_pct >= FULL_MEMORY_PCT
            && reading.page_reads_per_sec > THRASHING_READS_PER_SEC;
        if self.memory.update(thrashing, !thrashing, now) {
            alerts.push(Alert::MemoryThrashing {
                load_pct: reading.memory_load_pct,
                reads_per_sec: reading.page_reads_per_sec,
            });
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(celsius: i32) -> Reading {
        Reading {
            drive_celsius: Some(celsius),
            ..Default::default()
        }
    }

    #[test]
    fn hot_drive_is_announced_once_until_it_cools_down() {
        let mut monitor = AlertMonitor::default();
        let start = Instant::now();
        let at = |minutes: u64| start + Duration::from_secs(minutes * 60);
        assert!(monitor.update(drive(69), at(0)).is_empty());
        assert_eq!(
            monitor.update(drive(70), at(1)),
            [Alert::HotDrive { celsius: 70 }]
        );
        assert!(monitor.update(drive(75), at(2)).is_empty());
        // Hovering around the limit does not count as a new event.
        assert!(monitor.update(drive(68), at(3)).is_empty());
        assert!(monitor.update(drive(71), at(4)).is_empty());
        // Cooled down, but hot again too soon.
        assert!(monitor.update(drive(60), at(5)).is_empty());
        assert!(monitor.update(drive(71), at(6)).is_empty());
        assert!(monitor.update(drive(60), at(39)).is_empty());
        assert_eq!(monitor.update(drive(72), at(40)).len(), 1);
    }

    #[test]
    fn thrashing_needs_full_memory_and_sustained_reads() {
        let reading = |load, reads| Reading {
            drive_celsius: None,
            memory_load_pct: load,
            page_reads_per_sec: reads,
        };
        let mut monitor = AlertMonitor::default();
        let now = Instant::now();
        assert!(monitor.update(reading(97.0, 5.0), now).is_empty());
        assert!(monitor.update(reading(60.0, 900.0), now).is_empty());
        let alerts = monitor.update(reading(95.0, 400.0), now);
        assert_eq!(alerts.len(), 1);
        for locale in Locale::ALL {
            assert!(alerts[0].body(locale).contains("400"));
        }
    }
}
