//! Read-only `NtQuerySystemInformation` queries.
//!
//! One `SystemProcessInformation` call returns CPU, memory, I/O and handle counters of every
//! process, including protected ones such as `MsMpEng.exe`, `dwm.exe` and `vmmemWSL` that a
//! standard user cannot open individually.

use super::AlignedBuf;
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};

const SYSTEM_PROCESS_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(5);
const SYSTEM_CODE_INTEGRITY_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(103);
const SYSTEM_ISOLATED_USER_MODE_INFORMATION: SYSTEM_INFORMATION_CLASS =
    SYSTEM_INFORMATION_CLASS(165);
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED: u32 = 0x400;

/// Raw counters of one process at the time of the query.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemProcess {
    pub pid: u32,
    pub name: String,
    /// Creation time in 100 ns units; together with `pid` it identifies a process uniquely.
    pub create_time: u64,
    pub cpu_time_100ns: u64,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub handle_count: u32,
}

/// Snapshot of all running processes, or an empty list if the query is unavailable.
pub fn system_processes() -> Vec<SystemProcess> {
    if !cfg!(target_pointer_width = "64") {
        return Vec::new();
    }
    let mut size = 1024 * 1024;
    for _ in 0..6 {
        let mut buf = AlignedBuf::new(size);
        let mut needed = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if status.0 == STATUS_INFO_LENGTH_MISMATCH {
            // Leave room for processes started before the next attempt.
            size = (needed as usize).max(size) + 128 * 1024;
            continue;
        }
        if status.0 < 0 {
            return Vec::new();
        }
        let used = (needed as usize).min(buf.len());
        return parse_processes(&buf.bytes()[..used], buf.as_ptr::<u8>() as usize);
    }
    Vec::new()
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// Parses 64-bit `SYSTEM_PROCESS_INFORMATION` records with bounds-checked reads.
///
/// `base` is the address the buffer was filled at; image name pointers are relative to it.
fn parse_processes(bytes: &[u8], base: usize) -> Vec<SystemProcess> {
    let mut processes = Vec::new();
    let mut offset = 0usize;
    while let Some(record) = bytes.get(offset..) {
        let Some(process) = parse_record(record, bytes, base) else {
            break;
        };
        processes.push(process);
        match read_u32(record, 0) {
            Some(next) if next > 0 => offset += next as usize,
            _ => break,
        }
    }
    processes
}

fn parse_record(record: &[u8], all: &[u8], base: usize) -> Option<SystemProcess> {
    let write_bytes = read_u64(record, 0xF0)?;
    let pid = read_u64(record, 0x50)? as u32;
    let name_len = u16::from_le_bytes([record[0x38], record[0x39]]) as usize;
    let name_ptr = read_u64(record, 0x40)? as usize;
    let name = name_ptr
        .checked_sub(base)
        .and_then(|start| all.get(start..start + name_len))
        .map(|raw| {
            let wide: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&wide)
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            if pid == 0 {
                "System Idle Process".to_string()
            } else {
                format!("PID {pid}")
            }
        });
    Some(SystemProcess {
        pid,
        name,
        create_time: read_u64(record, 0x20)?,
        cpu_time_100ns: read_u64(record, 0x28)?.saturating_add(read_u64(record, 0x30)?),
        handle_count: read_u32(record, 0x60)?,
        working_set_bytes: read_u64(record, 0x90)?,
        private_bytes: read_u64(record, 0xC8)?,
        read_bytes: read_u64(record, 0xE8)?,
        write_bytes,
    })
}

/// Whether hypervisor-enforced kernel code integrity (Memory Integrity) is running right now.
pub fn query_code_integrity() -> Option<bool> {
    // SYSTEM_CODEINTEGRITY_INFORMATION { Length: u32, CodeIntegrityOptions: u32 }
    let mut info = [8u32, 0u32];
    let mut returned = 0u32;
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_CODE_INTEGRITY_INFORMATION,
            info.as_mut_ptr().cast(),
            8,
            &mut returned,
        )
    };
    (status.0 >= 0).then_some(info[1] & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED != 0)
}

/// Whether the secure kernel, and therefore VBS, is running right now.
pub fn query_isolated_user_mode() -> Option<bool> {
    let mut info = [0u64; 2];
    let mut returned = 0u32;
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_ISOLATED_USER_MODE_INFORMATION,
            info.as_mut_ptr().cast(),
            16,
            &mut returned,
        )
    };
    (status.0 >= 0 && returned > 0).then_some(info[0] & 1 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(next: u32, pid: u64, name_ptr: u64, name_len: u16) -> Vec<u8> {
        let mut r = vec![0u8; 0x100];
        r[0..4].copy_from_slice(&next.to_le_bytes());
        r[0x28..0x30].copy_from_slice(&70u64.to_le_bytes());
        r[0x30..0x38].copy_from_slice(&30u64.to_le_bytes());
        r[0x38..0x3A].copy_from_slice(&name_len.to_le_bytes());
        r[0x40..0x48].copy_from_slice(&name_ptr.to_le_bytes());
        r[0x50..0x58].copy_from_slice(&pid.to_le_bytes());
        r[0x60..0x64].copy_from_slice(&55u32.to_le_bytes());
        r[0xF0..0xF8].copy_from_slice(&9u64.to_le_bytes());
        r
    }

    #[test]
    fn parses_records_and_rejects_foreign_name_pointers() {
        let base = 0x1_0000usize;
        let name: Vec<u8> = "a.exe".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut bytes = record(0x110, 42, (base + 0x100) as u64, name.len() as u16);
        bytes.extend(&name);
        bytes.resize(0x110, 0);
        bytes.extend(record(0, 77, 0xDEAD_0000_0000, 20));
        let list = parse_processes(&bytes, base);
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].pid, list[0].name.as_str()), (42, "a.exe"));
        assert_eq!((list[0].cpu_time_100ns, list[0].handle_count), (100, 55));
        assert_eq!(list[0].write_bytes, 9);
        assert_eq!(list[1].name, "PID 77");
        assert!(parse_processes(&bytes[..0x80], base).is_empty());
    }

    #[test]
    fn live_query_sees_protected_and_own_process() {
        let list = system_processes();
        let own = list.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(own.private_bytes > 0 && own.handle_count > 0);
        assert!(list.iter().any(|p| p.pid == 4));
    }
}
