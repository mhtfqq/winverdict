//! Notifications about created, deleted and renamed files below a folder.

use super::to_wide;
use crossbeam_channel::{Receiver, Sender, unbounded};
use std::path::Path;
use std::thread::JoinHandle;
use windows::Win32::Foundation::{CloseHandle, ERROR_NOTIFY_ENUM_DIR, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION, FILE_ACTION_ADDED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows::core::PCWSTR;

/// `u32` elements, because the records are aligned to four bytes.
const BUFFER_LEN: usize = 256 * 1024 / 4;

/// Paths are relative to the watched folder.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Added(String),
    Removed(String),
    RenamedFrom(String),
    /// Always follows the matching `RenamedFrom`.
    RenamedTo(String),
    /// More changes than Windows could store. Watching has ended.
    Lost,
}

struct Handle(HANDLE);

// SAFETY: Kernel handles may be used from every thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn new_event() -> Option<Handle> {
    unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .ok()
        .map(Handle)
}

/// Watches a folder and everything below it until it is dropped.
pub struct DirectoryWatcher {
    changes: Receiver<Change>,
    stop: std::sync::Arc<Handle>,
    thread: Option<JoinHandle<()>>,
}

impl DirectoryWatcher {
    pub fn start(root: &Path) -> Option<Self> {
        let path = to_wide(&root.to_string_lossy());
        let directory = unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                None,
            )
        }
        .ok()
        .map(Handle)?;
        let ready = new_event()?;
        let stop = std::sync::Arc::new(new_event()?);
        let (tx, changes) = unbounded();
        let (started_tx, started) = crossbeam_channel::bounded(1);
        let thread_stop = stop.clone();
        let thread = std::thread::Builder::new()
            .name("winverdict-watch".to_string())
            .spawn(move || watch(&directory, &ready, &thread_stop, &tx, &started_tx))
            .ok()?;
        let watcher = Self {
            changes,
            stop,
            thread: Some(thread),
        };
        // Changes are recorded from the first request on.
        started.recv().ok()?;
        Some(watcher)
    }

    /// Disconnected when watching has ended.
    pub fn changes(&self) -> &Receiver<Change> {
        &self.changes
    }
}

impl Drop for DirectoryWatcher {
    fn drop(&mut self) {
        let _ = unsafe { SetEvent(self.stop.0) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn watch(
    directory: &Handle,
    ready: &Handle,
    stop: &Handle,
    changes: &Sender<Change>,
    started: &Sender<()>,
) {
    let mut buffer = vec![0u32; BUFFER_LEN];
    loop {
        let mut request = OVERLAPPED {
            hEvent: ready.0,
            ..Default::default()
        };
        let result = unsafe {
            ReadDirectoryChangesW(
                directory.0,
                buffer.as_mut_ptr().cast(),
                (BUFFER_LEN * 4) as u32,
                true,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                None,
                Some(&mut request),
                None,
            )
        };
        if result.is_err() {
            return;
        }
        let _ = started.try_send(());
        let signaled = unsafe { WaitForMultipleObjects(&[stop.0, ready.0], false, INFINITE) };
        let stopping = signaled == WAIT_OBJECT_0;
        if stopping {
            let _ = unsafe { CancelIoEx(directory.0, Some(&request)) };
        }
        // Windows writes to `buffer` and `request` until this call returns.
        let mut bytes = 0u32;
        let result = unsafe { GetOverlappedResult(directory.0, &request, &mut bytes, true) };
        if stopping {
            return;
        }
        match result {
            Ok(()) if bytes > 0 => {
                let records: Vec<u8> = buffer[..(bytes as usize).div_ceil(4)]
                    .iter()
                    .flat_map(|word| word.to_ne_bytes())
                    .collect();
                for change in parse(&records[..bytes as usize]) {
                    if changes.send(change).is_err() {
                        return;
                    }
                }
            }
            Ok(()) => {
                let _ = changes.send(Change::Lost);
                return;
            }
            Err(error) => {
                if error.code() == ERROR_NOTIFY_ENUM_DIR.to_hresult() {
                    let _ = changes.send(Change::Lost);
                }
                return;
            }
        }
    }
}

/// Decodes `FILE_NOTIFY_INFORMATION` records: next offset, action, name length and name.
fn parse(mut records: &[u8]) -> Vec<Change> {
    let field = |data: &[u8], at: usize| {
        let bytes = data.get(at..at + 4)?;
        Some(u32::from_ne_bytes(bytes.try_into().ok()?))
    };
    let mut changes = Vec::new();
    while let (Some(next), Some(action), Some(len)) =
        (field(records, 0), field(records, 4), field(records, 8))
    {
        let Some(name) = records.get(12..12 + len as usize) else {
            break;
        };
        let name: Vec<u16> = name
            .as_chunks()
            .0
            .iter()
            .map(|unit| u16::from_ne_bytes(*unit))
            .collect();
        let name = String::from_utf16_lossy(&name);
        match FILE_ACTION(action) {
            FILE_ACTION_ADDED => changes.push(Change::Added(name)),
            FILE_ACTION_REMOVED => changes.push(Change::Removed(name)),
            FILE_ACTION_RENAMED_OLD_NAME => changes.push(Change::RenamedFrom(name)),
            FILE_ACTION_RENAMED_NEW_NAME => changes.push(Change::RenamedTo(name)),
            _ => {}
        }
        match records.get(next as usize..) {
            Some(rest) if next > 0 => records = rest,
            _ => break,
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_records_never_panic() {
        let mut data = Vec::new();
        for (next, action) in [(16u32, 1u32), (0, 2)] {
            for value in [next, action, 4] {
                data.extend(value.to_ne_bytes());
            }
            data.extend("ab".encode_utf16().flat_map(u16::to_ne_bytes));
        }
        let expected = [Change::Added("ab".into()), Change::Removed("ab".into())];
        assert_eq!(parse(&data), expected);
        for end in 0..data.len() {
            parse(&data[..end]);
        }
        for position in 0..data.len() {
            let mut damaged = data.clone();
            damaged[position] = 0xff;
            parse(&damaged);
        }
    }
}
