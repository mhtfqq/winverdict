//! The change journal (USN journal) of an NTFS drive.
//!
//! The variant for standard users is used on purpose. It leaves out the names of changed files,
//! but reports the ID of the folder each change happened in.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_TRAVERSE};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
    USN_JOURNAL_DATA_V0, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
    USN_REASON_HARD_LINK_CHANGE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
    USN_REASON_REPARSE_POINT_CHANGE,
};

/// `u64` elements, because the records are aligned to eight bytes.
const BUFFER_LEN: usize = 256 * 1024 / 8;
/// Changes that affect which names a folder contains.
const NAME_CHANGES: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_HARD_LINK_CHANGE
    | USN_REASON_REPARSE_POINT_CHANGE;

pub struct ChangeJournal(File);

/// Extent of the journal at one moment.
#[derive(Debug, Clone, Copy)]
pub struct JournalState {
    pub id: u64,
    pub first_usn: i64,
    /// Where the next change will be recorded.
    pub next_usn: i64,
    /// Older changes are deleted beyond this size in bytes.
    pub max_bytes: u64,
}

impl ChangeJournal {
    /// Opens the journal of the drive that contains `folder`, if it has one.
    pub fn open(folder: &Path) -> Option<Self> {
        let file = OpenOptions::new()
            .access_mode(FILE_TRAVERSE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(folder)
            .ok()?;
        let journal = Self(file);
        journal.state()?;
        Some(journal)
    }

    pub fn state(&self) -> Option<JournalState> {
        let mut data = USN_JOURNAL_DATA_V0::default();
        let mut bytes = 0u32;
        unsafe {
            DeviceIoControl(
                HANDLE(self.0.as_raw_handle()),
                FSCTL_QUERY_USN_JOURNAL,
                None,
                0,
                Some((&raw mut data).cast()),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                Some(&mut bytes),
                None,
            )
        }
        .ok()?;
        Some(JournalState {
            id: data.UsnJournalID,
            first_usn: data.FirstUsn,
            next_usn: data.NextUsn,
            max_bytes: data.MaximumSize,
        })
    }

    /// IDs of all folders in which names changed since `usn`. `None` if the journal `id` does not
    /// reach back that far.
    pub fn changed_folders(&self, id: u64, usn: i64) -> Option<HashSet<u64>> {
        let state = self.state()?;
        if state.id != id || !(state.first_usn..=state.next_usn).contains(&usn) {
            return None;
        }
        let mut request = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: usn,
            ReasonMask: NAME_CHANGES,
            UsnJournalID: id,
            ..Default::default()
        };
        let mut buffer = vec![0u64; BUFFER_LEN];
        let mut folders = HashSet::new();
        // Later changes are left to the caller, so that a busy drive cannot keep this running.
        while request.StartUsn < state.next_usn {
            let mut bytes = 0u32;
            unsafe {
                DeviceIoControl(
                    HANDLE(self.0.as_raw_handle()),
                    FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
                    Some((&raw const request).cast()),
                    size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    Some(buffer.as_mut_ptr().cast()),
                    (BUFFER_LEN * 8) as u32,
                    Some(&mut bytes),
                    None,
                )
            }
            .ok()?;
            let data: Vec<u8> = buffer[..(bytes as usize).div_ceil(8)]
                .iter()
                .flat_map(|word| word.to_ne_bytes())
                .collect();
            let next = parse(&data[..bytes as usize], &mut folders)?;
            if next <= request.StartUsn {
                break;
            }
            request.StartUsn = next;
        }
        Some(folders)
    }
}

/// Decodes the position of the next record, followed by `USN_RECORD_V2` records. Returns `None`
/// for other record versions.
fn parse(data: &[u8], folders: &mut HashSet<u64>) -> Option<i64> {
    let (next, mut records) = data.split_first_chunk()?;
    while let Some((header, _)) = records.split_first_chunk::<24>() {
        let len = u32::from_ne_bytes(header[..4].try_into().ok()?) as usize;
        let major_version = u16::from_ne_bytes(header[4..6].try_into().ok()?);
        if major_version != 2 {
            return None;
        }
        // Offset 8 holds the ID of the file itself.
        folders.insert(u64::from_ne_bytes(header[16..24].try_into().ok()?));
        records = records.get(len.max(1)..)?;
    }
    Some(i64::from_ne_bytes(*next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_records_never_panic() {
        let mut data = 77i64.to_ne_bytes().to_vec();
        for folder in [5u64, 9] {
            data.extend(64u32.to_ne_bytes());
            data.extend(2u32.to_ne_bytes());
            data.extend(1u64.to_ne_bytes());
            data.extend(folder.to_ne_bytes());
            data.extend([0; 40]);
        }
        let mut folders = HashSet::new();
        assert_eq!(parse(&data, &mut folders), Some(77));
        assert_eq!(folders, HashSet::from([5, 9]));
        for end in 0..data.len() {
            parse(&data[..end], &mut HashSet::new());
        }
        for position in 0..data.len() {
            let mut damaged = data.clone();
            damaged[position] = 0xff;
            parse(&damaged, &mut HashSet::new());
        }
    }
}
