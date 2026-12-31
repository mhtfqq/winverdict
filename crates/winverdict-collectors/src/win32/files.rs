//! Drives, file identity, hashing and Explorer integration for the storage analysis.

use super::to_wide;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Cryptography::{
    BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptHashData,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetDriveTypeW, GetFileInformationByHandle, GetLogicalDrives,
};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems};
use windows::core::PCWSTR;

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

fn drive_type(letter: char) -> u32 {
    let root = to_wide(&format!("{letter}:\\"));
    unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) }
}

fn is_local_drive(letter: char) -> bool {
    matches!(drive_type(letter), DRIVE_REMOVABLE | DRIVE_FIXED)
}

/// Root folders of all fixed and removable drives that are ready.
pub fn local_drives() -> Vec<PathBuf> {
    drives(is_local_drive)
}

/// Like [`local_drives`], but without drives that the user may want to eject.
pub fn fixed_drives() -> Vec<PathBuf> {
    drives(|letter| drive_type(letter) == DRIVE_FIXED)
}

fn drives(accept: impl Fn(char) -> bool) -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    ('A'..='Z')
        .enumerate()
        .filter(|(bit, letter)| mask & (1 << bit) != 0 && accept(*letter))
        .map(|(_, letter)| PathBuf::from(format!("{letter}:\\")))
        .filter(|root| root.read_dir().is_ok())
        .collect()
}

/// Whether a folder is on a drive of this PC. Network locations are never scanned.
pub fn is_on_local_drive(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => is_local_drive(letter as char),
            _ => false,
        },
        _ => false,
    }
}

/// Volume and file number, which all hard links of a file share.
pub fn file_identity(file: &File) -> Option<(u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.ok()?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some((info.dwVolumeSerialNumber, index))
}

/// SHA-256 from the Windows cryptography library.
pub struct Sha256(BCRYPT_HASH_HANDLE);

impl Sha256 {
    pub fn new() -> Option<Self> {
        let mut handle = BCRYPT_HASH_HANDLE::default();
        unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut handle, None, None, 0) }
            .is_ok()
            .then_some(Self(handle))
    }

    pub fn update(&mut self, data: &[u8]) -> Option<()> {
        unsafe { BCryptHashData(self.0, data, 0) }
            .is_ok()
            .then_some(())
    }

    pub fn finish(self) -> Option<[u8; 32]> {
        let mut digest = [0u8; 32];
        unsafe { BCryptFinishHash(self.0, &mut digest, 0) }
            .is_ok()
            .then_some(digest)
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        let _ = unsafe { BCryptDestroyHash(self.0) };
    }
}

struct ItemId(*mut ITEMIDLIST);

impl Drop for ItemId {
    fn drop(&mut self) {
        unsafe { ILFree(Some(self.0)) };
    }
}

/// Opens an Explorer window with `path` selected. The file itself is not opened.
pub fn show_in_explorer(path: &Path) {
    let path = to_wide(&path.to_string_lossy());
    // Explorer may take seconds to answer, and the call needs its own COM apartment.
    let _ = std::thread::Builder::new()
        .name("winverdict-explorer".to_string())
        .spawn(move || unsafe {
            if CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_err() {
                return;
            }
            let item = ItemId(ILCreateFromPathW(PCWSTR(path.as_ptr())));
            if !item.0.is_null() {
                let _ = SHOpenFolderAndSelectItems(item.0, None, 0);
            }
            drop(item);
            CoUninitialize();
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_reference_value() {
        let mut hash = Sha256::new().unwrap();
        hash.update(b"a").unwrap();
        hash.update(b"bc").unwrap();
        let hex: String = hash
            .finish()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn network_locations_are_not_local() {
        assert!(is_on_local_drive(&super::super::windows_dir()));
        assert!(local_drives().iter().all(|d| is_on_local_drive(d)));
        assert!(!is_on_local_drive(Path::new(r"\\server\share")));
        assert!(!is_on_local_drive(Path::new("relative")));
    }
}
