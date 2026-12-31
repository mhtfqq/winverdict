//! Folder listings that include the file IDs used by the change journal.

use super::file_identity;
use std::cell::RefCell;
use std::fs::OpenOptions;
use std::io;
use std::mem::offset_of;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
    ERROR_NOT_SUPPORTED, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FileIdBothDirectoryInfo, GetFileInformationByHandleEx,
};

/// `u64` elements, because the records are aligned to eight bytes.
const BUFFER_LEN: usize = 64 * 1024 / 8;
/// Set in the reparse tags of junctions and symbolic links, but not of cloud files.
const NAME_SURROGATE: u32 = 0x2000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderItem {
    pub name: String,
    /// `false` for links to folders.
    pub is_dir: bool,
    /// A folder whose content does not have to be downloaded first.
    pub listable: bool,
    /// 0 if the file system does not report it.
    pub file_id: u64,
}

impl FolderItem {
    fn new(name: String, attributes: u32, reparse_tag: u32, file_id: u64) -> Self {
        let has = |flag: u32| attributes & flag != 0;
        let link = has(FILE_ATTRIBUTE_REPARSE_POINT.0) && reparse_tag & NAME_SURROGATE != 0;
        let is_dir = has(FILE_ATTRIBUTE_DIRECTORY.0) && !link;
        Self {
            name,
            is_dir,
            listable: is_dir && !has(FILE_ATTRIBUTE_RECALL_ON_OPEN.0),
            file_id,
        }
    }
}

/// Lists a folder. Names that are not valid Unicode are left out.
pub fn list_folder(path: &Path) -> io::Result<Vec<FolderItem>> {
    thread_local! {
        static BUFFER: RefCell<Vec<u64>> = RefCell::new(vec![0; BUFFER_LEN]);
    }
    let folder = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)?;
    BUFFER.with_borrow_mut(|buffer| {
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let result = unsafe {
                GetFileInformationByHandleEx(
                    HANDLE(folder.as_raw_handle()),
                    FileIdBothDirectoryInfo,
                    buffer.as_mut_ptr().cast(),
                    (BUFFER_LEN * 8) as u32,
                )
            };
            if let Err(error) = result {
                let is = |code: windows::Win32::Foundation::WIN32_ERROR| {
                    error.code() == code.to_hresult()
                };
                if is(ERROR_NO_MORE_FILES) || first && is(ERROR_FILE_NOT_FOUND) {
                    return Ok(items);
                }
                let unsupported = is(ERROR_INVALID_PARAMETER)
                    || is(ERROR_INVALID_FUNCTION)
                    || is(ERROR_NOT_SUPPORTED);
                return if first && unsupported {
                    list_without_ids(path)
                } else {
                    Err(error.into())
                };
            }
            first = false;
            // SAFETY: The buffer is initialized, and any `u64` consists of eight valid bytes.
            let bytes =
                unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast(), BUFFER_LEN * 8) };
            parse(bytes, &mut items);
        }
    })
}

fn list_without_ids(path: &Path) -> io::Result<Vec<FolderItem>> {
    let mut items = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if let (Ok(meta), Ok(name)) = (entry.metadata(), entry.file_name().into_string()) {
            let mut item = FolderItem::new(name, meta.file_attributes(), 0, 0);
            item.is_dir = meta.is_dir();
            item.listable &= item.is_dir;
            items.push(item);
        }
    }
    Ok(items)
}

/// Decodes `FILE_ID_BOTH_DIR_INFO` records.
fn parse(mut records: &[u8], items: &mut Vec<FolderItem>) {
    let number = |data: &[u8], at: usize| {
        let bytes = data.get(at..at + 4)?;
        Some(u32::from_ne_bytes(bytes.try_into().ok()?))
    };
    loop {
        let item = (|| {
            let len = number(records, offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength))? as usize;
            let start = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            let name: Vec<u16> = records
                .get(start..start.checked_add(len)?)?
                .as_chunks()
                .0
                .iter()
                .map(|unit| u16::from_ne_bytes(*unit))
                .collect();
            let name = String::from_utf16(&name).ok()?;
            let id = offset_of!(FILE_ID_BOTH_DIR_INFO, FileId);
            let file_id = u64::from_ne_bytes(records.get(id..id + 8)?.try_into().ok()?);
            let attributes = number(records, offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes))?;
            // Holds the reparse tag if there is one.
            let tag = number(records, offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize))?;
            let real = !matches!(name.as_str(), "" | "." | "..");
            real.then(|| FolderItem::new(name, attributes, tag, file_id))
        })();
        items.extend(item);
        match number(records, 0) {
            Some(next) if next > 0 && (next as usize) < records.len() => {
                records = &records[next as usize..];
            }
            _ => return,
        }
    }
}

/// The file ID of a file or folder, without following links.
pub fn file_id(path: &Path) -> Option<u64> {
    let file = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path);
    match file {
        Ok(file) => file_identity(&file).map(|(_, id)| id),
        // The folder above may still show what cannot be opened.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let name = path.file_name()?;
            let items = list_folder(path.parent()?).ok()?;
            let item = items.into_iter().find(|item| *item.name == *name)?;
            Some(item.file_id)
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_agrees_with_the_standard_library() {
        // Contains links, and more names than fit into the buffer.
        for folder in [r"C:\Users", r"C:\Windows\System32", r"C:\Windows"] {
            let folder = Path::new(folder);
            let mut expected: Vec<(String, bool)> = std::fs::read_dir(folder)
                .unwrap()
                .flatten()
                .map(|e| {
                    let is_dir = e.metadata().unwrap().is_dir();
                    (e.file_name().into_string().unwrap(), is_dir)
                })
                .collect();
            let items = list_folder(folder).unwrap();
            for item in items.iter().filter(|item| item.is_dir).take(20) {
                assert_eq!(file_id(&folder.join(&item.name)), Some(item.file_id));
            }
            let mut found: Vec<(String, bool)> =
                items.into_iter().map(|i| (i.name, i.is_dir)).collect();
            expected.sort_unstable();
            found.sort_unstable();
            assert!(found == expected, "{}", folder.display());
        }
        assert!(list_folder(Path::new(r"C:\does not exist")).is_err());
    }

    #[test]
    fn damaged_records_never_panic() {
        let name = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        let mut data = vec![0u8; name + 8];
        data[0] = (name + 8) as u8;
        data[offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength)] = 2;
        data[name] = b'a';
        let mut second = data.clone();
        second[0] = 0;
        data.extend(second);
        let parsed = |data: &[u8]| {
            let mut items = Vec::new();
            parse(data, &mut items);
            items
        };
        assert_eq!(parsed(&data).len(), 2);
        for end in 0..data.len() {
            parsed(&data[..end]);
        }
        for position in 0..data.len() {
            let mut damaged = data.clone();
            damaged[position] = 0xff;
            parsed(&damaged);
        }
    }
}
