use super::{AlignedBuf, from_wide_slice, to_wide};
use std::ffi::c_void;
use std::path::Path;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::core::PCWSTR;

/// Reads `CompanyName` from a binary's version resource.
pub fn file_company_name(path: &Path) -> Option<String> {
    let wide = to_wide(&path.to_string_lossy());
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None) };
    if size == 0 {
        return None;
    }
    let mut block = AlignedBuf::new(size as usize);
    unsafe { GetFileVersionInfoW(PCWSTR(wide.as_ptr()), None, size, block.as_mut_ptr()) }.ok()?;

    // Language/code page pairs the resource was compiled with, then the two usual defaults.
    let mut tables = Vec::new();
    if let Some((ptr, bytes)) = query(&block, r"\VarFileInfo\Translation") {
        let pairs = unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), bytes as usize / 2) };
        tables.extend(
            pairs
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| format!("{:04x}{:04x}", p[0], p[1])),
        );
    }
    tables.extend(["040904b0".to_string(), "040904e4".to_string()]);

    tables.iter().find_map(|table| {
        let (ptr, chars) = query(&block, &format!(r"\StringFileInfo\{table}\CompanyName"))?;
        let text = unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), chars as usize) };
        let name = from_wide_slice(text).trim().to_string();
        (!name.is_empty()).then_some(name)
    })
}

/// Returns a pointer into `block` and the length reported by `VerQueryValueW`.
fn query(block: &AlignedBuf, sub_block: &str) -> Option<(*const c_void, u32)> {
    let wide = to_wide(sub_block);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    let ok = unsafe { VerQueryValueW(block.as_ptr(), PCWSTR(wide.as_ptr()), &mut ptr, &mut len) };
    (ok.as_bool() && !ptr.is_null() && len > 0).then_some((ptr.cast_const(), len))
}
