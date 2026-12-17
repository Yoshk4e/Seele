use std::ffi::CString;
use std::path::PathBuf;

use windows::{
    Win32::{
        Foundation::HMODULE,
        System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleA},
    },
    core::PSTR,
};

pub fn get_module_base(name: Option<&str>) -> usize {
    let name = name.map(|n| CString::new(n).expect("invalid module name"));
    let handle = name.as_ref().map(|n| PSTR::from_raw(n.as_ptr() as *mut _));

    unsafe {
        GetModuleHandleA(handle.unwrap_or(PSTR::null()))
            .expect("failed to get module base")
            .0 as usize
    }
}

pub fn module_directory(module: HMODULE) -> Result<PathBuf, String> {
    let mut buffer = vec![0u16; 32768];
    // SAFETY: module comes from DLL_PROCESS_ATTACH, and buffer is writable for its entire length.
    let length = unsafe { GetModuleFileNameW(Some(module), &mut buffer) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("failed to read DLL path".to_owned());
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buffer[..length]));
    path.parent()
        .map(PathBuf::from)
        .ok_or_else(|| "DLL path has no parent".to_owned())
}
