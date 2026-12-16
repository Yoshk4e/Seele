use windows::Win32::System::Memory::{PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualProtect};

use crate::util;

pub fn replace_string(rva: usize, expected: &str, replacement: &str) -> Result<(), String> {
    if replacement.len() > expected.len() || replacement.as_bytes().contains(&0) {
        return Err(format!("replacement does not fit string at RVA 0x{rva:X}"));
    }
    let address = util::get_module_base(None) + rva;
    // SAFETY: callers supply string RVAs from the supported client
    let current = unsafe { std::slice::from_raw_parts(address as *const u8, expected.len() + 1) };
    if current[..expected.len()] != *expected.as_bytes() || current[expected.len()] != 0 {
        return Err(format!("original string at RVA 0x{rva:X} does not match"));
    }
    let mut bytes = replacement.as_bytes().to_vec();
    bytes.resize(expected.len() + 1, 0);
    let mut old = PAGE_PROTECTION_FLAGS::default();
    // SAFETY: the validated string occupies this mapped range, protection is restored after copying.
    unsafe {
        VirtualProtect(address as *const _, bytes.len(), PAGE_READWRITE, &mut old)
            .map_err(|error| error.to_string())?;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
        VirtualProtect(address as *const _, bytes.len(), old, &mut old)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
