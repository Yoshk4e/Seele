use windows::Win32::System::Memory::{PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualProtect};

use crate::{client, util};

pub fn replace_string(rva: usize, expected: &str, replacement: &str) -> Result<(), String> {
    if replacement.len() > expected.len() || replacement.as_bytes().contains(&0) {
        return Err(format!("replacement does not fit string at RVA 0x{rva:X}"));
    }
    let address = util::get_module_base(None) + rva;
    let current = client::read(rva, expected.len() + 1)?;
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

pub fn replace_wide_string(rva: usize, expected: &str, replacement: &str) -> Result<(), String> {
    let expected_units: Vec<u16> = expected.encode_utf16().collect();
    let replacement_units: Vec<u16> = replacement.encode_utf16().collect();
    if replacement_units.len() > expected_units.len() || replacement_units.contains(&0) {
        return Err(format!(
            "replacement does not fit wide string at RVA 0x{rva:X}"
        ));
    }
    let byte_len = (expected_units.len() + 1) * 2;
    let current = client::read(rva, byte_len)?;
    let expected_bytes: Vec<u8> = expected_units
        .iter()
        .chain(std::iter::once(&0u16))
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    if current != expected_bytes {
        return Err(format!(
            "original wide string at RVA 0x{rva:X} does not match"
        ));
    }
    let mut padded = replacement_units;
    padded.resize(expected_units.len() + 1, 0);
    let bytes: Vec<u8> = padded.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let address = util::get_module_base(None) + rva;
    let mut old = PAGE_PROTECTION_FLAGS::default();
    // SAFETY: the validated UTF-16LE string occupies this mapped range, protection is restored after copying.
    unsafe {
        VirtualProtect(address as *const _, bytes.len(), PAGE_READWRITE, &mut old)
            .map_err(|error| error.to_string())?;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
        VirtualProtect(address as *const _, bytes.len(), old, &mut old)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
