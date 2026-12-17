use windows::Win32::System::{Diagnostics::Debug::ReadProcessMemory, Threading::GetCurrentProcess};

use crate::util;

pub const SET_URL_RVA: usize = 0x1A9FB60;
pub const FSTRING_ASSIGN_RVA: usize = 0x1293690;
pub const LOGF_RVA: usize = 0x135B330;

const DOS_PE_OFFSET: usize = 0x3C;
const PE_IMAGE_SIZE_OFFSET: usize = 0x50;
const MAX_PE_OFFSET: usize = 0x1000;
const SET_URL_PREFIX: &[u8] = &[0x83, 0xB9, 0x68, 0x01, 0, 0, 0x01, 0x75, 0x1C];
const ASSIGN_PREFIX: &[u8] = &[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9];
const LOGF_PREFIX: &[u8] = &[0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18];

fn image_size() -> Result<usize, String> {
    let base = util::get_module_base(None);
    // SAFETY: the main module is a loaded Windows PE image.
    let pe_offset = unsafe { ((base + DOS_PE_OFFSET) as *const u32).read_unaligned() } as usize;
    if pe_offset > MAX_PE_OFFSET {
        return Err("invalid executable PE header".to_owned());
    }
    // SAFETY: the loaded PE header contains SizeOfImage at this bounded header offset.
    Ok(
        unsafe { ((base + pe_offset + PE_IMAGE_SIZE_OFFSET) as *const u32).read_unaligned() }
            as usize,
    )
}

pub fn read(rva: usize, length: usize) -> Result<Vec<u8>, String> {
    let size = image_size()?;
    if rva.checked_add(length).is_none_or(|end| end > size) {
        return Err(format!(
            "client RVA 0x{rva:X} is outside image size 0x{size:X}"
        ));
    }
    let address = util::get_module_base(None) + rva;
    let mut bytes = vec![0; length];
    // SAFETY: the output buffer is valid for length bytes. ReadProcessMemory checks source accessibility.
    unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as *const _,
            bytes.as_mut_ptr().cast(),
            length,
            None,
        )
    }
    .map_err(|error| format!("cannot read client RVA 0x{rva:X}: {error}"))?;
    Ok(bytes)
}

pub fn validate() -> Result<(), String> {
    for (rva, expected) in [
        (SET_URL_RVA, SET_URL_PREFIX),
        (FSTRING_ASSIGN_RVA, ASSIGN_PREFIX),
        (LOGF_RVA, LOGF_PREFIX),
    ] {
        let actual = read(rva, expected.len())?;
        if actual != expected {
            return Err(format!(
                "unsupported client hook bytes at RVA 0x{rva:X}: {actual:02X?}"
            ));
        }
    }
    Ok(())
}
