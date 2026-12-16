use crate::util;

pub const SET_URL_RVA: usize = 0x1A9FB60;
pub const FSTRING_ASSIGN_RVA: usize = 0x1293690;
pub const LOGF_RVA: usize = 0x135B330;

const IMAGE_SIZE: usize = 0xE5EC000;
const SET_URL_PREFIX: &[u8] = &[0x83, 0xB9, 0x68, 0x01, 0, 0, 0x01, 0x75, 0x1C];
const ASSIGN_PREFIX: &[u8] = &[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9];
const LOGF_PREFIX: &[u8] = &[0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18];

pub fn validate() -> Result<(), &'static str> {
    let base = util::get_module_base(None);
    // SAFETY: the main module is a loaded Windows PE image
    let pe_offset = unsafe { ((base + 0x3C) as *const u32).read_unaligned() } as usize;
    if pe_offset > 0x1000 {
        return Err("invalid executable PE header");
    }
    // SAFETY: a loaded PE header contains the optional-header image size at PE + 0x50
    let image_size = unsafe { ((base + pe_offset + 0x50) as *const u32).read_unaligned() } as usize;
    if image_size != IMAGE_SIZE {
        return Err("unsupported client image size");
    }
    for (rva, expected) in [
        (SET_URL_RVA, SET_URL_PREFIX),
        (FSTRING_ASSIGN_RVA, ASSIGN_PREFIX),
        (LOGF_RVA, LOGF_PREFIX),
    ] {
        // SAFETY: all expected RVAs lie within the supported executable's mapped image.
        let actual =
            unsafe { std::slice::from_raw_parts((base + rva) as *const u8, expected.len()) };
        if actual != expected {
            return Err("unsupported client hook bytes");
        }
    }
    Ok(())
}
