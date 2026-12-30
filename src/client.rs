use std::sync::OnceLock;
use windows::Win32::System::{Diagnostics::Debug::ReadProcessMemory, Threading::GetCurrentProcess};

use crate::util;

pub struct ClientProfile {
    pub name: &'static str,
    pub set_url_rva: usize,
    pub fstring_assign_rva: usize,
    pub fmemory_free_rva: Option<usize>,
    pub cube_decrypt_rva: Option<usize>,
    pub logf_rva: usize,
    pub app_key_rva: usize,
    pub localization_key_rva: usize,
    pub compliance_key_wide_rva: Option<usize>,
    pub sdk_bases: &'static [(usize, &'static str)],
    pub proxy_enable_wide_rva: Option<usize>,
    pub anti_switch_wide_rva: Option<usize>,
}

const GLOBAL_SDK_BASES: &[(usize, &str)] = &[
    (0x9FF6038, "https://account-master-tp.happyelements.cn/"),
    (0x9FE0560, "https://login.elementagames.com/v3/"),
    (0x9FE0530, "https://loginapi.leyuansu.com/v3/"),
    (0x9FF6280, "https://accounth5-tp.happyelements.cn/"),
    (0x9FF62A8, "https://usercenter.elementagames.com/"),
    (0x9FF62D0, "https://account.leyuansu.com/"),
];

const CN_1_0_0_41_SDK_BASES: &[(usize, &str)] = &[
    (0x9FED378, "https://account-master-tp.happyelements.cn/"),
    (0x9FD79B0, "https://login.elementagames.com/v3/"),
    (0x9FD7980, "https://loginapi.leyuansu.com/v3/"),
    (0x9FED5C0, "https://accounth5-tp.happyelements.cn/"),
    (0x9FED5E8, "https://usercenter.elementagames.com/"),
    (0x9FED610, "https://account.leyuansu.com/"),
];

pub const GLOBAL_PROFILE: ClientProfile = ClientProfile {
    name: "global",
    set_url_rva: 0x1A9FB60,
    fstring_assign_rva: 0x1293690,
    fmemory_free_rva: None,
    cube_decrypt_rva: None,
    logf_rva: 0x135B330,
    app_key_rva: 0x9FDE8E0,
    localization_key_rva: 0x9FFCEA0,
    compliance_key_wide_rva: None,
    sdk_bases: GLOBAL_SDK_BASES,
    proxy_enable_wide_rva: None,
    anti_switch_wide_rva: None,
};

pub const CN_1_0_0_41_PROFILE: ClientProfile = ClientProfile {
    name: "cn-1.0.0.41",
    set_url_rva: 0x1A9F6E0,
    fstring_assign_rva: 0x12935D0,
    fmemory_free_rva: Some(0x12ED7B0),
    cube_decrypt_rva: Some(0x48AA790),
    logf_rva: 0x135B140,
    app_key_rva: 0x9FD5D30,
    localization_key_rva: 0x9FF4170,
    compliance_key_wide_rva: Some(0x9FFE770),
    sdk_bases: CN_1_0_0_41_SDK_BASES,
    proxy_enable_wide_rva: Some(0x9FF2818),
    anti_switch_wide_rva: Some(0x9FEFB28),
};

const ALL_PROFILES: &[&ClientProfile] = &[&GLOBAL_PROFILE, &CN_1_0_0_41_PROFILE];

static ACTIVE_PROFILE: OnceLock<&'static ClientProfile> = OnceLock::new();

pub fn detect_profile(expected_app_key: &str) -> Option<&'static ClientProfile> {
    let expected = expected_app_key.as_bytes();
    for &profile in ALL_PROFILES {
        if let Ok(bytes) = read(profile.app_key_rva, expected.len() + 1)
            && bytes[..expected.len()] == *expected
            && bytes[expected.len()] == 0
        {
            return Some(profile);
        }
    }
    None
}

pub fn set_active_profile(profile: &'static ClientProfile) {
    let _ = ACTIVE_PROFILE.set(profile);
}

pub fn active_profile() -> &'static ClientProfile {
    ACTIVE_PROFILE.get().copied().unwrap_or(&GLOBAL_PROFILE)
}

const DOS_PE_OFFSET: usize = 0x3C;
const PE_IMAGE_SIZE_OFFSET: usize = 0x50;
const MAX_PE_OFFSET: usize = 0x1000;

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
