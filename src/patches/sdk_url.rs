use crate::engine::{Patch, Session};

use super::protected;

const SDK_BASES: &[(usize, &str)] = &[
    (0x9FF6038, "https://account-master-tp.happyelements.cn/"),
    (0x9FE0560, "https://login.elementagames.com/v3/"),
    (0x9FE0530, "https://loginapi.leyuansu.com/v3/"),
    (0x9FF6280, "https://accounth5-tp.happyelements.cn/"),
    (0x9FF62A8, "https://usercenter.elementagames.com/"),
    (0x9FF62D0, "https://account.leyuansu.com/"),
];

const LOCAL_URL: &str = "http://127.0.0.1:10010/";

pub struct SdkUrlPatch;

impl Patch for SdkUrlPatch {
    fn install(&self, _session: &mut Session) {
        for &(rva, original) in SDK_BASES {
            match protected::replace_string(rva, original, LOCAL_URL) {
                Ok(()) => println!("SDK base: {original} -> {LOCAL_URL}"),
                Err(error) => eprintln!("[seele] SDK URL patch failed: {error}"),
            }
        }
    }
}
