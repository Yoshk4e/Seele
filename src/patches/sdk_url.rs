use crate::{
    client,
    engine::{Patch, Session},
};

use super::protected;

pub struct SdkUrlPatch;

impl Patch for SdkUrlPatch {
    fn install(&self, _session: &mut Session) {
        let profile = client::active_profile();
        let target_url = format!("{}/", crate::server_url());
        for &(rva, original) in profile.sdk_bases {
            match protected::replace_string(rva, original, &target_url) {
                Ok(()) => println!("SDK base: {original} -> {target_url}"),
                Err(error) => eprintln!("[seele] SDK URL patch failed: {error}"),
            }
        }
        if let Some(rva) = profile.proxy_enable_wide_rva {
            match protected::replace_wide_string(rva, "ProxyEnable", "ProxyDisabl") {
                Ok(()) => println!("SDK proxy bypass: ProxyEnable -> ProxyDisabl"),
                Err(error) => eprintln!("[seele] SDK proxy bypass failed: {error}"),
            }
        }
        if let Some(rva) = profile.anti_switch_wide_rva {
            match protected::replace_wide_string(rva, "gsp_anti_switch", "gsp_anti_disabl") {
                Ok(()) => println!("SDK anti-addiction bypass: gsp_anti_switch -> gsp_anti_disabl"),
                Err(error) => eprintln!("[seele] SDK anti-addiction bypass failed: {error}"),
            }
        }
    }
}
