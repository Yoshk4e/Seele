use std::{fs, path::Path};

use crate::client;

use super::protected;

const KEY_FILE: &str = "seele_sdk_public_key.txt";
pub const APP_KEY: &str = concat!(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
    "kd8yy112w3su3dipez5r14KmsZ1U7Yz4lWB6KOwQgbSg5i2/c6c1qwPaVvNngZq5TNw6itYAlIn7U5MrLcT5GQ=="
);
const LOCALIZATION_KEY: &str = concat!(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
    "fGf4skNGnut0nuR7TzXXLpHQ+j0Os/80IxyClevqR5Pk6XQk4dHN6inrmgZ4yUtX1rKk/cSMmbNOK4yEnu7Kaw=="
);
const COMPLIANCE_KEY: &str = concat!(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
    "49y/OR+xPWyjrL9LqCYWt9/6ZQKFu+0deC997VSVf2DhXlb+zdgb2TuuufomK97gzVIhWRKG8s8YWeU7n9B8VA=="
);
const SPKI_PREFIX: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE";

pub fn install(directory: &Path) -> Result<(), String> {
    let key_path = directory.join(KEY_FILE);
    let key_file = fs::read_to_string(&key_path)
        .map_err(|error| format!("cannot read {}: {error}", key_path.display()))?;
    let key = key_file.trim();
    if key.len() != APP_KEY.len()
        || !key.starts_with(SPKI_PREFIX)
        || !key.ends_with("==")
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
    {
        return Err("SDK key file must contain a Base64 DER P-256 public key".to_owned());
    }
    let profile = client::active_profile();
    protected::replace_string(profile.app_key_rva, APP_KEY, key)?;
    protected::replace_string(profile.localization_key_rva, LOCALIZATION_KEY, key)?;
    if let Some(rva) = profile.compliance_key_wide_rva {
        protected::replace_wide_string(rva, COMPLIANCE_KEY, key)?;
    }
    Ok(())
}
