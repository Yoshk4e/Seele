use std::{fs, path::Path};

use super::protected;

const KEY_FILE: &str = "seele_sdk_public_key.txt";
const APP_KEY_RVA: usize = 0x9FDE8E0;
const LOCALIZATION_KEY_RVA: usize = 0x9FFCEA0;
const APP_KEY: &str = concat!(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
    "kd8yy112w3su3dipez5r14KmsZ1U7Yz4lWB6KOwQgbSg5i2/c6c1qwPaVvNngZq5TNw6itYAlIn7U5MrLcT5GQ=="
);
const LOCALIZATION_KEY: &str = concat!(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
    "fGf4skNGnut0nuR7TzXXLpHQ+j0Os/80IxyClevqR5Pk6XQk4dHN6inrmgZ4yUtX1rKk/cSMmbNOK4yEnu7Kaw=="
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
    protected::replace_string(APP_KEY_RVA, APP_KEY, key)?;
    protected::replace_string(LOCALIZATION_KEY_RVA, LOCALIZATION_KEY, key)?;
    Ok(())
}
