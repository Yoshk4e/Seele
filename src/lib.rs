#![feature(unboxed_closures, default_field_values, trait_alias)]

mod client;
pub mod engine;
pub mod patches;
pub mod util;

use engine::Session;
use std::{
    fs,
    path::Path,
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{HINSTANCE, HMODULE},
    System::{Console, SystemServices::DLL_PROCESS_ATTACH},
};

const INITIAL_PROBE_DELAY: Duration = Duration::from_secs(1);
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:10010";
const SERVER_FILE: &str = "seele_server.txt";

static SERVER_URL: OnceLock<String> = OnceLock::new();

pub fn server_url() -> &'static str {
    SERVER_URL.get().map_or(DEFAULT_SERVER_URL, String::as_str)
}

fn load_server_url(directory: &Path) -> String {
    let path = directory.join(SERVER_FILE);
    match fs::read_to_string(&path) {
        Ok(content) => {
            let trimmed = content.trim().trim_end_matches('/');
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                return trimmed.to_owned();
            }
            DEFAULT_SERVER_URL.to_owned()
        }
        Err(_) => DEFAULT_SERVER_URL.to_owned(),
    }
}

fn wait_for_profile() -> Option<&'static client::ClientProfile> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        if let Some(profile) = client::detect_profile(patches::sdk_crypto::APP_KEY) {
            return Some(profile);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(PROBE_INTERVAL);
    }
}

fn patcher(module: HMODULE) {
    // SAFETY: creating a console has no Rust memory preconditions, an existing console is harmless.
    let _ = unsafe { Console::AllocConsole() };
    let directory = match util::module_directory(module) {
        Ok(directory) => directory,
        Err(error) => {
            eprintln!("[seele] cannot locate public-key file: {error}");
            return;
        }
    };
    let Some(profile) = wait_for_profile() else {
        eprintln!("[seele] unsupported client binary: could not match Global or CN 1.0.0.41 layout");
        return;
    };
    client::set_active_profile(profile);
    println!("[seele] detected client profile: {}", profile.name);

    let url = load_server_url(&directory);
    let _ = SERVER_URL.set(url);
    println!("[seele] target server: {}", server_url());

    if let Err(error) = patches::sdk_crypto::install(&directory) {
        eprintln!("[seele] SDK key patch failed: {error}");
        return;
    }

    let mut session = Session::new("seele");
    session.install(patches::http::HttpPatch);
    session.install(patches::ue_log::UeLogPatch);
    session.install(patches::sdk_url::SdkUrlPatch);
    session.persist();
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
unsafe extern "system" fn DllMain(module: HINSTANCE, call_reason: u32, _: *mut ()) -> bool {
    if call_reason == DLL_PROCESS_ATTACH {
        // SAFETY: runs at DLL_PROCESS_ATTACH before Unreal initializes libcurl.
        unsafe {
            std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
            std::env::set_var("no_proxy", "127.0.0.1,localhost");
        }
        let module_address = module.0 as usize;
        let worker = thread::Builder::new()
            .name("seele-init".to_owned())
            .spawn(move || {
                thread::sleep(INITIAL_PROBE_DELAY);
                patcher(HMODULE(module_address as *mut _));
            });
        if let Err(error) = worker {
            eprintln!("[seele] cannot start patcher thread: {error}");
            return false;
        }
    }

    true
}
