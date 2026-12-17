#![feature(unboxed_closures, default_field_values, trait_alias)]

mod client;
pub mod engine;
pub mod patches;
pub mod util;

use engine::Session;
use std::{thread, time::Duration};
use windows::Win32::{
    Foundation::HINSTANCE,
    System::{Console, SystemServices::DLL_PROCESS_ATTACH},
};

const INITIALIZATION_DELAY: Duration = Duration::from_secs(5);

fn patcher() {
    // SAFETY: creating a console has no Rust memory preconditions, an existing console is harmless.
    let _ = unsafe { Console::AllocConsole() };
    if let Err(error) = client::validate() {
        eprintln!("[seele] patching aborted: {error}");
        return;
    }
    let directory = match util::module_directory("seele.dll") {
        Ok(directory) => directory,
        Err(error) => {
            eprintln!("[seele] cannot locate public-key file: {error}");
            return;
        }
    };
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
unsafe extern "system" fn DllMain(_: HINSTANCE, call_reason: u32, _: *mut ()) -> bool {
    if call_reason == DLL_PROCESS_ATTACH {
        let worker = thread::Builder::new()
            .name("seele-init".to_owned())
            .spawn(|| {
                thread::sleep(INITIALIZATION_DELAY);
                patcher();
            });
        if let Err(error) = worker {
            eprintln!("[seele] cannot start patcher thread: {error}");
            return false;
        }
    }

    true
}
