use crate::{
    client,
    engine::{HookTarget, JmpContext, Patch, RetContext, Session},
    util,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct FString {
    data: *const u16,
    num: i32,
    max: i32,
}

type FStringAssign = unsafe extern "C" fn(dst: *mut FString, src: *const FString) -> *mut FString;
type FMemoryFree = unsafe extern "C" fn(ptr: *mut std::ffi::c_void);
type CubeDecryptFn = unsafe extern "C" fn(
    out: *mut FString,
    iv_seed: *mut FString,
    body: *mut FString,
) -> *mut FString;

pub struct HttpPatch;

impl Patch for HttpPatch {
    fn install(&self, session: &mut Session) {
        let base = util::get_module_base(None);
        let profile = client::active_profile();
        session.attach(
            HookTarget::from_rva(base, profile.set_url_rva),
            hook_curl_set_url,
        );
        if let Some(cube_decrypt_rva) = profile.cube_decrypt_rva {
            session.replace(
                HookTarget::from_rva(base, cube_decrypt_rva),
                hook_cube_decrypt,
            );
        }
    }
}

fn hook_cube_decrypt(ctx: &mut RetContext) -> usize {
    let regs = ctx.regs();
    let out = regs.rcx as *mut FString;
    let iv_seed = regs.rdx as *mut FString;
    let body = regs.r8 as *mut FString;

    unsafe {
        let is_plain_json = !body.is_null()
            && !(*body).data.is_null()
            && (*body).num > 1
            && *(*body).data == b'{' as u16;

        if is_plain_json {
            // Transfer ownership of body's FMemory buffer into out, and free by-value iv_seed.
            *out = *body;
            (*body).data = std::ptr::null();
            (*body).num = 0;
            (*body).max = 0;
            if !iv_seed.is_null()
                && !(*iv_seed).data.is_null()
                && let Some(free_rva) = client::active_profile().fmemory_free_rva
            {
                let free: FMemoryFree = std::mem::transmute(util::get_module_base(None) + free_rva);
                free((*iv_seed).data as *mut std::ffi::c_void);
                (*iv_seed).data = std::ptr::null();
                (*iv_seed).num = 0;
                (*iv_seed).max = 0;
            }
            return out as usize;
        }

        let orig: CubeDecryptFn = std::mem::transmute(ctx.trampoline);
        orig(out, iv_seed, body) as usize
    }
}

fn hook_curl_set_url(ctx: &mut JmpContext) {
    let f_string = ctx.regs().rdx as *mut FString;

    let url = unsafe {
        let length = (*f_string).num - 1;
        let slice = std::slice::from_raw_parts((*f_string).data, length.max(0) as usize);
        String::from_utf16_lossy(slice)
    };

    println!("FCurlHttpRequest::SetURL: {url}");

    let mut new_url = String::from(crate::server_url());
    url.split('/').skip(3).for_each(|s| {
        new_url.push('/');
        new_url.push_str(s);
    });

    let buf = new_url.encode_utf16().chain([0]).collect::<Vec<_>>();
    let src = FString {
        data: buf.as_ptr(),
        num: buf.len() as i32,
        max: buf.len() as i32,
    };

    unsafe {
        let assign: FStringAssign = std::mem::transmute(
            util::get_module_base(None) + client::active_profile().fstring_assign_rva,
        );
        assign(f_string, &src);
    }
}
