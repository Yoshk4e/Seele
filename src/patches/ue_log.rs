use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use windows::Win32::System::{Diagnostics::Debug::ReadProcessMemory, Threading::GetCurrentProcess};

use crate::{
    client,
    engine::{HookTarget, JmpContext, Patch, Session},
    util,
};

pub struct UeLogPatch;

impl Patch for UeLogPatch {
    fn install(&self, session: &mut Session) {
        let base = util::get_module_base(None);
        session.attach(
            HookTarget::from_rva(base, client::active_profile().logf_rva),
            hook_ue_logf,
        );
    }
}

#[repr(C)]
struct LogCallSite {
    fmt: *const u16,
    file: *const u8,
    line: u32,
    verbosity: u8,
}

struct VaCursor {
    r8: u64,
    r9: u64,
    stack: usize,
    idx: usize,
}

impl VaCursor {
    fn next(&mut self) -> u64 {
        let v = match self.idx {
            0 => self.r8,
            1 => self.r9,
            n => safe_read_u64(self.stack.wrapping_add((n - 2) * 8)).unwrap_or(0),
        };
        self.idx += 1;
        v
    }
}

static LOG_FILE: OnceLock<Option<Mutex<File>>> = OnceLock::new();

const LOG_PATH: &str = "ue_log.txt";

fn log_file() -> Option<&'static Mutex<File>> {
    LOG_FILE
        .get_or_init(|| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(LOG_PATH)
                .ok()
                .map(Mutex::new)
        })
        .as_ref()
}

fn write_log_line(line: &str) {
    let Some(lock) = log_file() else { return };
    let Ok(mut file) = lock.lock() else { return };

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let _ = writeln!(file, "[{ts}] {line}");
}

fn safe_read_bytes(addr: usize, buf: &mut [u8]) -> usize {
    if addr < 0x10000 {
        return 0;
    }
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            addr as *const _,
            buf.as_mut_ptr().cast(),
            buf.len(),
            Some(&mut read),
        )
    };
    if ok.is_ok() { read } else { 0 }
}

fn safe_read_u64(addr: usize) -> Option<u64> {
    let mut buf = [0u8; 8];
    if safe_read_bytes(addr, &mut buf) == 8 {
        Some(u64::from_le_bytes(buf))
    } else {
        None
    }
}

fn safe_read_wstr(addr: usize) -> String {
    let mut raw = [0u8; 512];
    let n = safe_read_bytes(addr, &mut raw) & !1;
    if n < 2 {
        return String::new();
    }
    let mut units = Vec::with_capacity(n / 2);
    for chunk in raw[..n].chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn safe_read_cstr(addr: usize) -> String {
    let mut raw = [0u8; 256];
    let n = safe_read_bytes(addr, &mut raw);
    if n == 0 {
        return String::new();
    }
    let end = raw[..n].iter().position(|&b| b == 0).unwrap_or(n);
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn hook_ue_logf(ctx: &mut JmpContext) {
    let regs = ctx.regs();
    let site_addr = regs.rdx as usize;
    let mut site_raw = [0u8; std::mem::size_of::<LogCallSite>()];
    if safe_read_bytes(site_addr, &mut site_raw) != site_raw.len() {
        return;
    }
    let site: LogCallSite = unsafe { std::ptr::read_unaligned(site_raw.as_ptr().cast()) };
    let fmt = safe_read_wstr(site.fmt as usize);
    if fmt.is_empty() {
        return;
    }

    let mut cursor = VaCursor {
        r8: regs.r8,
        r9: regs.r9,
        stack: (regs.rsp as usize).wrapping_add(0x28),
        idx: 0,
    };

    let message = format_message(&fmt, &mut cursor);
    let line = format!("[UE_LOG] v{} {message}", site.verbosity);
    println!("{line}");
    write_log_line(&line);
}

fn format_message(fmt: &str, va: &mut VaCursor) -> String {
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();

    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }

        let mut spec = String::new();
        let conv = loop {
            match chars.next() {
                Some('*') => {
                    let _ = va.next();
                    spec.push('*');
                }
                Some(c) if "diouxXeEfFgGaAcspn%".contains(c) => break c,
                Some(c) => spec.push(c),
                None => return out,
            }
        };

        match conv {
            '%' => out.push('%'),
            'd' | 'i' => out.push_str(&(va.next() as i64).to_string()),
            'u' => out.push_str(&va.next().to_string()),
            'x' => out.push_str(&format!("{:x}", va.next())),
            'X' => out.push_str(&format!("{:X}", va.next())),
            'c' => {
                if let Some(ch) = char::from_u32(va.next() as u32) {
                    out.push(ch);
                }
            }
            'p' => out.push_str(&format!("{:#x}", va.next())),
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'a' | 'A' => {
                out.push_str(&format!("{:.3}", f64::from_bits(va.next())));
            }
            's' => {
                let ptr = va.next() as usize;
                if spec.contains('h') {
                    out.push_str(&safe_read_cstr(ptr));
                } else {
                    out.push_str(&safe_read_wstr(ptr));
                }
            }
            _ => {
                let _ = va.next();
                out.push('?');
            }
        }
    }

    out
}
