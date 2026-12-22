//! verfy-hook: Verfy's hook client without Python (0.83.0).
//!
//! An agent runs Verfy's hook on every tool call. With `verfy hookd enable` the rules are already loaded in a daemon,
//! and what is left is starting a client to ask it: Python takes tens of milliseconds just to start. This client asks
//! the same daemon over the same protocol (hookd.py: a Unix socket or a loopback port, HMAC-SHA256 both ways with the
//! secret in `hookd.state`) and starts in about a millisecond.
//!
//! It never decides anything itself, and it is never more permissive than the Python hook:
//! - `verfy-hook --verfy-version V --fallback <the Python hook command> hook <event>` (`--` works too, outside PowerShell): the daemon's answer when it gives one
//!   that checks; otherwise the Python hook command after `--` runs, with the same input, and answers;
//! - for a gate (an event that decides whether a tool runs), anything that goes wrong refuses the call in the agent's
//!   own format and exits 2: an answer that is not one JSON object, the Python hook failing to start or exiting with
//!   anything but 0 or 2, no answer within the deadline (25 s, `VERFY_HOOK_DEADLINE` may only shorten it), a panic;
//! - under an administrator's lock (`sudo verfy protect on`), the Python hook always answers, as it does in Python.
//!
//! No dependencies: SHA-256, HMAC and the JSON check are here, so nothing else is downloaded to build it.

use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{self, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

const MAGIC_Q: &[u8] = b"VFYQ1";
const MAGIC_A: &[u8] = b"VFYA1";
const MAX: usize = 16 * 1024 * 1024;
const NOT_HANDLED: i64 = 254;
const DEADLINE: f64 = 25.0;
const ENV_PREFIXES: &[&str] = &[
    "VERFY_", "CLAUDE_", "CURSOR_", "GEMINI_", "CODEX_", "COPILOT_", "WINDSURF_", "DEVIN_", "KIRO_", "CLINE_", "CI",
    "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "TEAMCITY_VERSION", "CIRCLECI",
];
pub const GATES: &[&str] = &[
    "pre-tool-use", "cursor", "codex", "gemini", "copilot", "windsurf", "devin", "qwen", "droid", "augment", "opencode",
    "kiro", "cline",
];

// ------------------------------------------------------------------ SHA-256 and HMAC

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// HMAC-SHA256 as hex, as hookd.hmac256 computes it.
pub fn hmac256(key: &[u8], msg: &[u8]) -> String {
    let mut k = if key.len() > 64 { sha256(key).to_vec() } else { key.to_vec() };
    k.resize(64, 0);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&sha256(&inner));
    hex(&sha256(&outer))
}

fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ------------------------------------------------------------------ framing

pub fn frame(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

pub fn unframe(data: &[u8], n: usize) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    for _ in 0..n {
        if i + 4 > data.len() {
            return None;
        }
        let k = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        let end = i.checked_add(4)?.checked_add(k)?;
        if end > data.len() {
            return None;
        }
        out.push(data[i + 4..end].to_vec());
        i = end;
    }
    if i != data.len() {
        return None;
    }
    Some(out)
}

// ------------------------------------------------------------------ one JSON object, checked

struct P<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.i < self.s.len() && self.s[self.i] == c {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn lit(&mut self, w: &[u8]) -> bool {
        if self.s[self.i..].starts_with(w) {
            self.i += w.len();
            true
        } else {
            false
        }
    }
    fn value(&mut self) -> bool {
        self.ws();
        if self.i >= self.s.len() || self.depth > 512 {
            return false;
        }
        match self.s[self.i] {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string(),
            b't' => self.lit(b"true"),
            b'f' => self.lit(b"false"),
            b'n' => self.lit(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => false,
        }
    }
    fn object(&mut self) -> bool {
        self.depth += 1;
        self.i += 1;
        self.ws();
        if self.eat(b'}') {
            self.depth -= 1;
            return true;
        }
        loop {
            self.ws();
            if !(self.i < self.s.len() && self.s[self.i] == b'"' && self.string()) {
                return false;
            }
            self.ws();
            if !self.eat(b':') || !self.value() {
                return false;
            }
            self.ws();
            if self.eat(b',') {
                continue;
            }
            if self.eat(b'}') {
                self.depth -= 1;
                return true;
            }
            return false;
        }
    }
    fn array(&mut self) -> bool {
        self.depth += 1;
        self.i += 1;
        self.ws();
        if self.eat(b']') {
            self.depth -= 1;
            return true;
        }
        loop {
            if !self.value() {
                return false;
            }
            self.ws();
            if self.eat(b',') {
                continue;
            }
            if self.eat(b']') {
                self.depth -= 1;
                return true;
            }
            return false;
        }
    }
    fn string(&mut self) -> bool {
        self.i += 1;
        while self.i < self.s.len() {
            match self.s[self.i] {
                b'"' => {
                    self.i += 1;
                    return true;
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.s.len() {
                        return false;
                    }
                    match self.s[self.i] {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.i += 1,
                        b'u' => {
                            if self.i + 5 > self.s.len() || !self.s[self.i + 1..self.i + 5].iter().all(u8::is_ascii_hexdigit) {
                                return false;
                            }
                            self.i += 5;
                        }
                        _ => return false,
                    }
                }
                c if c < 0x20 => return false,
                _ => self.i += 1,
            }
        }
        false
    }
    fn number(&mut self) -> bool {
        let start = self.i;
        self.eat(b'-');
        if self.eat(b'0') {
        } else if self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
        } else {
            return false;
        }
        if self.eat(b'.') {
            let d = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == d {
                return false;
            }
        }
        if self.i < self.s.len() && (self.s[self.i] == b'e' || self.s[self.i] == b'E') {
            self.i += 1;
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            let d = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == d {
                return false;
            }
        }
        self.i > start
    }
}

/// entry._well_formed: no output, or exactly one JSON object (whitespace around it allowed).
pub fn well_formed(out: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(out) else { return false };
    let body = text.trim();
    if body.is_empty() {
        return true;
    }
    let b = body.as_bytes();
    if b[0] != b'{' {
        return false;
    }
    let mut p = P { s: b, i: 0, depth: 0 };
    if !p.value() {
        return false;
    }
    p.ws();
    p.i == b.len()
}

// ------------------------------------------------------------------ refusals, as integrity.refusal writes them

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    o.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn refusal_body(event: &str, reason: &str) -> Option<String> {
    let r = json_str(reason);
    let claude = format!(
        "{{\"hookSpecificOutput\": {{\"hookEventName\": \"PreToolUse\", \"permissionDecision\": \"deny\", \"permissionDecisionReason\": {r}}}}}"
    );
    Some(match event {
        "pre-tool-use" | "codex" | "qwen" | "droid" | "augment" => claude,
        "cursor" => format!("{{\"permission\": \"deny\", \"continue\": false, \"userMessage\": {r}, \"agentMessage\": {r}}}"),
        "gemini" => format!("{{\"decision\": \"deny\", \"reason\": {r}, \"systemMessage\": {r}}}"),
        "copilot" => format!("{{\"permissionDecision\": \"deny\", \"permissionDecisionReason\": {r}}}"),
        "devin" => format!("{{\"decision\": \"block\", \"reason\": {r}}}"),
        "opencode" | "cline" => format!("{{\"decision\": \"deny\", \"reason\": {r}}}"),
        _ => return None,
    })
}

pub fn reason_for(what: &str) -> String {
    if let Some(detail) = what.strip_prefix("the hook failed: ") {
        format!("Verfy refused this call because its hook could not decide ({detail}). Run `verfy doctor` to see why.")
    } else {
        format!("Verfy refused this call: {what}. Try again; if it keeps happening, run `verfy doctor`.")
    }
}

fn refuse(event: &str, what: &str) -> i32 {
    let reason = reason_for(what);
    let mut out = io::stdout().lock();
    if let Some(body) = refusal_body(event, &reason) {
        let _ = out.write_all(body.as_bytes());
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
    let mut err = io::stderr().lock();
    let _ = err.write_all(reason.as_bytes());
    let _ = err.write_all(b"\n");
    let _ = err.flush();
    2
}

// ------------------------------------------------------------------ the deadline

// 0 while the daemon is asked; 1 once the answer is being written or the Python hook took over (it keeps its own
// deadline); 2 when the deadline fired
static STATE: Mutex<u8> = Mutex::new(0);

pub fn deadline_seconds(asked: Option<&str>) -> f64 {
    let v = asked.and_then(|s| s.trim().parse::<f64>().ok()).filter(|v| !v.is_nan()).unwrap_or(DEADLINE);
    v.min(DEADLINE).max(2.0)
}

fn g(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn arm(event: String, gate: bool, seconds: f64) {
    if !gate {
        return;
    }
    thread::spawn(move || {
        thread::sleep(Duration::from_secs_f64(seconds));
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if *st == 0 {
            *st = 2;
            refuse(&event, &format!("Verfy did not decide within {} seconds, so this call is refused", g(seconds)));
            process::exit(2);
        }
    });
}

/// Take the answer over from the deadline; false when the deadline already answered (the process is ending).
fn disarm() -> bool {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if *st == 2 {
        return false;
    }
    *st = 1;
    true
}

// ------------------------------------------------------------------ the system

fn home_dir() -> Option<PathBuf> {
    if let Some(h) = env::var_os("VERFY_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    let base = if cfg!(windows) { env::var_os("USERPROFILE") } else { env::var_os("HOME") };
    base.filter(|v| !v.is_empty()).map(|b| PathBuf::from(b).join(".verfy"))
}

/// Whether an administrator's lock may be on this computer (sysroot.locked_folder): then the Python hook answers.
/// Any lock on the computer counts, and a folder that cannot be looked at counts as one.
fn maybe_locked() -> bool {
    let Some(root) = os_root() else { return true };
    match std::fs::metadata(root.join("users")) {
        Ok(_) => true,
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

#[cfg(not(windows))]
fn os_root() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/verfy"))
}

#[cfg(windows)]
mod win {
    #[link(name = "shell32")]
    extern "system" {
        pub fn SHGetFolderPathW(hwnd: isize, csidl: i32, token: isize, flags: u32, path: *mut u16) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        pub fn GetExitCodeProcess(h: isize, code: *mut u32) -> i32;
        pub fn CloseHandle(h: isize) -> i32;
    }
    #[link(name = "bcrypt")]
    extern "system" {
        pub fn BCryptGenRandom(alg: isize, buf: *mut u8, len: u32, flags: u32) -> i32;
    }
}

#[cfg(windows)]
fn os_root() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = [0u16; 520];
    // CSIDL_COMMON_APPDATA, from the system as sysroot.os_root reads it, not from the environment
    let r = unsafe { win::SHGetFolderPathW(0, 0x23, 0, 0, buf.as_mut_ptr()) };
    if r != 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if n == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..n])).join("Verfy"))
}

#[cfg(windows)]
fn alive(pid: u32) -> bool {
    unsafe {
        let h = win::OpenProcess(0x1000, 0, pid);
        if h == 0 {
            return false;
        }
        let mut code = 0u32;
        let ok = win::GetExitCodeProcess(h, &mut code) != 0 && code == 259;
        win::CloseHandle(h);
        ok
    }
}

#[cfg(windows)]
fn random16() -> Option<[u8; 16]> {
    let mut b = [0u8; 16];
    let r = unsafe { win::BCryptGenRandom(0, b.as_mut_ptr(), 16, 2) }; // BCRYPT_USE_SYSTEM_PREFERRED_RNG
    if r == 0 { Some(b) } else { None }
}

#[cfg(not(windows))]
fn random16() -> Option<[u8; 16]> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut b).ok()?;
    Some(b)
}

// ------------------------------------------------------------------ the daemon

struct State {
    unix: bool,
    addr: String,
    token: Vec<u8>,
    #[allow(dead_code)]
    pid: u32,
}

fn read_state(home: &PathBuf) -> Option<State> {
    let text = std::fs::read_to_string(home.join("hookd.state")).ok()?;
    let parts: Vec<&str> = text.split('\n').collect();
    if parts.len() < 5 {
        return None;
    }
    Some(State {
        unix: parts[1] == "unix",
        addr: parts[2].to_string(),
        token: unhex(parts[3])?,
        pid: parts[4].trim().parse().ok()?,
    })
}

fn env_block() -> String {
    let mut items = Vec::new();
    for (k, v) in env::vars_os() {
        let (Some(k), Some(v)) = (k.to_str(), v.to_str()) else { continue };
        // Python's os.environ names are upper case on Windows, and the daemon reads them as Python passes them
        let k = if cfg!(windows) { k.to_uppercase() } else { k.to_string() };
        if ENV_PREFIXES.iter().any(|p| k.starts_with(p)) && !v.contains('\0') {
            items.push(format!("{k}={v}"));
        }
    }
    items.join("\0")
}

trait Conn: Read + Write {
    fn finish(&mut self) -> io::Result<()>;
}
impl Conn for std::net::TcpStream {
    fn finish(&mut self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
}
#[cfg(unix)]
impl Conn for std::os::unix::net::UnixStream {
    fn finish(&mut self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
}

fn connect(st: &State, timeout: Duration) -> Option<Box<dyn Conn>> {
    if st.unix {
        #[cfg(unix)]
        {
            let s = std::os::unix::net::UnixStream::connect(&st.addr).ok()?;
            s.set_read_timeout(Some(timeout)).ok()?;
            s.set_write_timeout(Some(timeout)).ok()?;
            return Some(Box::new(s));
        }
        #[cfg(not(unix))]
        return None;
    }
    let port: u16 = st.addr.trim().parse().ok()?;
    #[cfg(windows)]
    {
        if !alive(st.pid) {
            return None; // a port nobody listens on takes Windows about two seconds to refuse
        }
    }
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let s = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    s.set_read_timeout(Some(timeout)).ok()?;
    s.set_write_timeout(Some(timeout)).ok()?;
    s.set_nodelay(true).ok()?;
    Some(Box::new(s))
}

pub struct Answer {
    pub code: i32,
    pub out: Vec<u8>,
    pub err: Vec<u8>,
}

/// hookd.call: the daemon's answer, checked; None when there is no daemon or its answer cannot be trusted.
fn ask_daemon(home: &PathBuf, version: &str, event: &str, stdin: &[u8]) -> Option<Answer> {
    if !home.join("hookd.enabled").exists() || maybe_locked() || stdin.len() > MAX {
        return None;
    }
    let st = read_state(home)?;
    let nonce = hex(&random16()?);
    let cwd = env::current_dir().ok()?;
    let cwd = cwd.to_str()?.to_string();
    let argv = format!("hook\0{event}");
    let envs = env_block();
    let fields: [&[u8]; 7] =
        [version.as_bytes(), b"hook", nonce.as_bytes(), argv.as_bytes(), cwd.as_bytes(), envs.as_bytes(), stdin];
    let body = frame(&fields);
    let mut msg = Vec::with_capacity(body.len() + 80);
    msg.extend_from_slice(MAGIC_Q);
    msg.extend_from_slice(&body);
    msg.extend_from_slice(&frame(&[hmac256(&st.token, &body).as_bytes()]));
    let mut conn = connect(&st, Duration::from_secs(120))?;
    conn.write_all(&msg).ok()?;
    conn.finish().ok()?;
    let mut data = Vec::new();
    Read::take(&mut *conn, (MAX + 1) as u64).read_to_end(&mut data).ok()?;
    if data.len() > MAX || !data.starts_with(MAGIC_A) {
        return None;
    }
    let parts = unframe(&data[MAGIC_A.len()..], 4)?;
    let answer = frame(&[&parts[0], &parts[1], &parts[2]]);
    let mut signed = nonce.as_bytes().to_vec();
    signed.extend_from_slice(&answer);
    if !same(&parts[3], hmac256(&st.token, &signed).as_bytes()) {
        return None;
    }
    let code: i64 = std::str::from_utf8(&parts[0]).ok()?.trim().parse().ok()?;
    if code == NOT_HANDLED {
        return None;
    }
    Some(Answer { code: i32::try_from(code).ok()?, out: parts[1].clone(), err: parts[2].clone() })
}

// ------------------------------------------------------------------ the Python hook

fn run_python(fallback: &[OsString], stdin: Vec<u8>) -> Result<Answer, String> {
    let mut child = Command::new(&fallback[0])
        .args(&fallback[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("could not start Verfy: {e}"))?;
    let mut pipe = child.stdin.take().ok_or("no input pipe")?;
    let feeder = thread::spawn(move || {
        let _ = pipe.write_all(&stdin);
    });
    let mut out = Vec::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_end(&mut out);
    }
    let status = child.wait().map_err(|e| format!("Verfy did not finish: {e}"))?;
    let _ = feeder.join();
    let code = status.code().ok_or("Verfy was stopped by a signal")?;
    Ok(Answer { code, out, err: Vec::new() })
}

// ------------------------------------------------------------------ main

fn usage() -> i32 {
    eprintln!("usage: verfy-hook [--verfy-version VERSION] --fallback <the Python hook command> hook <event>");
    2
}

fn emit(a: &Answer) {
    let mut o = io::stdout().lock();
    let _ = o.write_all(&a.out);
    let _ = o.flush();
    if !a.err.is_empty() {
        let mut e = io::stderr().lock();
        let _ = e.write_all(&a.err);
        let _ = e.flush();
    }
}

fn run(args: Vec<OsString>) -> i32 {
    let mut version: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--version") => {
                println!("verfy-hook {} (protocol VFYQ1)", env!("CARGO_PKG_VERSION"));
                return 0;
            }
            Some("--verfy-version") if i + 1 < args.len() => {
                version = args[i + 1].to_str().map(str::to_string);
                i += 2;
            }
            Some("--") | Some("--fallback") => {
                i += 1;
                break;
            }
            _ => return usage(),
        }
    }
    let fallback: Vec<OsString> = args[i..].to_vec();
    if fallback.len() < 3 || fallback[fallback.len() - 2].to_str() != Some("hook") {
        return usage();
    }
    let event = fallback[fallback.len() - 1].to_string_lossy().into_owned();
    let gate = GATES.contains(&event.as_str());

    let mut stdin = Vec::new();
    if io::stdin().lock().read_to_end(&mut stdin).is_err() {
        stdin.clear();
        if gate {
            return refuse(&event, "the hook failed: its input could not be read");
        }
    }

    arm(event.clone(), gate, deadline_seconds(env::var("VERFY_HOOK_DEADLINE").ok().as_deref()));
    let answer = match (home_dir(), version.as_deref()) {
        (Some(home), Some(v)) if !v.is_empty() => ask_daemon(&home, v, &event, &stdin),
        _ => None,
    };
    if !disarm() {
        loop {
            thread::sleep(Duration::from_secs(60)); // the deadline answered and is ending the process
        }
    }
    let answer = match answer {
        Some(a) => a,
        None => match run_python(&fallback, stdin) {
            Ok(a) => a,
            Err(e) => {
                if gate {
                    return refuse(&event, &format!("the hook failed: {e}"));
                }
                eprintln!("verfy-hook: {e}");
                return 1;
            }
        },
    };
    if gate {
        if answer.code != 0 && answer.code != 2 {
            return refuse(&event, &format!("the hook failed: Verfy exited with code {}", answer.code));
        }
        if !well_formed(&answer.out) {
            return refuse(&event, "the hook's answer was not one JSON object");
        }
    }
    emit(&answer);
    answer.code
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let event = args.last().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
    let code = match std::panic::catch_unwind(|| run(args)) {
        Ok(c) => c,
        Err(_) => {
            if GATES.contains(&event.as_str()) {
                refuse(&event, "the hook failed: verfy-hook stopped unexpectedly")
            } else {
                1
            }
        }
    };
    process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let long = vec![b'a'; 1_000_000];
        assert_eq!(hex(&sha256(&long)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn hmac_vectors() {
        // RFC 4231, test cases 1 and 6 (a key longer than a block)
        assert_eq!(hmac256(&[0x0b; 20], b"Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(
            hmac256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First"),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn framing() {
        let f = frame(&[b"a", b"", b"xyz"]);
        assert_eq!(unframe(&f, 3).unwrap(), vec![b"a".to_vec(), vec![], b"xyz".to_vec()]);
        assert!(unframe(&f, 2).is_none());
        assert!(unframe(&f[..f.len() - 1], 3).is_none());
        assert!(unframe(&[0xff, 0xff, 0xff, 0xff], 1).is_none());
    }

    #[test]
    fn json_check() {
        assert!(well_formed(b""));
        assert!(well_formed(b"  \n"));
        assert!(well_formed(b"{\"decision\": \"deny\", \"n\": [1, -2.5e3, true, null, {\"a\": \"\\u00e9\\n\"}]}\n"));
        assert!(!well_formed(b"not json"));
        assert!(!well_formed(b"{\"a\": 1} {\"b\": 2}"));
        assert!(!well_formed(b"{\"a\": 1"));
        assert!(!well_formed(b"[1, 2]"));
        assert!(!well_formed(b"{\"a\": 01}"));
        assert!(!well_formed(b"{\"a\": \"\x01\"}"));
        assert!(!well_formed(&[b'{', 0xff, b'}']));
    }

    #[test]
    fn refusals() {
        let r = reason_for("the hook failed: x");
        assert!(r.starts_with("Verfy refused this call because its hook could not decide (x)"));
        assert!(refusal_body("codex", "a \"b\" \u{e9}").unwrap().contains("\\\"b\\\" \\u00e9"));
        assert!(refusal_body("kiro", "x").is_none());
        for e in GATES {
            if let Some(b) = refusal_body(e, "why") {
                assert!(well_formed(b.as_bytes()), "{e}");
            }
        }
    }

    #[test]
    fn deadline() {
        assert_eq!(deadline_seconds(None), 25.0);
        assert_eq!(deadline_seconds(Some("100")), 25.0);
        assert_eq!(deadline_seconds(Some("0")), 2.0);
        assert_eq!(deadline_seconds(Some("5")), 5.0);
        assert_eq!(deadline_seconds(Some("x")), 25.0);
        assert_eq!(deadline_seconds(Some("NaN")), 25.0);
        assert_eq!(deadline_seconds(Some("-inf")), 2.0);
        assert_eq!(g(25.0), "25");
        assert_eq!(g(2.5), "2.5");
    }
}
