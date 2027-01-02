//! The screen in a browser window on this computer. One listener, one viewer,
//! nothing blocks, and both descriptors survive the switch to another app.
use tinydroid_core::gfx::geom::IRect;
use tinydroid_core::machine::*;
use tinydroid_core::{lang, tr};
use std::io::Write;
use std::net::*;
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::os::fd::*;
#[cfg(windows)]
use std::os::windows::io::*;
use crate::os::sock::{self, Sock};
#[cfg(unix)]
pub fn raw(s: &impl AsRawFd) -> Sock { s.as_raw_fd() }
#[cfg(windows)]
pub fn raw(s: &impl AsRawSocket) -> Sock { s.as_raw_socket() as Sock }
/// A socket that came from the process before
#[cfg(unix)]
pub unsafe fn back<T: FromRawFd>(s: &str) -> Option<T> { Some(T::from_raw_fd(s.parse().ok()?)) }
#[cfg(windows)]
pub unsafe fn back<T: FromRawSocket>(s: &str) -> Option<T> { Some(T::from_raw_socket(crate::os::sock::adopt(s.parse().ok()?) as _)) }

/// `data`: the storage folder, for files that are dropped on the page. `open`: an app that came that way.
pub struct Serve { l: TcpListener, c: Option<Client>, pending: Vec<(Client, Instant)>, pub data: String, pub open: Option<String> }
/// A file on its way in: what is there so far, where it goes, and how many bytes are missing
struct Gift { f: Option<std::fs::File>, part: String, dir: String, name: String, left: u64, active: bool }
/// `busy`: so many parts of the picture are on their way to the window; `new`: it has not got any yet
struct Client { gift: Option<Gift>, s: TcpStream, up: bool, sound: bool, inp: Vec<u8>, inp_at: usize, out: Vec<u8>, out_at: usize, busy: u32, new: bool, bad: bool, answered: bool }
/// Limits for anything that comes from outside this program
const MAX_HEAD: usize = 16 << 10;
const MAX_INP: usize = 2 << 20;
const MAX_OUT: usize = 32 << 20;
const MAX_FRAME: usize = 1 << 20;
const MAX_UPLOAD: u64 = 2 << 30;
const MAX_PENDING: usize = 8;
const PENDING_TIME: Duration = Duration::from_secs(5);
fn sha1(d: &[u8]) -> Vec<u8> { let mut h = tinydroid_core::crypto::Hash::new(tinydroid_core::crypto::SHA1); h.update(d); h.finish() }
fn b64(d: &[u8]) -> String { let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; d.chunks(3).map(|c| { let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32; (0..4).map(|i| if i <= c.len() { a[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }).collect::<String>() }).collect() }
fn port_ok(p: &str) -> bool { !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u32>().map_or(false, |p| p <= 65535) }
/// A socket that comes from an earlier process is ours only if it belongs to loopback.
pub(crate) fn loopback(a: SocketAddr) -> bool { a.ip().is_loopback() }
/// Only names that lead to this computer's own loopback address, as a browser sends them for a page of ours.
fn local_host(h: &str) -> bool {
    let l = h.to_ascii_lowercase();
    let name = if let Some(r) = l.strip_prefix('[') {
        let Some(i) = r.find(']') else { return false };
        let rest = &r[i + 1..];
        if !rest.is_empty() && !rest.strip_prefix(':').is_some_and(port_ok) { return false; }
        &l[..i + 2]
    } else if let Some((n, p)) = l.rsplit_once(':') {
        if !port_ok(p) { return false; }
        n
    } else {
        l.as_str()
    };
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}
impl Client {
    fn new(s: TcpStream, up: bool) -> Client { let _ = s.set_nonblocking(true); let _ = s.set_nodelay(true); Client { gift: None, s, up, sound: false, inp: vec![], inp_at: 0, out: vec![], out_at: 0, busy: 0, new: true, bad: false, answered: false } }
    fn inp_slice(&self) -> &[u8] { &self.inp[self.inp_at..] }
    fn inp_consume(&mut self, n: usize) {
        self.inp_at += n;
        if self.inp_at == self.inp.len() { self.inp.clear(); self.inp_at = 0; }
        else if self.inp_at > 64 << 10 && self.inp_at * 2 >= self.inp.len() { self.inp.drain(..self.inp_at); self.inp_at = 0; }
    }
    fn out_len(&self) -> usize { self.out.len() - self.out_at }
    fn send(&mut self, op: u8, d: &[u8]) { self.piece(op, d, true) }
    /// A message can come in pieces: the first one says what it is, the others are 0.
    fn piece(&mut self, op: u8, d: &[u8], last: bool) {
        if self.bad || self.out_len().saturating_add(d.len()).saturating_add(10) > MAX_OUT { self.bad = true; return; }
        self.out.push(if last { 0x80 } else { 0 } | op);
        match d.len() { n if n < 126 => self.out.push(n as u8), n if n < 65536 => { self.out.push(126); self.out.extend((n as u16).to_be_bytes()); } n => { self.out.push(127); self.out.extend((n as u64).to_be_bytes()); } }
        self.out.extend_from_slice(d);
    }
    /// False when the connection is over.
    fn flow(&mut self) -> bool {
        if self.bad { return false; }
        let mut b = [0u8; 16384];
        // not through `std`: what waits in `out` may be locked by cold.rs, and the system does not open it
        let h = raw(&self.s);
        let mut got = 0usize;
        loop {
            match sock::recv(h, &mut b, false) {
                Ok((0, _)) => return false,
                Ok((n, _)) => {
                    if self.inp_slice().len().saturating_add(n) > MAX_INP { self.bad = true; return false; }
                    self.inp.extend_from_slice(&b[..n]);
                    got += n;
                    if got >= 256 << 10 { break; }
                }
                Err(11) => break,
                Err(4) => {}
                Err(_) => return false,
            }
        }
        while self.out_at < self.out.len() {
            match sock::send(h, &self.out[self.out_at..]) {
                Ok(0) => return false,
                Ok(n) => {
                    self.out_at += n;
                    if self.out_at == self.out.len() { self.out.clear(); self.out_at = 0; }
                    else if self.out_at > 64 << 10 && self.out_at * 2 >= self.out.len() { self.out.drain(..self.out_at); self.out_at = 0; }
                }
                Err(11) => break,
                Err(4) => {}
                Err(_) => return false,
            }
        }
        !self.bad
    }
    /// Answers plain requests and turns one into a web socket.
    fn hello(&mut self) -> bool {
        let Some(e) = self.inp_slice().windows(4).position(|w| w == b"\r\n\r\n") else { return self.inp_slice().len() < MAX_HEAD };
        if e > MAX_HEAD { return false; }
        let q = String::from_utf8_lossy(&self.inp_slice()[..e]).into_owned();
        self.inp_consume(e + 4);
        let mut lines = q.split("\r\n");
        let first = lines.next().unwrap_or("");
        let (mut host, mut origin, mut key) = (String::new(), String::new(), String::new());
        let (mut upgrade, mut connect, mut bad) = (false, false, false);
        for l in lines {
            if l.is_empty() { continue; }
            let Some((n, v)) = l.split_once(':') else { bad = true; continue; };
            let (n, v) = (n.trim(), v.trim());
            if n.eq_ignore_ascii_case("Host") { if !host.is_empty() { bad = true; } host = v.to_string(); }
            else if n.eq_ignore_ascii_case("Origin") { if !origin.is_empty() { bad = true; } origin = v.to_string(); }
            else if n.eq_ignore_ascii_case("Sec-WebSocket-Key") { key = v.to_string(); }
            else if n.eq_ignore_ascii_case("Upgrade") { upgrade = v.eq_ignore_ascii_case("websocket"); }
            else if n.eq_ignore_ascii_case("Connection") { connect = v.split(',').any(|x| x.trim().eq_ignore_ascii_case("upgrade")); }
        }
        // only pages of this very server may look at the screen
        let local = !bad && local_host(&host);
        let want = format!("http://{host}");
        let ws = local && first == "GET /ws HTTP/1.1" && !key.is_empty() && key.len() <= 128 && upgrade && connect && origin.eq_ignore_ascii_case(&want);
        if ws {
            let k = b64(&sha1(format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key).as_bytes()));
            self.out.extend(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {k}\r\n\r\n").bytes());
            self.up = true;
        } else {
            let (st, b) = if local && (first == "GET / HTTP/1.1" || first == "GET / HTTP/1.0") { ("200 OK", lang::page(include_str!("serve.html"))) } else { ("404 Not Found", String::new()) };
            self.out.extend(format!("HTTP/1.1 {st}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws://localhost:* ws://127.0.0.1:* ws://[::1]:*; img-src 'self' data: blob:; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{b}", b.len()).bytes());
            self.answered = true;
        }
        true
    }
    fn next(&mut self) -> Option<(u8, Vec<u8>)> {
        if self.bad { return None; }
        let buf = self.inp_slice();
        let len = buf.len();
        if len < 2 { return None; }
        let op = buf[0] & 15;
        let masked = buf[1] & 128 != 0;
        let (n, h) = match buf[1] & 127 {
            126 => { if len < 4 { return None; } (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4) }
            127 => {
                if len < 10 { return None; }
                let a: [u8; 8] = buf[2..10].try_into().unwrap();
                let n = u64::from_be_bytes(a);
                if n > MAX_FRAME as u64 { self.bad = true; return None; }
                (n as usize, 10)
            }
            n => (n as usize, 2),
        };
        if buf[0] & 0x70 != 0 || !masked || n > MAX_FRAME || (op >= 8 && (buf[0] & 0x80 == 0 || n > 125)) || !matches!(op, 0 | 1 | 2 | 8 | 9 | 10) {
            self.bad = true;
            return None;
        }
        if len < h + 4 + n { return None; }
        let k: [u8; 4] = buf[h..h + 4].try_into().unwrap();
        let r = (op, buf[h + 4..h + 4 + n].iter().enumerate().map(|(i, x)| x ^ k[i % 4]).collect());
        self.inp_consume(h + 4 + n);
        Some(r)
    }
}
/// Names that Windows (or a shared folder on it) does not take as ordinary files.
fn reserved(n: &str) -> bool {
    let b = n.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    matches!(b.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9")
}
impl Drop for Gift {
    fn drop(&mut self) { if self.active { let _ = std::fs::remove_file(&self.part); } }
}
impl Gift {
    fn new(data: &str, size: u64, name: &str) -> Option<Gift> {
        if size > MAX_UPLOAD { return None; }
        let n: String = name.chars().map(|c| if c < ' ' || c == '\x7f' || "/\\:*?\"<>|".contains(c) || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') { '_' } else { c }).collect();
        let n = n.trim().trim_end_matches(['.', ' ']).trim_start_matches('.').to_string();
        if n.is_empty() || n.len() > 200 || reserved(&n) { return None; }
        let dir = format!("{data}/{}", if [".apk", ".xapk", ".apks", ".apkm"].iter().any(|x| n.to_lowercase().ends_with(x)) { "data/app" } else { "storage/emulated/0/Download" });
        let _ = std::fs::create_dir_all(&dir);
        for k in 0..1000 {
            let part = if k == 0 { format!("{dir}/.{n}.part") } else { format!("{dir}/.{n}.{k}.part") };
            if let Ok(f) = std::fs::OpenOptions::new().write(true).create_new(true).open(&part) {
                return Some(Gift { f: Some(f), part, dir, name: n, left: size, active: true });
            }
        }
        None
    }
    /// All of it is there: give it its name. Returns that, and whether it is an app.
    fn done(mut self) -> Option<(String, bool)> {
        self.f = None;
        if self.left != 0 { return None; }
        let app = self.dir.ends_with("/app");
        let (a, z) = self.name.rsplit_once('.').map_or((self.name.clone(), String::new()), |x| (x.0.into(), format!(".{}", x.1)));
        let (mut n, mut k) = (self.name.clone(), 1);
        while std::fs::symlink_metadata(format!("{}/{}", self.dir, n)).is_ok() {
            n = format!("{a} ({k}){z}");
            k += 1;
            if k > 1000 { return None; }
        }
        std::fs::rename(&self.part, format!("{}/{}", self.dir, n)).ok()?;
        self.active = false;
        Some((n, app))
    }
}
impl Serve {
    pub fn new(port: u16) -> Result<Serve, String> { let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("port {port}: {e}"))?; let _ = l.set_nonblocking(true); Ok(Serve { l, c: None, pending: vec![], data: String::new(), open: None }) }
    pub fn port(&self) -> Option<u16> { self.l.local_addr().ok().map(|a| a.port()) }
    /// Descriptors for `resume`, which keep the window connected over the change to another app.
    pub fn keep(&self) -> Option<String> { let f = |s: Sock| { crate::os::inherit(s); s.to_string() }; let mut s = f(raw(&self.l)); if let Some(c) = &self.c { if c.up && c.out_len() == 0 { s += &format!(",{},{}", f(raw(&c.s)), c.sound as i32); } } Some(s) }
    pub fn resume(s: &str) -> Option<Serve> {
        let v: Vec<&str> = s.split(',').collect();
        if v.is_empty() || v.len() > 3 || v.len() == 2 || v.len() == 3 && !matches!(v[2], "0" | "1") { return None; }
        unsafe {
            let l: TcpListener = back(v[0])?;
            if !l.local_addr().is_ok_and(loopback) { return None; }
            let _ = l.set_nonblocking(true);
            crate::os::sock::alone(raw(&l));
            let c = v.get(1).and_then(|f| back::<TcpStream>(f)).and_then(|f| {
                if !f.local_addr().is_ok_and(loopback) || !f.peer_addr().is_ok_and(loopback) { return None; }
                crate::os::sock::alone(raw(&f));
                let mut c = Client::new(f, true);
                c.sound = v.get(2) == Some(&"1");
                Some(c)
            });
            Some(Serve { pending: vec![], data: String::new(), open: None, l, c })
        }
    }
    /// Sleep until something happens on a socket, at most `ns`.
    pub fn sleep(&self, ns: u64, more: Vec<(crate::os::sock::Sock, bool)>) {
        let mut l = more;
        l.push((raw(&self.l), false));
        for (n, _) in &self.pending { l.push((raw(&n.s), n.out_len() > 0)); }
        if let Some(c) = &self.c { l.push((raw(&c.s), c.out_len() > 0)); }
        crate::os::sock::wait(&l, ns);
    }
    pub fn tell(&mut self, s: &str) { if let Some(c) = &mut self.c { if c.up { c.send(1, s.as_bytes()); } } }
    /// Does somebody want to hear it? Browsers make no sound before the first click.
    pub fn listening(&self) -> bool { self.c.as_ref().map_or(false, |c| c.up && c.sound) }
    /// 48 kHz stereo. Pictures start with their width, sound starts with 0.
    pub fn hear(&mut self, pcm: &[i16]) {
        if let Some(c) = &mut self.c { if c.out_len() < 400_000 { let mut o = vec![0u8; 4]; o.extend(pcm.iter().flat_map(|v| v.to_le_bytes())); c.send(2, &o); c.flow(); } }
    }
    /// Input in, pixels out.
    pub fn pump(&mut self, m: &mut Machine) {
        while crate::os::sock::knock(raw(&self.l)) {
            let s = match self.l.accept() { Ok(x) => x.0, Err(_) => break };
            if self.pending.len() >= MAX_PENDING { continue; }
            self.pending.push((Client::new(s, false), Instant::now() + PENDING_TIME));
        }
        let now = Instant::now();
        let mut pending = std::mem::take(&mut self.pending);
        let mut i = 0;
        while i < pending.len() {
            let action = {
                let (n, deadline) = &mut pending[i];
                let mut ok = n.flow();
                if ok && !n.up && !n.answered {
                    if n.inp_slice().windows(4).any(|w| w == b"\r\n\r\n") { ok = n.hello(); }
                    else if n.inp_slice().len() >= MAX_HEAD { ok = false; }
                }
                if !ok || *deadline <= now { 0 } else if n.up { 1 } else if n.answered && n.out_len() == 0 { 0 } else { 2 }
            };
            match action {
                0 => { pending.remove(i); }
                1 => { let (n, _) = pending.remove(i); self.c = Some(n); }
                _ => { i += 1; }
            }
        }
        self.pending = pending;
        let c = match &mut self.c { Some(c) => c, None => return };
        if std::mem::take(&mut c.new) { c.send(1, format!("fps {}", m.vm.ext.fw.pulse.rate).as_bytes()); m.expose(IRect::new(0, 0, i32::MAX >> 1, i32::MAX >> 1)); }
        let mut ok = c.flow();
        while let Some((op, d)) = c.next() {
            if op == 8 { ok = false; break; }
            if op == 9 { c.send(10, &d); continue; }
            if op == 10 { continue; }
            if op == 2 {
                // a piece of a file; the page sends the next one when this one is written
                let mut bad_gift = false;
                if let Some(g) = &mut c.gift {
                    let good = d.len() as u64 <= g.left && g.f.as_mut().is_some_and(|f| f.write_all(&d).is_ok());
                    if good { g.left -= d.len() as u64; } else { bad_gift = true; }
                }
                if bad_gift { c.gift = None; }
                c.send(1, b"more");
                continue;
            }
            if op != 0 && op != 1 { continue; }
            let s = String::from_utf8_lossy(&d).into_owned();
            let w: Vec<&str> = s.splitn(2, ' ').collect();
            let v: Vec<f32> = w.get(1).map_or(vec![], |x| x.split(' ').filter_map(|n| n.parse().ok()).collect());
            match (w[0], v.len()) {
                ("file", _) => { let (n, name) = w.get(1).and_then(|x| x.split_once(' ')).unwrap_or(("", "")); c.gift = n.parse().ok().and_then(|n| Gift::new(&self.data, n, name)); }
                ("done", _) => { let r = c.gift.take().and_then(|g| g.done()); match r { Some((n, true)) => self.open = Some(format!("/data/app/{n}")), r => { tinydroid_core::fw::sysui::toast(&mut m.vm, &r.map_or(tr!("The file can't be copied").into(), |x| tr!("Copied to Downloads: {0}", x.0)), 5000); } } }
                ("ok", _) => c.busy = c.busy.saturating_sub(1), ("sound", _) => c.sound = true, ("turn", _) => m.turn(""), ("meter", _) => m.tell("Ltinydroid/Prefs;", "meter(Ljava/lang/String;)V", ""), ("fps", 1) => m.fps(v[0] as u32), ("t", 3) => m.touch(v[0] as i32, v[1], v[2]), ("w", 5) => m.wheel(v[0], v[1], v[2], v[3], v[4] != 0.), ("k", 3) => m.key(v[0] as i32, v[1] as i32, v[2] as i32), ("x", _) => m.text(w.get(1).unwrap_or(&"")), ("c", _) => m.compose(w.get(1).unwrap_or(&"")), _ => {} }
        }
        if !ok || c.bad { self.c = None; }
    }
    /// One picture on its way at a time: a slow window skips, it does not lag. Nobody there: nothing is drawn.
    pub fn ready(&self) -> bool { self.c.as_ref().map_or(false, |c| c.up && c.busy == 0 && !c.new && c.out_len() == 0) }
    /// New lines, as runs of equal pixels and of others
    pub fn show(&mut self, screen: (i32, i32), all: &IRect, part: &IRect, px: &[u8], stride: usize) {
        let c = match &mut self.c { Some(c) => c, None => return };
        let w = part.w() as usize;
        let short = stride < w * 4;
        let mut o: Vec<u8> = Vec::with_capacity(64 << 10);
        if part.t == all.t { for v in [screen.0, screen.1, all.l, all.t, all.w(), all.h()] { o.extend((v as u16).to_le_bytes()); } }
        let mut row = vec![0u32; w];
        for l in px.chunks_exact(stride) {
            for (x, v) in row.iter_mut().enumerate() { *v = if short { tinydroid_core::gfx::paint::from565(l[x * 2] as u32 | (l[x * 2 + 1] as u32) << 8) } else { u32::from_le_bytes(l[x * 4..x * 4 + 4].try_into().unwrap()) | 0xff00_0000 }; }
            let mut i = 0;
            while i < row.len() {
                let run = |j: usize| row[j..].iter().take_while(|v| **v == row[j]).count();
                let mut k = run(i);
                if k >= 3 { o.extend((k as u32).to_le_bytes()); o.extend(row[i].to_le_bytes()); i += k; continue; }
                let a = i;
                while i < row.len() && i - a < 0xffff {
                    if k >= 3 { break; }
                    i += k;
                    if i < row.len() { k = run(i); }
                }
                o.extend((0x8000_0000 | (i - a) as u32).to_le_bytes());
                for v in &row[a..i] { o.extend(v.to_le_bytes()); }
            }
        }
        c.piece(if part.t == all.t { 2 } else { 0 }, &o, part.b == all.b);
        if part.b == all.b { c.busy += 1; }
        // what the system does not take at once would have to stay here: rather wait a moment
        for _ in 0..50 { if !c.flow() || c.out_len() < 128 << 10 { break; } crate::os::sock::wait(&[(raw(&c.s), true)], 4_000_000); }
        if c.out.is_empty() { c.out = vec![]; c.out_at = 0; }
    }
}
