//! Zip backup and per-app export/import for the data folder.
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const DESCR: u32 = 0x0807_4b50;
const END: u32 = 0x0605_4b50;
const FLAGS: u16 = 0x08 | 0x800; // data descriptor, UTF-8 names
const MAX32: u64 = 0xffff_ffff;
/// Files up to this size may be deflated; larger ones are stored as they are.
const PACK_MAX: u64 = 32 << 20;
const UNPACK_MAX: u64 = 256 << 20;
/// Cap on compressed bytes loaded for one deflated entry.
const COMP_MAX: u64 = 64 << 20;
/// Cap on total extracted bytes across an entire archive (zip-bomb mitigation).
const TOTAL_UNPACK_MAX: u64 = 8 << 30;
/// Authenticated encrypted backup envelope: magic(5) + iter(4 LE) + salt(16) + nonce(12) + tag(16) + ciphertext.
const ENC_MAGIC: &[u8; 5] = b"TDBK\x01";
const ENC_HDR: usize = 5 + 4 + 16 + 12;
const ENC_OVERHEAD: usize = ENC_HDR + 16;
const ENC_ITER: u32 = 100_000;
const ENC_ITER_MAX: u32 = 2_000_000;
const ENC_MAX: u64 = 512 << 20;

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iter: u32) -> [u8; 32] {
    use tinydroid_core::crypto::{Hmac, SHA256};
    let mut h = Hmac::new(SHA256, password);
    h.update(salt);
    h.update(&1u32.to_be_bytes());
    let mut u = h.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(&u[..32]);
    for _ in 1..iter {
        let mut h = Hmac::new(SHA256, password);
        h.update(&u);
        u = h.finish();
        for (o, b) in out.iter_mut().zip(&u[..32]) { *o ^= *b; }
    }
    out
}

fn encrypt_file(plain_path: &Path, out: &str, password: &str) -> Result<(), String> {
    if password.is_empty() { return Err("backup password must not be empty".into()); }
    let len = fs::metadata(plain_path).map_err(|e| format!("{}: {e}", plain_path.display()))?.len();
    if len > ENC_MAX { return Err(format!("encrypted backup is limited to {} MiB; omit password for larger backups", ENC_MAX >> 20)); }
    let mut buf = fs::read(plain_path).map_err(|e| format!("{}: {e}", plain_path.display()))?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    crate::os::random(&mut salt);
    crate::os::random(&mut nonce);
    let mut hdr = Vec::with_capacity(ENC_HDR);
    hdr.extend_from_slice(ENC_MAGIC);
    hdr.extend_from_slice(&ENC_ITER.to_le_bytes());
    hdr.extend_from_slice(&salt);
    hdr.extend_from_slice(&nonce);
    let key = pbkdf2_sha256(password.as_bytes(), &salt, ENC_ITER);
    let tag = tinydroid_core::crypto::Aes::new(&key).gcm(&nonce, &hdr, &mut buf, true);
    let out_p = Path::new(out);
    let parent = out_p.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let leaf = out_p.file_name().and_then(|n| n.to_str()).unwrap_or("backup");
    let tmp = tmp_path(parent, leaf);
    let write_res = (|| -> io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&hdr)?;
        f.write_all(&tag)?;
        f.write_all(&buf)?;
        f.flush()
    })();
    if let Err(e) = write_res { let _ = fs::remove_file(&tmp); return Err(format!("{out}: {e}")); }
    if let Err(e) = fs::rename(&tmp, out_p) { let _ = fs::remove_file(&tmp); return Err(format!("{out}: {e}")); }
    Ok(())
}

fn decrypt_if_needed(f: &mut File, len: u64, input: &str, password: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    if len < ENC_MAGIC.len() as u64 { return Ok(None); }
    let mut magic = [0u8; 5];
    f.seek(SeekFrom::Start(0)).map_err(ioe)?;
    f.read_exact(&mut magic).map_err(ioe)?;
    if &magic != ENC_MAGIC { return Ok(None); }
    let pw = password.filter(|p| !p.is_empty()).ok_or_else(|| format!("{input}: backup is encrypted; pass --password PASS or set TINYDROID_BACKUP_PASSWORD"))?;
    if len < ENC_OVERHEAD as u64 || len - ENC_OVERHEAD as u64 > ENC_MAX {
        return Err(format!("{input}: damaged or oversized encrypted backup"));
    }
    let mut hdr = [0u8; ENC_HDR];
    hdr[..5].copy_from_slice(&magic);
    f.read_exact(&mut hdr[5..]).map_err(|_| format!("{input}: truncated encrypted backup header"))?;
    let iter = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    if iter == 0 || iter > ENC_ITER_MAX { return Err(format!("{input}: invalid encryption iteration count")); }
    let salt: [u8; 16] = hdr[9..25].try_into().unwrap();
    let nonce: [u8; 12] = hdr[25..37].try_into().unwrap();
    let mut tag = [0u8; 16];
    f.read_exact(&mut tag).map_err(|_| format!("{input}: truncated encrypted backup tag"))?;
    let mut ct = vec![0u8; (len - ENC_OVERHEAD as u64) as usize];
    f.read_exact(&mut ct).map_err(|_| format!("{input}: truncated encrypted backup payload"))?;
    let key = pbkdf2_sha256(pw.as_bytes(), &salt, iter);
    let got = tinydroid_core::crypto::Aes::new(&key).gcm(&nonce, &hdr, &mut ct, false);
    if !tinydroid_core::crypto::ct_eq(&got, &tag) {
        return Err(format!("{input}: wrong password or corrupted encrypted backup"));
    }
    Ok(Some(ct))
}

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

fn r16(b: &[u8], at: usize) -> Option<u16> { b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]])) }
fn r32(b: &[u8], at: usize) -> Option<u32> { b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])) }
fn p16(v: &mut Vec<u8>, x: u16) { v.extend_from_slice(&x.to_le_bytes()); }
fn p32(v: &mut Vec<u8>, x: u32) { v.extend_from_slice(&x.to_le_bytes()); }
fn w16<W: Write>(w: &mut W, x: u16) -> io::Result<()> { w.write_all(&x.to_le_bytes()) }
fn w32<W: Write>(w: &mut W, x: u32) -> io::Result<()> { w.write_all(&x.to_le_bytes()) }

fn crc32(mut crc: u32, b: &[u8]) -> u32 {
    crc = !crc;
    for &x in b { crc = (crc >> 8) ^ CRC_TABLE[((crc ^ x as u32) & 0xff) as usize]; }
    !crc
}

/// Time and date as a zip file writes them, in UTC.
fn dos(t: SystemTime) -> (u16, u16) {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0u64, |d| d.as_secs());
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    if m <= 2 { y += 1; }
    let y = y.clamp(1980, 2107) as u16;
    let time = (((sod / 3600) as u16) << 11) | ((((sod / 60) % 60) as u16) << 5) | ((sod % 60) as u16 / 2);
    let date = ((y - 1980) << 9) | ((m as u16) << 5) | d as u16;
    (time, date)
}

fn walk(root: &Path, rel: &str, out: &mut Vec<(String, PathBuf, bool)>, out_abs: &Option<PathBuf>) -> io::Result<()> {
    let mut es = fs::read_dir(root)?.flatten().collect::<Vec<_>>();
    es.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for e in es {
        let p = e.path();
        let m = fs::symlink_metadata(&p)?;
        if m.file_type().is_symlink() { continue; }
        let n = e.file_name().to_string_lossy().into_owned();
        if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\\') { continue; }
        let r = if rel.is_empty() { n } else { format!("{rel}/{n}") };
        if m.is_dir() {
            out.push((format!("{r}/"), p.clone(), true));
            walk(&p, &r, out, out_abs)?;
        } else if m.is_file() {
            if let Some(a) = out_abs {
                if std::path::absolute(&p).ok().as_ref() == Some(a) { continue; }
            }
            out.push((r, p, false));
        }
    }
    Ok(())
}

fn write_zip(entries: Vec<(String, PathBuf, bool)>, out: &str, label: &str, password: Option<&str>) -> Result<(), String> {
    let tmp_plain = password.map(|_| {
        let p = Path::new(out);
        let parent = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let leaf = p.file_name().and_then(|n| n.to_str()).unwrap_or("backup");
        tmp_path(parent, &format!("{leaf}.plain"))
    });
    let zip_out = tmp_plain.as_deref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| out.to_string());
    if entries.len() > 65534 { return Err("too many entries for a zip backup (65534 at most)".into()); }
    let (time, date) = dos(SystemTime::now());
    let f = File::create(&zip_out).map_err(|e| format!("{zip_out}: {e}"))?;
    let mut w = io::BufWriter::new(f);
    let mut central = Vec::new();
    let mut offset = 0u64;
    let mut total = 0u64;
    let count = entries.len();
    for (name, path, dir) in entries {
        let nb = name.as_bytes();
        if nb.len() > u16::MAX as usize { return Err(format!("{name}: name is too long for a zip")); }
        if offset > MAX32 { return Err("the backup is too large for this zip format (4 GiB at most)".into()); }
        let lho = offset as u32;
        let mut method = 0u16;
        let mut crc = 0u32;
        let mut size = 0u64;
        let mut body: Option<Vec<u8>> = None;
        if !dir {
            let len = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?.len();
            if len <= PACK_MAX {
                let d = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                crc = crc32(0, &d);
                size = d.len() as u64;
                let packed = tinydroid_core::inflate::deflate(&d);
                if packed.len() < d.len() { method = 8; drop(d); body = Some(packed); } else { body = Some(d); }
            }
        }
        // local file header, sizes and checksum follow in a data descriptor
        w32(&mut w, LOCAL).map_err(ioe)?; w16(&mut w, 20).map_err(ioe)?; w16(&mut w, FLAGS).map_err(ioe)?;
        w16(&mut w, method).map_err(ioe)?; w16(&mut w, time).map_err(ioe)?; w16(&mut w, date).map_err(ioe)?;
        w32(&mut w, 0).map_err(ioe)?; w32(&mut w, 0).map_err(ioe)?; w32(&mut w, 0).map_err(ioe)?;
        w16(&mut w, nb.len() as u16).map_err(ioe)?; w16(&mut w, 0).map_err(ioe)?;
        w.write_all(nb).map_err(ioe)?;
        offset += 30 + nb.len() as u64;
        let mut used = 0u64;
        if let Some(b) = &body {
            w.write_all(b).map_err(ioe)?;
            used = b.len() as u64;
        } else if !dir {
            let mut src = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mut buf = [0u8; 65536];
            loop {
                let n = src.read(&mut buf).map_err(|e| format!("{}: {e}", path.display()))?;
                if n == 0 { break; }
                crc = crc32(crc, &buf[..n]);
                w.write_all(&buf[..n]).map_err(ioe)?;
                size += n as u64;
                used += n as u64;
                if size > MAX32 { return Err(format!("{}: larger than 4 GiB", path.display())); }
            }
        }
        if used > MAX32 || size > MAX32 { return Err(format!("{}: larger than 4 GiB", path.display())); }
        offset += used;
        w32(&mut w, DESCR).map_err(ioe)?; w32(&mut w, crc).map_err(ioe)?; w32(&mut w, used as u32).map_err(ioe)?; w32(&mut w, size as u32).map_err(ioe)?;
        offset += 16;
        p32(&mut central, CENTRAL); p16(&mut central, 0x0314); p16(&mut central, 20); p16(&mut central, FLAGS);
        p16(&mut central, method); p16(&mut central, time); p16(&mut central, date);
        p32(&mut central, crc); p32(&mut central, used as u32); p32(&mut central, size as u32);
        p16(&mut central, nb.len() as u16); p16(&mut central, 0); p16(&mut central, 0); p16(&mut central, 0); p16(&mut central, 0);
        p32(&mut central, if dir { (0o040755u32 << 16) | 0x10 } else { 0o100644u32 << 16 });
        p32(&mut central, lho); central.extend_from_slice(nb);
        total += size;
    }
    let cd_offset = offset;
    if cd_offset > MAX32 || central.len() as u64 > MAX32 { return Err("the backup is too large for this zip format (4 GiB at most)".into()); }
    w.write_all(&central).map_err(ioe)?;
    w32(&mut w, END).map_err(ioe)?; w16(&mut w, 0).map_err(ioe)?; w16(&mut w, 0).map_err(ioe)?;
    w16(&mut w, count as u16).map_err(ioe)?; w16(&mut w, count as u16).map_err(ioe)?;
    w32(&mut w, central.len() as u32).map_err(ioe)?; w32(&mut w, cd_offset as u32).map_err(ioe)?; w16(&mut w, 0).map_err(ioe)?;
    w.flush().map_err(ioe)?;
    drop(w);
    if let (Some(pw), Some(plain_p)) = (password, &tmp_plain) {
        let res = encrypt_file(plain_p, out, pw);
        let _ = fs::remove_file(plain_p);
        res?;
        println!("{label} {count} entries ({:.1} MB, encrypted) to {out}", total as f64 / 1048576.0);
    } else {
        println!("{label} {count} entries ({:.1} MB) to {out}", total as f64 / 1048576.0);
    }
    Ok(())
}

pub fn save(data: &str, out: &str) -> Result<(), String> { save_with(data, out, None) }

pub fn save_with(data: &str, out: &str, password: Option<&str>) -> Result<(), String> {
    let root = Path::new(data);
    if !root.is_dir() { return Err(format!("{data}: not a folder")); }
    let out_path = Path::new(out);
    let out_abs = std::path::absolute(out_path).ok();
    let mut entries = Vec::new();
    walk(root, "", &mut entries, &out_abs).map_err(|e| format!("{data}: {e}"))?;
    write_zip(entries, out, "backed up", password)
}

fn add_tree(root: &Path, rel: &str, out: &mut Vec<(String, PathBuf, bool)>, seen: &mut std::collections::BTreeSet<String>) -> io::Result<()> {
    let p = root.join(rel);
    let Ok(m) = fs::symlink_metadata(&p) else { return Ok(()) };
    if m.file_type().is_symlink() { return Ok(()); }
    if m.is_dir() {
        if seen.insert(rel.to_string()) { out.push((format!("{rel}/"), p, true)); }
        let mut byte = Vec::new();
        walk(&root.join(rel), rel, &mut byte, &None)?;
        for (name, path, dir) in byte { if seen.insert(name.clone()) { out.push((name, path, dir)); } }
    } else if m.is_file() && seen.insert(rel.to_string()) {
        out.push((rel.to_string(), p, false));
    }
    Ok(())
}

fn valid_pkg(pkg: &str) -> bool {
    !pkg.is_empty() && pkg.len() <= 200 && pkg != "." && pkg != ".." && !pkg.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

/// Save one installed app: its APK or split folder, metadata and its data folders.
pub fn save_app(data: &str, pkg: &str, out: &str) -> Result<(), String> { save_app_with(data, pkg, out, None) }

pub fn save_app_with(data: &str, pkg: &str, out: &str, password: Option<&str>) -> Result<(), String> {
    let root = Path::new(data);
    if !root.is_dir() { return Err(format!("{data}: not a folder")); }
    if !valid_pkg(pkg) { return Err(format!("{pkg:?}: bad package name")); }
    let meta = root.join("data/system/apps");
    let mut key = None;
    if let Ok(rd) = fs::read_dir(&meta) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("txt") { continue; }
            let s = fs::read_to_string(&p).unwrap_or_default();
            let mut l = s.lines();
            let _ = l.next();
            if l.next() == Some(pkg) {
                key = p.file_stem().and_then(|x| x.to_str()).map(String::from);
                break;
            }
        }
    }
    let Some(key) = key else { return Err(format!("{pkg}: app not found in {data}/data/system/apps")); };
    if key.starts_with("system-") { return Err(format!("{pkg}: system apps live in the image and cannot be exported here")); }
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    add_tree(root, &format!("data/system/apps/{key}.txt"), &mut entries, &mut seen).map_err(ioe)?;
    if let Ok(rd) = fs::read_dir(&meta) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with(&format!("{key}.")) {
                add_tree(root, &format!("data/system/apps/{n}"), &mut entries, &mut seen).map_err(ioe)?;
            }
        }
    }
    if let Ok(rd) = fs::read_dir(root.join("data/app")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let rel = format!("data/app/{n}");
            if rel.replace('/', "-") == key {
                add_tree(root, &rel, &mut entries, &mut seen).map_err(ioe)?;
            }
        }
    }
    for rel in [
        format!("data/system/state/{pkg}"), format!("data/system/grants/{pkg}"), format!("data/user/0/{pkg}"), format!("data/user_de/0/{pkg}"), format!("data/data/{pkg}"),
        format!("storage/emulated/0/Android/data/{pkg}"), format!("storage/emulated/0/Android/obb/{pkg}"),
    ] {
        add_tree(root, &rel, &mut entries, &mut seen).map_err(ioe)?;
    }
    if entries.is_empty() { return Err(format!("{pkg}: nothing found to export")); }
    write_zip(entries, out, &format!("exported {pkg}"), password)
}

fn ioe(e: io::Error) -> String { e.to_string() }

/// Split a path from a backup into ordinary parts, refusing anything that could leave the data folder or name a device.
fn parts(name: &str) -> Result<Vec<String>, String> {
    if name.is_empty() || name.len() > 4096 { return Err("bad entry name".into()); }
    let mut v = Vec::new();
    for p in name.split('/') {
        if p.is_empty() || p == "." || p == ".." { return Err(format!("bad entry name {name:?}")); }
        if p.len() > 255 { return Err(format!("entry name part is too long: {name:?}")); }
        if p.chars().any(|c| c.is_control() || c == '\\' || c == ':') { return Err(format!("bad entry name {name:?}")); }
        let base = p.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
        if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
            return Err(format!("reserved name in entry {name:?}"));
        }
        if cfg!(windows) && (p.ends_with('.') || p.ends_with(' ')) { return Err(format!("bad entry name {name:?}")); }
        v.push(p.to_string());
    }
    Ok(v)
}

fn ensure_dirs(root: &Path, parts: &[String]) -> Result<PathBuf, String> {
    let mut p = root.to_path_buf();
    for part in parts {
        p.push(part);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("{}: is a link", p.display())),
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(format!("{}: is not a folder", p.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => { fs::create_dir(&p).map_err(|e| format!("{}: {e}", p.display()))?; }
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Ok(p)
}

/// Build a temp filename that always fits within the 255-byte filesystem limit.
fn tmp_path(parent: &Path, leaf: &str) -> PathBuf {
    let pid = std::process::id();
    let cand = format!(".{leaf}.restore-{pid}");
    if cand.len() <= 240 { return parent.join(cand); }
    let h = leaf.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    parent.join(format!(".r-{h:016x}-{pid}"))
}

struct CdEntry { name: String, parts: Vec<String>, dir: bool, method: u16, crc: u32, csize: u32, usize_: u32, data_off: u64 }

/// Pre-validate the entire zip central directory and every local header before touching the data folder.
fn parse_cd<R: Read + Seek>(f: &mut R, len: u64, input: &str) -> Result<Vec<CdEntry>, String> {
    if len < 22 { return Err(format!("{input}: not a zip archive")); }
    let tail_len = len.min(65557) as usize;
    f.seek(SeekFrom::Start(len - tail_len as u64)).map_err(ioe)?;
    let mut tail = vec![0u8; tail_len];
    f.read_exact(&mut tail).map_err(ioe)?;
    let eo = (0..=tail.len() - 22).rev().find(|&i| r32(&tail, i) == Some(END)).ok_or_else(|| format!("{input}: not a zip archive"))?;
    let disk = r16(&tail, eo + 4).unwrap_or(1);
    let cd_disk = r16(&tail, eo + 6).unwrap_or(1);
    let n_disk = r16(&tail, eo + 8).unwrap_or(0);
    let n = r16(&tail, eo + 10).unwrap_or(0);
    let cd_size = r32(&tail, eo + 12).unwrap_or(0);
    let cd_off = r32(&tail, eo + 16).unwrap_or(0);
    if disk != 0 || cd_disk != 0 || n_disk != n { return Err(format!("{input}: multi-disk zip archives are not supported")); }
    if n == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff { return Err(format!("{input}: zip64 archives are not supported here")); }
    if cd_size as u64 > 64 << 20 { return Err(format!("{input}: central directory is too large")); }
    let cd_end = cd_off as u64 + cd_size as u64;
    if cd_end > len { return Err(format!("{input}: central directory is outside the file")); }
    f.seek(SeekFrom::Start(cd_off as u64)).map_err(ioe)?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).map_err(ioe)?;
    let mut pos = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    let mut total_unpacked = 0u64;
    let mut entries = Vec::with_capacity(n as usize);
    for _ in 0..n {
        if pos + 46 > cd.len() || r32(&cd, pos) != Some(CENTRAL) { return Err(format!("{input}: damaged central directory")); }
        let flags = r16(&cd, pos + 8).unwrap_or(0);
        let method = r16(&cd, pos + 10).unwrap_or(0);
        let crc = r32(&cd, pos + 16).unwrap_or(0);
        let csize = r32(&cd, pos + 20).unwrap_or(0);
        let usize_ = r32(&cd, pos + 24).unwrap_or(0);
        let nlen = r16(&cd, pos + 28).unwrap_or(0) as usize;
        let elen = r16(&cd, pos + 30).unwrap_or(0) as usize;
        let clen = r16(&cd, pos + 32).unwrap_or(0) as usize;
        let lho = r32(&cd, pos + 42).unwrap_or(0);
        let start = pos + 46;
        let end = start.checked_add(nlen).ok_or_else(|| format!("{input}: damaged central directory"))?;
        if end > cd.len() { return Err(format!("{input}: damaged central directory")); }
        let name = std::str::from_utf8(&cd[start..end]).map_err(|_| format!("{input}: entry names must be UTF-8"))?.to_string();
        pos = end.checked_add(elen).and_then(|x| x.checked_add(clen)).ok_or_else(|| format!("{input}: damaged central directory"))?;
        if pos > cd.len() { return Err(format!("{input}: damaged central directory")); }
        if flags & 1 != 0 { return Err(format!("{name}: encrypted entries are not supported")); }
        if method == 0 && csize != usize_ { return Err(format!("{name}: stored entry has mismatched sizes")); }
        if method == 8 && (usize_ as u64 > UNPACK_MAX || csize as u64 > COMP_MAX) { return Err(format!("{name}: compressed entry is too large")); }
        if method != 0 && method != 8 { return Err(format!("{name}: unsupported compression method {method}")); }
        total_unpacked = total_unpacked.saturating_add(usize_ as u64);
        if total_unpacked > TOTAL_UNPACK_MAX { return Err(format!("{input}: archive expands beyond limit ({} GiB)", TOTAL_UNPACK_MAX >> 30)); }
        if !seen.insert(name.clone()) { return Err(format!("{name}: is listed twice")); }
        let dir = name.ends_with('/');
        let clean = if dir { &name[..name.len() - 1] } else { &name[..] };
        let parts = parts(clean)?;
        f.seek(SeekFrom::Start(lho as u64)).map_err(ioe)?;
        let mut lh = [0u8; 30];
        f.read_exact(&mut lh).map_err(|_| format!("{name}: local header is missing"))?;
        if r32(&lh, 0) != Some(LOCAL) { return Err(format!("{name}: bad local header")); }
        let lnlen = r16(&lh, 26).unwrap_or(0) as usize;
        let lelen = r16(&lh, 28).unwrap_or(0) as usize;
        if lnlen != nlen { return Err(format!("{name}: local name does not match")); }
        let mut lname = vec![0u8; lnlen];
        f.read_exact(&mut lname).map_err(|_| format!("{name}: local header is cut off"))?;
        if lname != name.as_bytes() { return Err(format!("{name}: local name does not match")); }
        let data_off = lho as u64 + 30 + lnlen as u64 + lelen as u64;
        if data_off.checked_add(csize as u64).map_or(true, |e| e > len) { return Err(format!("{name}: data is outside the file")); }
        if dir && csize != 0 { return Err(format!("{name}: a folder has data")); }
        entries.push(CdEntry { name, parts, dir, method, crc, csize, usize_, data_off });
    }
    Ok(entries)
}

fn read_entry<R: Read + Seek>(f: &mut R, e: &CdEntry) -> Result<Vec<u8>, String> {
    f.seek(SeekFrom::Start(e.data_off)).map_err(ioe)?;
    if e.method == 0 {
        let mut out = vec![0u8; e.csize as usize];
        f.read_exact(&mut out).map_err(|err| format!("{}: {err}", e.name))?;
        if crc32(0, &out) != e.crc { return Err(format!("{}: checksum does not match", e.name)); }
        return Ok(out);
    }
    let mut comp = vec![0u8; e.csize as usize];
    f.read_exact(&mut comp).map_err(|err| format!("{}: {err}", e.name))?;
    let mut out = Vec::new();
    let ok = tinydroid_core::inflate::inflate(&comp, |chunk, _| {
        if out.len() + chunk.len() > e.usize_ as usize { return false; }
        out.extend_from_slice(chunk);
        true
    });
    if ok.is_none() || out.len() != e.usize_ as usize { return Err(format!("{}: cannot unpack", e.name)); }
    if crc32(0, &out) != e.crc { return Err(format!("{}: checksum does not match", e.name)); }
    Ok(out)
}

fn extract_entries<R: Read + Seek>(f: &mut R, entries: &[CdEntry], data: &str, label: &str) -> Result<(), String> {
    let root = Path::new(data);
    fs::create_dir_all(root).map_err(|e| format!("{data}: {e}"))?;
    let mut files = 0u64;
    let mut bytes = 0u64;
    for e in entries {
        if e.dir { ensure_dirs(root, &e.parts)?; continue; }
        let parent = ensure_dirs(root, &e.parts[..e.parts.len() - 1])?;
        let leaf = &e.parts[e.parts.len() - 1];
        let target = parent.join(leaf);
        match fs::symlink_metadata(&target) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("{}: is a link", e.name)),
            Ok(m) if m.is_dir() => return Err(format!("{}: is a folder", e.name)),
            _ => {}
        }
        let tmp = tmp_path(&parent, leaf);
        let mut dst = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|err| format!("{}: {err}", tmp.display()))?;
        f.seek(SeekFrom::Start(e.data_off)).map_err(ioe)?;
        let mut c = 0u32;
        let mut got = 0u64;
        if e.method == 0 {
            let mut left = e.csize as usize;
            let mut buf = vec![0u8; 65536];
            while left > 0 {
                let k = left.min(buf.len());
                if let Err(err) = f.read_exact(&mut buf[..k]) { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{}: {err}", e.name)); }
                c = crc32(c, &buf[..k]);
                if let Err(err) = dst.write_all(&buf[..k]) { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{}: {err}", tmp.display())); }
                left -= k; got += k as u64;
            }
        } else {
            let mut comp = vec![0u8; e.csize as usize];
            if let Err(err) = f.read_exact(&mut comp) { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{}: {err}", e.name)); }
            let mut werr: Option<String> = None;
            let ok = tinydroid_core::inflate::inflate(&comp, |chunk, _| {
                if got.saturating_add(chunk.len() as u64) > e.usize_ as u64 { return false; }
                c = crc32(c, chunk);
                if let Err(err) = dst.write_all(chunk) { werr = Some(format!("{}: {err}", tmp.display())); return false; }
                got += chunk.len() as u64;
                true
            });
            if let Some(err) = werr { drop(dst); let _ = fs::remove_file(&tmp); return Err(err); }
            if ok.is_none() || got != e.usize_ as u64 { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{}: cannot unpack", e.name)); }
        }
        if let Err(err) = dst.flush() { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{}: {err}", tmp.display())); }
        drop(dst);
        if c != e.crc {
            let _ = fs::remove_file(&tmp);
            return Err(format!("{}: checksum does not match", e.name));
        }
        if fs::symlink_metadata(&target).is_ok() { fs::remove_file(&target).map_err(|err| format!("{}: {err}", target.display()))?; }
        fs::rename(&tmp, &target).map_err(|err| { let _ = fs::remove_file(&tmp); format!("{}: {err}", target.display()) })?;
        files += 1;
        bytes += got;
    }
    println!("{label} {files} files ({:.1} MB) into {data}", bytes as f64 / 1048576.0);
    Ok(())
}

pub fn restore(data: &str, input: &str) -> Result<(), String> { restore_with(data, input, None) }

pub fn restore_with(data: &str, input: &str, password: Option<&str>) -> Result<(), String> {
    let mut f = File::open(input).map_err(|e| format!("{input}: {e}"))?;
    let len = f.metadata().map_err(|e| format!("{input}: {e}"))?.len();
    if let Some(plain) = decrypt_if_needed(&mut f, len, input, password)? {
        let plen = plain.len() as u64;
        let mut cur = io::Cursor::new(plain);
        let entries = parse_cd(&mut cur, plen, input)?;
        return extract_entries(&mut cur, &entries, data, "restored");
    }
    let entries = parse_cd(&mut f, len, input)?;
    extract_entries(&mut f, &entries, data, "restored")
}

fn within_prefix(clean: &str, prefix: &str) -> bool {
    clean == prefix || clean.starts_with(&format!("{prefix}/"))
}

/// Restore one exported app archive, ensuring every entry belongs strictly to that single package.
pub fn restore_app(data: &str, input: &str) -> Result<(), String> { restore_app_with(data, input, None) }

pub fn restore_app_with(data: &str, input: &str, password: Option<&str>) -> Result<(), String> {
    let mut f = File::open(input).map_err(|e| format!("{input}: {e}"))?;
    let len = f.metadata().map_err(|e| format!("{input}: {e}"))?.len();
    if let Some(plain) = decrypt_if_needed(&mut f, len, input, password)? {
        let plen = plain.len() as u64;
        let mut cur = io::Cursor::new(plain);
        return restore_app_reader(&mut cur, plen, data, input);
    }
    restore_app_reader(&mut f, len, data, input)
}

fn restore_app_reader<R: Read + Seek>(f: &mut R, len: u64, data: &str, input: &str) -> Result<(), String> {
    let entries = parse_cd(f, len, input)?;
    let metas: Vec<&CdEntry> = entries.iter().filter(|e| !e.dir && e.name.starts_with("data/system/apps/") && e.name.ends_with(".txt") && e.name["data/system/apps/".len()..].chars().all(|c| c != '/')).collect();
    if metas.len() != 1 { return Err(format!("{input}: expected exactly one app metadata file for --import-app")); }
    let meta = metas[0];
    let key = &meta.name["data/system/apps/".len()..meta.name.len() - 4];
    if key.is_empty() || key.starts_with("system-") { return Err(format!("{input}: invalid app metadata key {key:?}")); }
    let raw = read_entry(f, meta)?;
    let txt = std::str::from_utf8(&raw).map_err(|_| format!("{input}: app metadata is not UTF-8"))?;
    let pkg = txt.lines().nth(1).unwrap_or("");
    if !valid_pkg(pkg) { return Err(format!("{input}: invalid package name {pkg:?}")); }
    let allowed_dirs = [
        format!("data/system/state/{pkg}"), format!("data/system/grants/{pkg}"),
        format!("data/user/0/{pkg}"), format!("data/user_de/0/{pkg}"), format!("data/data/{pkg}"),
        format!("storage/emulated/0/Android/data/{pkg}"), format!("storage/emulated/0/Android/obb/{pkg}"),
    ];
    for e in &entries {
        let clean = e.name.trim_end_matches('/');
        let ok = if clean.starts_with("data/system/apps/") {
            let rest = &clean["data/system/apps/".len()..];
            !rest.contains('/') && rest.starts_with(&format!("{key}."))
        } else if clean.starts_with("data/app/") {
            let top = clean["data/app/".len()..].split('/').next().unwrap_or("");
            format!("data-app-{top}") == key
        } else {
            allowed_dirs.iter().any(|p| within_prefix(clean, p))
        };
        if !ok { return Err(format!("{input}: entry {:?} does not belong to app {pkg}", e.name)); }
    }
    extract_entries(f, &entries, data, &format!("imported {pkg}:"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc_matches_standard() {
        assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xcbf4_3926);
    }
    #[test]
    fn rejects_reserved_with_space_and_long_tmp() {
        assert!(parts("data/CON .txt").is_err());
        assert!(parts("data/normal.txt").is_ok());
        let long = "a".repeat(250);
        let p = tmp_path(Path::new("/tmp"), &long);
        assert!(p.file_name().unwrap().len() <= 255);
    }
    #[test]
    fn import_app_rejects_prefs_and_other_pkg() {
        let base = std::env::temp_dir().join(format!("tinydroid-bak-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("data/system/apps")).unwrap();
        fs::create_dir_all(src.join("data/app")).unwrap();
        fs::create_dir_all(src.join("data/user/0/com.example.ok")).unwrap();
        fs::write(src.join("data/system/apps/data-app-ok.apk.txt"), "1\ncom.example.ok\nOk\n.Main\n1.0\n").unwrap();
        fs::write(src.join("data/app/ok.apk"), b"apk").unwrap();
        fs::write(src.join("data/user/0/com.example.ok/a"), b"hi").unwrap();
        let good = base.join("good.zip");
        save_app(src.to_str().unwrap(), "com.example.ok", good.to_str().unwrap()).unwrap();
        assert!(restore_app(dst.to_str().unwrap(), good.to_str().unwrap()).is_ok());
        assert_eq!(fs::read(dst.join("data/user/0/com.example.ok/a")).unwrap(), b"hi");

        // add prefs to a full backup and verify --import-app rejects it
        fs::write(src.join("data/system/prefs"), b"net=1\n").unwrap();
        let bad = base.join("bad.zip");
        save(src.to_str().unwrap(), bad.to_str().unwrap()).unwrap();
        let dst2 = base.join("dst2");
        assert!(restore_app(dst2.to_str().unwrap(), bad.to_str().unwrap()).is_err());
        assert!(!dst2.join("data/system/prefs").exists());
        let _ = fs::remove_dir_all(&base);
    }
    #[test]
    fn encrypted_backup_round_trip_and_tamper() {
        let base = std::env::temp_dir().join(format!("tinydroid-enc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("data/system")).unwrap();
        fs::write(src.join("data/system/prefs"), b"net=1\n").unwrap();
        let enc = base.join("bak.tdbk");
        save_with(src.to_str().unwrap(), enc.to_str().unwrap(), Some("s3cret!")).unwrap();
        assert!(restore_with(dst.to_str().unwrap(), enc.to_str().unwrap(), None).is_err());
        assert!(restore_with(dst.to_str().unwrap(), enc.to_str().unwrap(), Some("wrong")).is_err());
        assert!(restore_with(dst.to_str().unwrap(), enc.to_str().unwrap(), Some("s3cret!")).is_ok());
        assert_eq!(fs::read(dst.join("data/system/prefs")).unwrap(), b"net=1\n");

        // Flip one byte in ciphertext and ensure authentication rejects it.
        let mut raw = fs::read(&enc).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&enc, raw).unwrap();
        let dst2 = base.join("dst2");
        assert!(restore_with(dst2.to_str().unwrap(), enc.to_str().unwrap(), Some("s3cret!")).is_err());
        assert!(!dst2.join("data/system/prefs").exists());
        let _ = fs::remove_dir_all(&base);
    }
}
