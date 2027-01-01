//! A simple zip backup of the data folder: stored entries, no compression, so it needs no extra code.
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

fn r16(b: &[u8], at: usize) -> Option<u16> { b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]])) }
fn r32(b: &[u8], at: usize) -> Option<u32> { b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])) }
fn p16(v: &mut Vec<u8>, x: u16) { v.extend_from_slice(&x.to_le_bytes()); }
fn p32(v: &mut Vec<u8>, x: u32) { v.extend_from_slice(&x.to_le_bytes()); }
fn w16<W: Write>(w: &mut W, x: u16) -> io::Result<()> { w.write_all(&x.to_le_bytes()) }
fn w32<W: Write>(w: &mut W, x: u32) -> io::Result<()> { w.write_all(&x.to_le_bytes()) }

fn crc32(mut crc: u32, b: &[u8]) -> u32 {
    crc = !crc;
    for &x in b {
        crc ^= x as u32;
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 }; }
    }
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

fn write_zip(entries: Vec<(String, PathBuf, bool)>, out: &str, label: &str) -> Result<(), String> {
    if entries.len() > 65534 { return Err("too many entries for a zip backup (65534 at most)".into()); }
    let (time, date) = dos(SystemTime::now());
    let f = File::create(out).map_err(|e| format!("{out}: {e}"))?;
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
                if packed.len() < d.len() { method = 8; body = Some(packed); } else { body = Some(d); }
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
    println!("{label} {count} entries ({:.1} MB) to {out}", total as f64 / 1048576.0);
    Ok(())
}

pub fn save(data: &str, out: &str) -> Result<(), String> {
    let root = Path::new(data);
    if !root.is_dir() { return Err(format!("{data}: not a folder")); }
    let out_path = Path::new(out);
    let out_abs = std::path::absolute(out_path).ok();
    let mut entries = Vec::new();
    walk(root, "", &mut entries, &out_abs).map_err(|e| format!("{data}: {e}"))?;
    write_zip(entries, out, "backed up")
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

/// Save one installed app: its APK or split folder, metadata and its data folders.
pub fn save_app(data: &str, pkg: &str, out: &str) -> Result<(), String> {
    let root = Path::new(data);
    if !root.is_dir() { return Err(format!("{data}: not a folder")); }
    if pkg.is_empty() || pkg.len() > 200 || pkg == "." || pkg == ".." || pkg.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':')) {
        return Err(format!("{pkg:?}: bad package name"));
    }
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
    write_zip(entries, out, &format!("exported {pkg}"))
}

fn ioe(e: io::Error) -> String { e.to_string() }

/// Split a path from a backup into ordinary parts, refusing anything that could leave the data folder or name a device.
fn parts(name: &str) -> Result<Vec<&str>, String> {
    if name.is_empty() || name.len() > 4096 { return Err("bad entry name".into()); }
    let mut v = Vec::new();
    for p in name.split('/') {
        if p.is_empty() || p == "." || p == ".." { return Err(format!("bad entry name {name:?}")); }
        if p.len() > 255 { return Err(format!("entry name part is too long: {name:?}")); }
        if p.chars().any(|c| c.is_control() || c == '\\' || c == ':') { return Err(format!("bad entry name {name:?}")); }
        let base = p.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
            return Err(format!("reserved name in entry {name:?}"));
        }
        if cfg!(windows) && (p.ends_with('.') || p.ends_with(' ')) { return Err(format!("bad entry name {name:?}")); }
        v.push(p);
    }
    Ok(v)
}

fn ensure_dirs(root: &Path, parts: &[&str]) -> Result<PathBuf, String> {
    let mut p = root.to_path_buf();
    for &part in parts {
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

pub fn restore(data: &str, input: &str) -> Result<(), String> {
    let mut f = File::open(input).map_err(|e| format!("{input}: {e}"))?;
    let len = f.metadata().map_err(|e| format!("{input}: {e}"))?.len();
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
    let root = Path::new(data);
    fs::create_dir_all(root).map_err(|e| format!("{data}: {e}"))?;
    let mut pos = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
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
        if method == 8 && usize_ as u64 > UNPACK_MAX { return Err(format!("{name}: compressed entry is too large")); }
        if method != 0 && method != 8 { return Err(format!("{name}: unsupported compression method {method}")); }
        if !seen.insert(name.clone()) { return Err(format!("{name}: is listed twice")); }
        let dir = name.ends_with('/');
        let clean = if dir { &name[..name.len() - 1] } else { &name[..] };
        let parts = parts(clean)?;
        // local header and data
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
        if dir {
            if csize != 0 { return Err(format!("{name}: a folder has data")); }
            ensure_dirs(root, &parts)?;
            continue;
        }
        let parent = ensure_dirs(root, &parts[..parts.len() - 1])?;
        let target = parent.join(parts[parts.len() - 1]);
        match fs::symlink_metadata(&target) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("{name}: is a link")),
            Ok(m) if m.is_dir() => return Err(format!("{name}: is a folder")),
            _ => {}
        }
        let mut tmp = target.clone();
        let tn = format!(".{}.restore-{}", parts[parts.len() - 1], std::process::id());
        tmp.set_file_name(tn);
        let mut dst = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.seek(SeekFrom::Start(data_off)).map_err(ioe)?;
        let mut c = 0u32;
        let mut got = 0u64;
        if method == 0 {
            let mut left = csize as usize;
            let mut buf = vec![0u8; 65536];
            while left > 0 {
                let k = left.min(buf.len());
                f.read_exact(&mut buf[..k]).map_err(|e| format!("{name}: {e}"))?;
                c = crc32(c, &buf[..k]);
                dst.write_all(&buf[..k]).map_err(|e| format!("{}: {e}", tmp.display()))?;
                left -= k; got += k as u64;
            }
        } else {
            if csize as u64 > 64 << 20 { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{name}: compressed entry is too large")); }
            let mut comp = vec![0u8; csize as usize];
            if let Err(e) = f.read_exact(&mut comp) { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{name}: {e}")); }
            let out = match tinydroid_core::inflate::whole(&comp, usize_ as usize) {
                Some(v) if v.len() == usize_ as usize => v,
                _ => { drop(dst); let _ = fs::remove_file(&tmp); return Err(format!("{name}: cannot unpack")); }
            };
            c = crc32(0, &out);
            got = out.len() as u64;
            dst.write_all(&out).map_err(|e| format!("{}: {e}", tmp.display()))?;
        }
        dst.flush().map_err(|e| format!("{}: {e}", tmp.display()))?;
        drop(dst);
        if c != crc {
            let _ = fs::remove_file(&tmp);
            return Err(format!("{name}: checksum does not match"));
        }
        if fs::symlink_metadata(&target).is_ok() { fs::remove_file(&target).map_err(|e| format!("{}: {e}", target.display()))?; }
        fs::rename(&tmp, &target).map_err(|e| { let _ = fs::remove_file(&tmp); format!("{}: {e}", target.display()) })?;
        files += 1;
        bytes += got;
    }
    println!("restored {files} files ({:.1} MB) into {data}", bytes as f64 / 1048576.0);
    Ok(())
}
