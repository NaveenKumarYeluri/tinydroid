//! Simple command-line app management in the data folder: install an APK, remove an installed app, or find one to open.
use std::fs;
use std::path::Path;

fn check_pkg(pkg: &str) -> Result<(), String> {
    if pkg.is_empty() || pkg.len() > 200 || pkg == "." || pkg == ".." || pkg.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':')) {
        return Err(format!("{pkg:?}: bad package name"));
    }
    Ok(())
}

fn meta_key(data: &str, pkg: &str) -> Result<Option<String>, String> {
    let dir = Path::new(data).join("data/system/apps");
    let Ok(rd) = fs::read_dir(&dir) else { return Ok(None) };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("txt") { continue; }
        let s = fs::read_to_string(&p).unwrap_or_default();
        let mut l = s.lines();
        let _ = l.next();
        if l.next() == Some(pkg) {
            return Ok(p.file_stem().and_then(|x| x.to_str()).map(String::from));
        }
    }
    Ok(None)
}

fn find_app_file(data: &str, key: &str) -> Option<String> {
    let rd = fs::read_dir(Path::new(data).join("data/app")).ok()?;
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if format!("data-app-{n}") == key { return Some(n); }
    }
    None
}

fn rm(p: &Path) {
    let Ok(m) = fs::symlink_metadata(p) else { return };
    if m.file_type().is_symlink() || !m.is_dir() { let _ = fs::remove_file(p); }
    else { let _ = fs::remove_dir_all(p); }
}

pub fn install(data: &str, src: &str) -> Result<(), String> {
    let p = Path::new(src);
    if !p.is_file() { return Err(format!("{src}: not a file")); }
    if p.extension().and_then(|x| x.to_str()).map(|x| x.to_ascii_lowercase()) != Some("apk".to_string()) {
        return Err(format!("{src}: only .apk files can be installed here; unpack an archive on the home screen or use --app"));
    }
    let raw = p.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_else(|| "app.apk".into());
    let mut name: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') { c } else { '_' }).collect();
    while name.starts_with('.') || name.starts_with(' ') { name.remove(0); }
    if name.is_empty() { name = "app.apk".into(); }
    if !name.to_ascii_lowercase().ends_with(".apk") { name.push_str(".apk"); }
    if name.len() > 200 { let stem = name.len() - 4; name.truncate(stem.min(196)); name.push_str(".apk"); }
    let base = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
        name = format!("app_{name}");
    }
    let dir = Path::new(data).join("data/app");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let target = dir.join(&name);
    let tmp = dir.join(format!(".{name}.install-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    fs::copy(p, &tmp).map_err(|e| format!("{}: {e}", p.display()))?;
    if fs::symlink_metadata(&target).is_ok() { rm(&target); }
    fs::rename(&tmp, &target).map_err(|e| { let _ = fs::remove_file(&tmp); format!("{}: {e}", target.display()) })?;
    // make the home screen look at this file again; a chosen name stays
    let key = format!("data-app-{name}");
    let meta = Path::new(data).join("data/system/apps");
    if let Ok(rd) = fs::read_dir(&meta) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with(&format!("{key}.")) && !n.ends_with(".name") { let _ = fs::remove_file(e.path()); }
        }
    }
    println!("installed {name}; open it from the home screen");
    Ok(())
}

pub fn remove(data: &str, pkg: &str) -> Result<(), String> {
    check_pkg(pkg)?;
    let Some(key) = meta_key(data, pkg)? else { return Err(format!("{pkg}: app not found")); };
    if key.starts_with("system-") { return Err(format!("{pkg}: system apps live in the image and cannot be removed")); }
    let root = Path::new(data);
    if let Some(n) = find_app_file(data, &key) { rm(&root.join("data/app").join(n)); }
    let meta = root.join("data/system/apps");
    if let Ok(rd) = fs::read_dir(&meta) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with(&format!("{key}.")) { let _ = fs::remove_file(e.path()); }
        }
    }
    for rel in [
        format!("data/user/0/{pkg}"), format!("data/user_de/0/{pkg}"), format!("data/data/{pkg}"), format!("data/app-lib/{pkg}"),
        format!("data/system/state/{pkg}"), format!("data/system/grants/{pkg}"), format!("storage/emulated/0/Android/data/{pkg}"), format!("storage/emulated/0/Android/obb/{pkg}"),
    ] {
        rm(&root.join(rel));
    }
    println!("removed {pkg}");
    Ok(())
}

fn check_rule_pkg(pkg: &str) -> Result<(), String> {
    if pkg == "*" { return Ok(()); }
    check_pkg(pkg)
}

pub fn norm_domain(d: &str) -> Result<String, String> {
    let s = d.trim().trim_end_matches('.').to_ascii_lowercase();
    if s == "*" { return Ok(s); }
    if s.is_empty() || s.len() > 253 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
        return Err(format!("{d:?}: bad domain name"));
    }
    Ok(s)
}

fn read_prefs(data: &str) -> std::collections::BTreeMap<String, String> {
    let mut m = std::collections::BTreeMap::new();
    let p = Path::new(data).join("data/system/prefs");
    if let Ok(s) = fs::read_to_string(p) {
        for l in s.lines() {
            if let Some((k, v)) = l.split_once('=') { if !k.is_empty() { m.insert(k.to_string(), v.to_string()); } }
        }
    }
    m
}

fn write_prefs(data: &str, m: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    let dir = Path::new(data).join("data/system");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out = String::new();
    for (k, v) in m { out.push_str(k); out.push('='); out.push_str(v); out.push('\n'); }
    let tmp = dir.join("prefs.new");
    let dst = dir.join("prefs");
    fs::write(&tmp, out).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, &dst).map_err(|e| { let _ = fs::remove_file(&tmp); format!("{}: {e}", dst.display()) })
}

pub fn set_net_block(data: &str, pkg: &str, blocked: bool) -> Result<(), String> {
    check_pkg(pkg)?;
    let mut m = read_prefs(data);
    let key = format!("netblock.{pkg}");
    if blocked { m.insert(key, "1".into()); } else { m.remove(&key); }
    write_prefs(data, &m)?;
    println!("{} network for {pkg}", if blocked { "blocked" } else { "unblocked" });
    Ok(())
}

pub fn update_domain_rule(data: &str, pkg: &str, domain: &str, kind: &str, remove: bool) -> Result<(), String> {
    check_rule_pkg(pkg)?;
    let dom = norm_domain(domain)?;
    let mut m = read_prefs(data);
    let key = format!("{kind}.{pkg}");
    let mut list: Vec<String> = m.get(&key).map(|v| v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()).unwrap_or_default();
    if remove {
        list.retain(|x| x != &dom);
    } else if !list.iter().any(|x| x == &dom) {
        list.push(dom.clone());
        list.sort();
    }
    if list.is_empty() { m.remove(&key); } else { m.insert(key, list.join(",")); }
    write_prefs(data, &m)?;
    if remove {
        println!("removed {kind} rule {dom} for {pkg}");
    } else {
        println!("added {kind} rule {dom} for {pkg}");
    }
    Ok(())
}

pub fn domain_rules_for(data: &str, pkg: &str) -> (Vec<String>, Vec<String>) {
    let m = read_prefs(data);
    let collect = |prefix: &str| {
        let mut out = Vec::new();
        for who in ["*", pkg] {
            if let Some(v) = m.get(&format!("{prefix}.{who}")) {
                for item in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    let s = item.to_ascii_lowercase();
                    if !out.contains(&s) { out.push(s); }
                }
            }
        }
        out
    };
    (collect("netdeny"), collect("netallow"))
}

pub fn list_net_rules(data: &str) {
    let m = read_prefs(data);
    let mut any = false;
    for (k, v) in &m {
        if let Some(pkg) = k.strip_prefix("netblock.") {
            if v == "1" { println!("block\t{pkg}\t*"); any = true; }
        } else if let Some(pkg) = k.strip_prefix("netdeny.") {
            for d in v.split(',').filter(|x| !x.is_empty()) { println!("deny\t{pkg}\t{d}"); any = true; }
        } else if let Some(pkg) = k.strip_prefix("netallow.") {
            for d in v.split(',').filter(|x| !x.is_empty()) { println!("allow\t{pkg}\t{d}"); any = true; }
        }
    }
    if !any { println!("(no per-app network or domain rules)"); }
}

pub fn show_logs(data: &str, limit: usize) {
    let text = crate::disk::text(format!("{data}/data/system/netlog")).unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() { println!("(no blocked network attempts recorded)"); return; }
    let start = lines.len().saturating_sub(limit);
    for l in &lines[start..] { println!("{l}"); }
}

/// Inspect and verify an APK file's v2/v3 content integrity digest and certificate SHA-256 fingerprint.
pub fn verify_apk(file: &str) -> Result<bool, String> {
    let data = fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let leaked: &'static [u8] = Box::leak(data.into_boxed_slice());
    let z = tinydroid_core::zip::Zip::parse(leaked, file).ok_or_else(|| format!("{file}: not a valid zip/APK archive"))?;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    match tinydroid_core::certs::verify(&z) {
        tinydroid_core::certs::Verify::DigestOk { scheme, algo, certs } => {
            println!("status: digest-ok (APK Signature Scheme v{scheme}, {algo})");
            println!("note: content integrity digest matched; asymmetric RSA/ECDSA signature verification is not yet implemented");
            for (i, c) in certs.iter().enumerate() {
                println!("signer[{i}].sha256: {}", hex(&tinydroid_core::certs::cert_sha256(c)));
            }
            Ok(true)
        }
        tinydroid_core::certs::Verify::V1Only { certs } => {
            println!("status: v1-only (legacy JAR signature metadata present; content digest not verified)");
            for (i, c) in certs.iter().enumerate() {
                println!("signer[{i}].sha256: {}", hex(&tinydroid_core::certs::cert_sha256(c)));
            }
            Ok(true)
        }
        tinydroid_core::certs::Verify::Unsigned => {
            println!("status: unsigned");
            Ok(false)
        }
        tinydroid_core::certs::Verify::Invalid(why) => {
            println!("status: invalid ({why})");
            Ok(false)
        }
    }
}

pub fn open_guest(data: &str, pkg: &str) -> Result<String, String> {
    check_pkg(pkg)?;
    let Some(key) = meta_key(data, pkg)? else { return Err(format!("{pkg}: app not found; open its APK once from the home screen first")); };
    if key.starts_with("system-") { return Err(format!("{pkg}: system apps are opened by their path, not with --open-app")); }
    let n = find_app_file(data, &key).ok_or_else(|| format!("{pkg}: installed APK not found in {data}/data/app"))?;
    Ok(format!("/data/app/{n}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn net_and_domain_rules_round_trip() {
        let base = std::env::temp_dir().join(format!("tinydroid-rules-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let d = base.to_str().unwrap();
        set_net_block(d, "com.example.app", true).unwrap();
        assert_eq!(read_prefs(d).get("netblock.com.example.app").map(String::as_str), Some("1"));
        update_domain_rule(d, "*", "tracker.example.", "netdeny", false).unwrap();
        update_domain_rule(d, "com.example.app", "ads.example", "netdeny", false).unwrap();
        update_domain_rule(d, "com.example.app", "safe.tracker.example", "netallow", false).unwrap();
        let (deny, allow) = domain_rules_for(d, "com.example.app");
        assert_eq!(deny, vec!["tracker.example", "ads.example"]);
        assert_eq!(allow, vec!["safe.tracker.example"]);
        update_domain_rule(d, "com.example.app", "ads.example", "netdeny", true).unwrap();
        let (deny2, _) = domain_rules_for(d, "com.example.app");
        assert_eq!(deny2, vec!["tracker.example"]);
        assert!(norm_domain("bad/domain").is_err());
        set_net_block(d, "com.example.app", false).unwrap();
        assert!(!read_prefs(d).contains_key("netblock.com.example.app"));
        let _ = fs::remove_dir_all(&base);
    }
}
