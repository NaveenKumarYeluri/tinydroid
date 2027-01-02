//! A local summary of what this device keeps about apps and their data. Nothing in it leaves the computer.
use std::path::Path;

fn tree(p: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let q = e.path();
            let Ok(m) = std::fs::symlink_metadata(&q) else { continue };
            if m.file_type().is_symlink() { continue; }
            if m.is_dir() { stack.push(q); }
            else if m.is_file() { bytes += m.len(); files += 1; }
        }
    }
    (bytes, files)
}

fn human(n: u64) -> String {
    if n >= 1 << 30 { format!("{:.2} GB", n as f64 / (1u64 << 30) as f64) }
    else if n >= 1 << 20 { format!("{:.1} MB", n as f64 / (1u64 << 20) as f64) }
    else if n >= 1 << 10 { format!("{:.1} KB", n as f64 / (1u64 << 10) as f64) }
    else { format!("{n} B") }
}

pub fn privacy(data: &str) {
    println!("Tinydroid {} privacy report", env!("CARGO_PKG_VERSION"));
    println!("This report is written locally. Tinydroid sends no telemetry and runs no statistics service.");
    println!("Data folder: {data}");
    let prefs = crate::disk::text(format!("{data}/data/system/prefs")).unwrap_or_default();
    let mut blocked: Vec<String> = prefs.lines().filter_map(|l| {
        let (k, v) = l.split_once('=')?;
        let pkg = k.strip_prefix("netblock.")?;
        (v == "1" && !pkg.is_empty()).then(|| pkg.to_string())
    }).collect();
    blocked.sort();
    blocked.dedup();
    let has = |pkg: &str| blocked.iter().any(|p| p == pkg);
    let mut seen = std::collections::BTreeSet::new();
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for dir in [format!("{data}/data/system/apps"), format!("{data}/system/etc/apps")] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("txt") { continue; }
            let key = p.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            if !seen.insert(key) { continue; }
            let s = std::fs::read_to_string(&p).unwrap_or_default();
            let mut l = s.lines();
            let _head = l.next();
            let (Some(pkg), Some(label)) = (l.next(), l.next()) else { continue };
            let _main = l.next();
            let ver = l.next().unwrap_or("");
            if pkg.is_empty() { continue; }
            rows.push((pkg.to_string(), label.to_string(), ver.to_string()));
        }
    }
    rows.sort();
    println!();
    println!("Apps known ({}):", rows.len());
    if rows.is_empty() { println!("  (none yet; an app is listed after it has been opened once)"); }
    for (pkg, label, ver) in &rows {
        let mut bytes = 0u64;
        let mut files = 0u64;
        for base in ["data/user/0", "data/user_de/0", "data/data", "storage/emulated/0/Android/data"] {
            let (b, f) = tree(&Path::new(data).join(base).join(pkg));
            bytes += b; files += f;
        }
        let mark = if has(pkg) { " [network blocked]" } else { "" };
        println!("  {} ({}) {}{}: {} in {} files of app data", label, pkg, if ver.is_empty() { String::new() } else { format!(" {ver}") }, mark, human(bytes), files);
    }
    // blocked packages that are not in the metadata list are still worth saying
    for pkg in &blocked {
        if !rows.iter().any(|r| &r.0 == pkg) { println!("  (unknown app) ({pkg}) [network blocked]"); }
    }
    println!();
    println!("Network:");
    println!("  The global network is controlled by --net on Linux and by the window button on Windows.");
    if blocked.is_empty() { println!("  No app is blocked individually."); }
    else { println!("  Blocked individually: {}", blocked.join(", ")); }
    let domain_rules: Vec<(&str, &str)> = prefs.lines().filter_map(|l| {
        let (k, v) = l.split_once('=')?;
        if (k.starts_with("netdeny.") || k.starts_with("netallow.")) && !v.is_empty() { Some((k, v)) } else { None }
    }).collect();
    if !domain_rules.is_empty() {
        println!("  Domain rules:");
        for (k, v) in domain_rules { println!("    {k}={v}"); }
    }
    let netlog = crate::disk::text(format!("{data}/data/system/netlog")).unwrap_or_default();
    let attempts: Vec<&str> = netlog.lines().filter(|l| !l.trim().is_empty()).collect();
    println!();
    println!("Recent blocked network attempts (kept only on this computer):");
    if attempts.is_empty() { println!("  (none)"); }
    else {
        let start = attempts.len().saturating_sub(20);
        for l in &attempts[start..] {
            let mut p = l.split('\t');
            let (pkg, kind, what) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
            println!("  {pkg}: {kind} {what}");
        }
    }
    let (sb, sf) = tree(&Path::new(data).join("storage/emulated/0"));
    let (db, df) = tree(&Path::new(data).join("data/user/0"));
    let (ub, uf) = tree(&Path::new(data).join("data/user_de/0"));
    println!();
    println!("Data on disk:");
    println!("  Shared storage: {} in {} files", human(sb), sf);
    println!("  App data: {} in {} files", human(db + ub), df + uf);
}

fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"), '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn app_rows(data: &str) -> Vec<(String, String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for dir in [format!("{data}/data/system/apps"), format!("{data}/system/etc/apps")] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("txt") { continue; }
            let key = p.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            if !seen.insert(key) { continue; }
            let s = std::fs::read_to_string(&p).unwrap_or_default();
            let mut l = s.lines();
            let _head = l.next();
            let (Some(pkg), Some(label)) = (l.next(), l.next()) else { continue };
            let _main = l.next();
            let ver = l.next().unwrap_or("");
            if pkg.is_empty() { continue; }
            rows.push((pkg.to_string(), label.to_string(), ver.to_string()));
        }
    }
    rows.sort();
    rows
}

pub fn privacy_json(data: &str) {
    let prefs = crate::disk::text(format!("{data}/data/system/prefs")).unwrap_or_default();
    let mut blocked: Vec<String> = prefs.lines().filter_map(|l| {
        let (k, v) = l.split_once('=')?;
        let pkg = k.strip_prefix("netblock.")?;
        (v == "1" && !pkg.is_empty()).then(|| pkg.to_string())
    }).collect();
    blocked.sort();
    blocked.dedup();
    let rows = app_rows(data);
    let netlog = crate::disk::text(format!("{data}/data/system/netlog")).unwrap_or_default();
    let attempts: Vec<&str> = netlog.lines().filter(|l| !l.trim().is_empty()).collect();
    let (sb, sf) = tree(&Path::new(data).join("storage/emulated/0"));
    let (db, df) = tree(&Path::new(data).join("data/user/0"));
    let (ub, uf) = tree(&Path::new(data).join("data/user_de/0"));
    let mut o = String::new();
    o.push('{');
    o.push_str(&format!("\"version\":{},\"telemetry\":false,\"data_folder\":{},", jstr(env!("CARGO_PKG_VERSION")), jstr(data)));
    o.push_str("\"apps\":[");
    for (i, (pkg, label, ver)) in rows.iter().enumerate() {
        if i > 0 { o.push(','); }
        let mut bytes = 0u64;
        let mut files = 0u64;
        for base in ["data/user/0", "data/user_de/0", "data/data", "storage/emulated/0/Android/data"] {
            let (b, f) = tree(&Path::new(data).join(base).join(pkg));
            bytes += b; files += f;
        }
        o.push_str(&format!("{{\"package\":{},\"label\":{},\"version\":{},\"blocked\":{},\"bytes\":{},\"files\":{}}}",
            jstr(pkg), jstr(label), jstr(ver), blocked.iter().any(|b| b == pkg), bytes, files));
    }
    o.push_str("],\"blocked\":[");
    for (i, p) in blocked.iter().enumerate() { if i > 0 { o.push(','); } o.push_str(&jstr(p)); }
    o.push_str("],\"domain_rules\":[");
    let mut first_rule = true;
    for l in prefs.lines() {
        let Some((k, v)) = l.split_once('=') else { continue };
        let (kind, pkg) = if let Some(p) = k.strip_prefix("netdeny.") { ("deny", p) } else if let Some(p) = k.strip_prefix("netallow.") { ("allow", p) } else { continue };
        for d in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
            if !first_rule { o.push(','); }
            first_rule = false;
            o.push_str(&format!("{{\"kind\":{},\"package\":{},\"domain\":{}}}", jstr(kind), jstr(pkg), jstr(d)));
        }
    }
    o.push_str("],\"network_attempts\":[");
    for (i, l) in attempts.iter().enumerate() {
        if i > 0 { o.push(','); }
        let mut p = l.split('\t');
        let (pkg, kind, what) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
        o.push_str(&format!("{{\"package\":{},\"kind\":{},\"target\":{}}}", jstr(pkg), jstr(kind), jstr(what)));
    }
    o.push_str(&format!("],\"shared_storage\":{{\"bytes\":{},\"files\":{}}},\"app_data\":{{\"bytes\":{},\"files\":{}}}}}", sb, sf, db + ub, df + uf));
    println!("{o}");
}

pub fn app_info(data: &str, pkg: &str) -> Result<(), String> {
    if pkg.is_empty() || pkg.len() > 200 || pkg == "." || pkg == ".." || pkg.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':')) {
        return Err(format!("{pkg:?}: bad package name"));
    }
    let mut found: Option<(String, String, String, String, String)> = None;
    for dir in [format!("{data}/data/system/apps"), format!("{data}/system/etc/apps")] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("txt") { continue; }
            let s = std::fs::read_to_string(&p).unwrap_or_default();
            let mut l = s.lines();
            let _head = l.next();
            let (Some(p_name), Some(label)) = (l.next(), l.next()) else { continue };
            if p_name != pkg { continue; }
            let main = l.next().unwrap_or("").to_string();
            let ver = l.next().unwrap_or("").to_string();
            let key = p.file_stem().and_then(|x| x.to_str()).unwrap_or("").to_string();
            let custom = std::fs::read_to_string(Path::new(&dir).join(format!("{key}.name"))).ok().map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
            found = Some((key, custom.unwrap_or_else(|| label.to_string()), label.to_string(), main, ver));
            break;
        }
        if found.is_some() { break; }
    }
    let Some((key, display_label, orig_label, main, ver)) = found else {
        return Err(format!("{pkg}: app not found"));
    };
    println!("package: {pkg}");
    println!("label: {display_label}");
    if display_label != orig_label { println!("original_label: {orig_label}"); }
    if !ver.is_empty() { println!("version: {ver}"); }
    if !main.is_empty() { println!("activity: {main}"); }
    let mut bytes = 0u64;
    let mut files = 0u64;
    for base in ["data/user/0", "data/user_de/0", "data/data", "storage/emulated/0/Android/data", "storage/emulated/0/Android/obb"] {
        let (b, f) = tree(&Path::new(data).join(base).join(pkg));
        bytes += b; files += f;
    }
    println!("storage: {} ({files} files)", human(bytes));
    let prefs = crate::disk::text(format!("{data}/data/system/prefs")).unwrap_or_default();
    let blocked = prefs.lines().any(|l| l == format!("netblock.{pkg}=1"));
    println!("network_blocked: {blocked}");
    let (deny, allow) = crate::apps::domain_rules_for(data, pkg);
    if !deny.is_empty() { println!("deny_domains: {}", deny.join(", ")); }
    if !allow.is_empty() { println!("allow_domains: {}", allow.join(", ")); }
    if let Some(apk_name) = std::fs::read_dir(Path::new(data).join("data/app")).ok().and_then(|rd| {
        rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).find(|n| format!("data-app-{n}") == key)
    }) {
        let apk_path = Path::new(data).join("data/app").join(&apk_name);
        let apk_target = if apk_path.is_dir() { apk_path.join("base.apk") } else { apk_path };
        if apk_target.is_file() {
            println!("apk: {}", apk_target.display());
            let _ = crate::apps::verify_apk(&apk_target.to_string_lossy());
        }
    }
    Ok(())
}
