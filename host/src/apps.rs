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

pub fn open_guest(data: &str, pkg: &str) -> Result<String, String> {
    check_pkg(pkg)?;
    let Some(key) = meta_key(data, pkg)? else { return Err(format!("{pkg}: app not found; open its APK once from the home screen first")); };
    if key.starts_with("system-") { return Err(format!("{pkg}: system apps are opened by their path, not with --open-app")); }
    let n = find_app_file(data, &key).ok_or_else(|| format!("{pkg}: installed APK not found in {data}/data/app"))?;
    Ok(format!("/data/app/{n}"))
}
