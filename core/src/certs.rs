//! Who signed an APK. The certificates are read, not verified: the file was
//! chosen by the owner of the device, and checking a digest over all of it
//! would read hundreds of megabytes.
use crate::zip::Zip;
/// First `n` bytes behind a length prefix of 32 bits, and what follows.
fn part(b: &[u8]) -> Option<(&[u8], &[u8])> { let n = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize; Some((b.get(4..4 + n)?, &b[4 + n..])) }
fn at(d: &'static [u8], o: usize, n: usize) -> &'static [u8] { crate::mem::at(d, o, n); &d[o..o + n] }
/// One DER element: tag, content, whole element, rest.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (t, l) = (*b.first()?, *b.get(1)? as usize);
    let (h, n) = if l < 128 { (2, l) } else { let k = l & 127; if k > 4 { return None; } (2 + k, b.get(2..2 + k)?.iter().fold(0usize, |a, x| a << 8 | *x as usize)) };
    Some((t, b.get(h..h + n)?, &b[..h + n], &b[h + n..]))
}
/// (scheme, certificates in DER)
pub fn read(z: &Zip) -> Option<(u32, Vec<Vec<u8>>)> {
    let cd = z.cd;
    if cd > 32 {
        let foot = at(z.data, cd - 24, 24);
        if foot.ends_with(b"APK Sig Block 42") {
            let n = u64::from_le_bytes(foot[..8].try_into().unwrap()) as usize;
            if (24..=cd).contains(&n) {
                let mut b = at(z.data, cd - n, n - 24);
                let mut found: Vec<(u32, &[u8])> = vec![];
                while b.len() > 12 { let l = u64::from_le_bytes(b[..8].try_into().unwrap()) as usize; if l < 4 || l > b.len() - 8 { break; } found.push((u32::from_le_bytes(b[8..12].try_into().unwrap()), &b[12..8 + l])); b = &b[8 + l..]; }
                for (id, scheme) in [(0xf053_68c0, 3), (0x7109_871a, 2)] {
                    if let Some(v) = found.iter().find(|f| f.0 == id).and_then(|f| signers(f.1)) { if !v.is_empty() { return Some((scheme, v)); } }
                }
            }
        }
    }
    for i in 0..z.count {
        let e = crate::zip::Entry::at(z.nth(i));
        if e.name.starts_with(b"META-INF/") && [&b".RSA"[..], b".DSA", b".EC"].iter().any(|x| e.name.ends_with(x)) { let d = z.read(std::str::from_utf8(e.name).ok()?)?; return pkcs7(&d).map(|c| (1, vec![c])); }
    }
    None
}
fn signers(v: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut l = part(v)?.0;
    let mut o = vec![];
    while !l.is_empty() {
        let (s, r) = part(l)?;
        let signed = part(s)?.0;
        let (_digests, x) = part(signed)?;
        o.push(part(part(x)?.0)?.0.to_vec()); // the first one is the signer's own
        l = r;
    }
    Some(o)
}
/// The first certificate of a PKCS #7 SignedData.
fn pkcs7(d: &[u8]) -> Option<Vec<u8>> {
    let c = der(d)?.1;
    let r = der(c)?.3; // behind the object identifier
    let mut s = der(der(r)?.1)?.1;
    while !s.is_empty() { let (t, v, _, n) = der(s)?; if t == 0xa0 { return der(v).map(|c| c.2.to_vec()); } s = n; }
    None
}

/// SHA-256 fingerprint of a DER-encoded certificate.
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    let mut h = crate::crypto::Hash::new(crate::crypto::SHA256);
    h.update(der);
    let out = h.finish();
    out.try_into().unwrap()
}

pub enum Verify {
    /// APK Signature Scheme v2 or v3 content digest matched (asymmetric signature check not yet implemented).
    DigestOk { scheme: u32, algo: &'static str, certs: Vec<Vec<u8>> },
    /// Only legacy JAR (v1) signature metadata is present.
    V1Only { certs: Vec<Vec<u8>> },
    /// No signature block or JAR signature entries found.
    Unsigned,
    /// Signing block is malformed or the APK content digest does not match.
    Invalid(String),
}

fn digest_algo(sig_algo: u32) -> Option<(u8, &'static str)> {
    match sig_algo {
        0x0101 | 0x0103 | 0x0201 | 0x0301 => Some((crate::crypto::SHA256, "SHA-256")),
        0x0102 | 0x0104 | 0x0202 => Some((crate::crypto::SHA512, "SHA-512")),
        _ => None,
    }
}

/// Compute the APK Signature Scheme v2/v3 chunked content digest over three sections.
fn chunked_digest(kind: u8, sections: &[&[u8]]) -> Vec<u8> {
    const CHUNK: usize = 1 << 20;
    let mut count = 0u32;
    let mut top = crate::crypto::Hash::new(kind);
    let mut digests = Vec::new();
    for s in sections {
        for c in s.chunks(CHUNK) {
            let mut h = crate::crypto::Hash::new(kind);
            h.update(&[0xa5]);
            h.update(&(c.len() as u32).to_le_bytes());
            h.update(c);
            digests.push(h.finish());
            count = count.saturating_add(1);
        }
    }
    top.update(&[0x5a]);
    top.update(&count.to_le_bytes());
    for d in digests { top.update(&d); }
    top.finish()
}

/// Check APK Signature Scheme v2/v3 content integrity digests against the file bytes.
pub fn verify(z: &Zip) -> Verify {
    let cd = z.cd;
    if cd > 32 {
        let foot = at(z.data, cd - 24, 24);
        if foot.ends_with(b"APK Sig Block 42") {
            let n = u64::from_le_bytes(foot[..8].try_into().unwrap()) as usize;
            if n < 24 || n.checked_add(8).map_or(true, |tot| tot > cd) { return Verify::Invalid("bad signing block size".into()); }
            let sb_off = cd - n - 8;
            let lead = at(z.data, sb_off, 8);
            if u64::from_le_bytes(lead.try_into().unwrap()) as usize != n { return Verify::Invalid("mismatched signing block header size".into()); }
            let Some(eocd_off) = z.eocd_offset() else { return Verify::Invalid("missing EOCD".into()); };
            if eocd_off < cd || z.data.len() - eocd_off < 22 { return Verify::Invalid("bad EOCD offset".into()); }
            let mut b = at(z.data, sb_off + 8, n - 24);
            let mut found: Vec<(u32, &[u8])> = vec![];
            while b.len() >= 12 {
                let l = u64::from_le_bytes(b[..8].try_into().unwrap()) as usize;
                if l < 4 || l > b.len() - 8 { return Verify::Invalid("truncated signing block entry".into()); }
                found.push((u32::from_le_bytes(b[8..12].try_into().unwrap()), &b[12..8 + l]));
                b = &b[8 + l..];
            }
            for (id, scheme) in [(0xf053_68c0, 3), (0x7109_871a, 2)] {
                let Some((_, raw)) = found.iter().find(|f| f.0 == id) else { continue };
                let Some((mut list, _)) = part(raw) else { return Verify::Invalid(format!("malformed v{scheme} signers list")) };
                if list.is_empty() { return Verify::Invalid(format!("empty v{scheme} signers list")); }
                let mut eocd = at(z.data, eocd_off, z.data.len() - eocd_off).to_vec();
                eocd[16..20].copy_from_slice(&(sb_off as u32).to_le_bytes());
                let sec1 = at(z.data, 0, sb_off);
                let sec2 = at(z.data, cd, eocd_off - cd);
                let mut certs = Vec::new();
                let mut checked_algo: Option<&'static str> = None;
                while !list.is_empty() {
                    let Some((signer, rest)) = part(list) else { return Verify::Invalid(format!("truncated v{scheme} signer")) };
                    list = rest;
                    let Some((signed, _)) = part(signer) else { return Verify::Invalid(format!("malformed v{scheme} signed data")) };
                    let Some((mut digests, after_d)) = part(signed) else { return Verify::Invalid(format!("malformed v{scheme} digests")) };
                    let Some((cert_list, _)) = part(after_d) else { return Verify::Invalid(format!("malformed v{scheme} certificates")) };
                    let Some((cert, _)) = part(cert_list) else { return Verify::Invalid(format!("missing v{scheme} signer certificate")) };
                    certs.push(cert.to_vec());
                    let mut matched = false;
                    while !digests.is_empty() {
                        let Some((entry, drest)) = part(digests) else { return Verify::Invalid(format!("truncated v{scheme} digest entry")) };
                        digests = drest;
                        if entry.len() < 8 { continue; }
                        let algo = u32::from_le_bytes(entry[..4].try_into().unwrap());
                        let Some((exp, _)) = part(&entry[4..]) else { continue };
                        if let Some((kind, name)) = digest_algo(algo) {
                            let got = chunked_digest(kind, &[sec1, sec2, &eocd]);
                            if !crate::crypto::ct_eq(&got, exp) {
                                return Verify::Invalid(format!("v{scheme} {name} content digest mismatch (APK modified or corrupted)"));
                            }
                            checked_algo = Some(name);
                            matched = true;
                        }
                    }
                    if !matched { return Verify::Invalid(format!("v{scheme} signer has no supported content digest")); }
                }
                return Verify::DigestOk { scheme, algo: checked_algo.unwrap_or("unknown"), certs };
            }
        }
    }
    match read(z) {
        Some((1, certs)) => Verify::V1Only { certs },
        _ => Verify::Unsigned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lp(b: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + b.len());
        v.extend_from_slice(&(b.len() as u32).to_le_bytes());
        v.extend_from_slice(b);
        v
    }
    fn build_fake_v2_apk(payload: &[u8], tamper_digest: bool) -> Vec<u8> {
        let mut sec1 = Vec::new();
        sec1.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        sec1.resize(30, 0);
        sec1.extend_from_slice(payload);
        let sb_off = sec1.len();
        let cd = vec![];
        let mut eocd = vec![0u8; 22];
        eocd[..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
        eocd[16..20].copy_from_slice(&(sb_off as u32).to_le_bytes());
        let mut digest = chunked_digest(crate::crypto::SHA256, &[&sec1, &cd, &eocd]);
        if tamper_digest { digest[0] ^= 0xff; }
        let mut d_entry = Vec::new();
        d_entry.extend_from_slice(&0x0103u32.to_le_bytes());
        d_entry.extend_from_slice(&lp(&digest));
        let digests = lp(&lp(&d_entry));
        let certs = lp(&lp(b"FAKECERT"));
        let mut signed = Vec::new();
        signed.extend_from_slice(&digests);
        signed.extend_from_slice(&certs);
        let signer = lp(&lp(&signed));
        let signers = lp(&signer);
        let pair_val = [&0x7109_871au32.to_le_bytes()[..], &signers].concat();
        let pair = [&(pair_val.len() as u64).to_le_bytes()[..], &pair_val].concat();
        // Per AOSP APK Signature Scheme v2 spec, block_size excludes the leading 8-byte size field.
        let block_size = (pair.len() + 24) as u64;
        let mut sb = Vec::new();
        sb.extend_from_slice(&block_size.to_le_bytes());
        sb.extend_from_slice(&pair);
        sb.extend_from_slice(&block_size.to_le_bytes());
        sb.extend_from_slice(b"APK Sig Block 42");
        let new_cd_off = sec1.len() + sb.len();
        let mut eocd_final = eocd;
        eocd_final[16..20].copy_from_slice(&(new_cd_off as u32).to_le_bytes());
        let mut out = sec1;
        out.extend_from_slice(&sb);
        out.extend_from_slice(&eocd_final);
        out
    }
    #[test]
    fn v2_digest_verification_and_tamper_detection() {
        let good: &'static [u8] = Box::leak(build_fake_v2_apk(b"hello apk", false).into_boxed_slice());
        let z = Zip::parse(good, "good.apk").unwrap();
        assert!(matches!(verify(&z), Verify::DigestOk { scheme: 2, algo: "SHA-256", .. }));
        let bad: &'static [u8] = Box::leak(build_fake_v2_apk(b"hello apk", true).into_boxed_slice());
        let z2 = Zip::parse(bad, "bad.apk").unwrap();
        assert!(matches!(verify(&z2), Verify::Invalid(_)));
    }
}
