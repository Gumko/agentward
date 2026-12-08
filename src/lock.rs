use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Zero-dependency FIPS 180-4 SHA-256 implementation for Rug-Pull integrity pinning.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockFile {
    pub version: String,
    pub root: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked: usize,
    pub modified: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

fn collect_lockable_files(dir: &Path, lockfile_name: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(
            name.as_str(),
            ".git" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | "dist" | "build"
        ) || name == lockfile_name
        {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_lockable_files(&path, lockfile_name, out);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

fn compute_dir_hashes(root: &Path, lockfile_name: &str) -> Result<BTreeMap<String, String>, String> {
    if !root.exists() {
        return Err(format!("Path does not exist: {}", root.display()));
    }
    let mut files = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        collect_lockable_files(root, lockfile_name, &mut files);
    }

    let mut map = BTreeMap::new();
    for f in files {
        let bytes = fs::read(&f).map_err(|e| format!("Failed to read {}: {e}", f.display()))?;
        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        let key = if rel.is_empty() {
            f.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string()
        } else {
            rel
        };
        map.insert(key, sha256_hex(&bytes));
    }
    Ok(map)
}

/// Generates a SHA-256 lockfile pinning all files under `target` to detect Day-3 Rug Pull mutations.
pub fn create_lockfile(target: &Path, lockfile_path: &Path) -> Result<LockFile, String> {
    let lock_name = lockfile_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("agentward-lock.json");
    let files = compute_dir_hashes(target, lock_name)?;
    let lock = LockFile {
        version: env!("CARGO_PKG_VERSION").to_string(),
        root: target.to_string_lossy().to_string(),
        files,
    };
    let json = serde_json::to_string_pretty(&lock).map_err(|e| e.to_string())?;
    fs::write(lockfile_path, json)
        .map_err(|e| format!("Failed to write lockfile {}: {e}", lockfile_path.display()))?;
    Ok(lock)
}

/// Verifies `target` against a previously generated `agentward-lock.json`.
pub fn verify_lockfile(target: &Path, lockfile_path: &Path) -> Result<VerifyReport, String> {
    let raw = fs::read_to_string(lockfile_path)
        .map_err(|e| format!("Failed to read lockfile {}: {e}", lockfile_path.display()))?;
    let expected: LockFile =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid lockfile JSON: {e}"))?;

    let lock_name = lockfile_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("agentward-lock.json");
    let actual = compute_dir_hashes(target, lock_name)?;

    let mut modified = Vec::new();
    let mut removed = Vec::new();
    let mut added = Vec::new();

    for (path, exp_hash) in &expected.files {
        match actual.get(path) {
            Some(act_hash) if act_hash != exp_hash => modified.push(path.clone()),
            None => removed.push(path.clone()),
            _ => {}
        }
    }
    for path in actual.keys() {
        if !expected.files.contains_key(path) {
            added.push(path.clone());
        }
    }

    let ok = modified.is_empty() && added.is_empty() && removed.is_empty();
    Ok(VerifyReport {
        ok,
        checked: expected.files.len(),
        modified,
        added,
        removed,
    })
}
