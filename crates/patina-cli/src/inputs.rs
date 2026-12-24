//! What the run's `--mount` sources held when it ran, plus host-inode checks for non-copied
//! programs and mapped host ELF images, so that a replay that differs can tell a change of
//! the program's inputs (including a byte-identical host file replacement that changes the
//! host inode) from a Patina bug. A source's fingerprint covers what the guest can see of each
//! entry (relative path, type, permission bits, size, a symlink's target, the modification
//! time, and for read-only bind-mounts the inode number); files are not read. A source with
//! more than `CAP` entries is not fingerprinted (null), nor is one that cannot be read.

use crate::config::{Config, Opts, Program};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const CAP: usize = 20_000;

/// `[{"dst": guest path, "fp": hex or null}]`, one per mount and machine disk, in order.
pub fn fingerprints(o: &Opts) -> Value {
    let cfg = &o.cfg;
    // A machine's starting tree is copied into sandbox tmpfs, so host inodes are never seen.
    let machines = cfg.machines.iter().filter_map(|n| {
        n.disk
            .as_ref()
            .map(|w| json!({"dst": format!("machine.{} work", n.name), "fp": of(w, CAP, false)}))
    });
    let image = o
        .image
        .as_ref()
        .map(|img| json!({"dst": "/", "fp": img.digest, "extract_id": img.extract_id}));
    Value::Array(
        image
            .into_iter()
            .chain(
                cfg.mounts
                    .iter()
                    .map(|m| json!({"dst": m.dst, "fp": of(&m.src, CAP, !m.copy)})),
            )
            .chain(machines)
            .collect(),
    )
}

fn of(src: &Path, cap: usize, include_ino: bool) -> Option<String> {
    let mut h = Sha256::new();
    let mut n = 0usize;
    walk(src, Path::new(""), &mut h, &mut n, cap, include_ino)
        .then(|| h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Hash `root/rel` and, for a directory, its entries in name order. False when over `cap` or
/// unreadable.
fn walk(
    root: &Path,
    rel: &Path,
    h: &mut Sha256,
    n: &mut usize,
    cap: usize,
    include_ino: bool,
) -> bool {
    *n += 1;
    if *n > cap {
        return false;
    }
    let p = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let Ok(m) = std::fs::symlink_metadata(&p) else {
        return false;
    };
    h.update(rel.as_os_str().as_encoded_bytes());
    h.update([0]);
    if include_ino {
        h.update(m.ino().to_le_bytes());
    }
    h.update(m.mode().to_le_bytes());
    let ft = m.file_type();
    if ft.is_symlink() {
        if let Ok(t) = std::fs::read_link(&p) {
            h.update(t.as_os_str().as_encoded_bytes());
        }
    } else {
        if !ft.is_dir() {
            h.update(m.size().to_le_bytes());
        }
        // `:copy` mounts and machine disks copy names, file contents, and modes into tmpfs,
        // never host directory mtimes (which change on atomic rename of a byte-identical file).
        if include_ino || !ft.is_dir() {
            h.update(m.mtime().to_le_bytes());
            h.update(m.mtime_nsec().to_le_bytes());
        }
    }
    h.update([0xff]);
    if ft.is_dir() {
        let Ok(rd) = std::fs::read_dir(&p) else {
            return false;
        };
        let mut names = Vec::new();
        for entry in rd.flatten() {
            if *n + names.len() >= cap {
                return false;
            }
            names.push(entry.file_name());
        }
        names.sort();
        for name in names {
            if !walk(root, &rel.join(name), h, n, cap, include_ino) {
                return false;
            }
        }
    }
    true
}

/// The mounts (guest paths) whose fingerprint recorded in `run` differs from theirs now.
pub fn changed(run: &Value, o: &Opts) -> Vec<String> {
    let Some(was) = run["inputs"].as_array() else {
        return Vec::new();
    };
    let now = fingerprints(o);
    let now = now.as_array().map(Vec::as_slice).unwrap_or(&[]);
    was.iter()
        .zip(now)
        .filter_map(|(a, b)| {
            if a["dst"] != b["dst"] || !a["fp"].is_string() {
                return None;
            }
            let dst = a["dst"].as_str()?;
            if a["fp"] != b["fp"] {
                return Some(dst.to_string());
            }
            if dst == "/" && a["extract_id"].is_string() && a["extract_id"] != b["extract_id"] {
                return Some("/ (image was re-extracted)".to_string());
            }
            None
        })
        .collect()
}

fn recorded_programs(run: &Value) -> Vec<Program> {
    let mut progs: Vec<Program> = Vec::new();
    if let Ok(p) = serde_json::from_value::<Program>(run["program"].clone()) {
        progs.push(p);
    }
    if let Some(arr) = run.get("machine_programs") {
        if let Ok(ms) = serde_json::from_value::<Vec<Program>>(arr.clone()) {
            progs.extend(ms);
        }
    }
    progs
}

/// Non-copied programs recorded in `run` whose host inode changed since the run (e.g. rebuilt
/// or replaced with a byte-identical copy via `cp && mv`).
pub fn replaced_programs(run: &Value, cfg: &Config) -> Vec<String> {
    let under = |p: &str, d: &str| p == d || p.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
    let image_root = cfg
        .image
        .as_deref()
        .and_then(|p| crate::image::resolve(p).ok())
        .map(|i| i.rootfs);
    let mut out = Vec::new();
    for p in recorded_programs(run) {
        if p.copied {
            continue;
        }
        // Image-backed programs are keyed by the image digest in `inputs::changed` and verified
        // by SHA-256 in `replay::load`; re-extracting after a cache wipe gives new host inodes.
        if image_root.as_ref().is_some_and(|r| p.host.starts_with(r)) {
            continue;
        }
        if p.dir.is_none()
            && cfg
                .mounts
                .iter()
                .rev()
                .find(|m| under(&p.guest, &m.dst))
                .is_some_and(|m| m.copy)
        {
            continue;
        }
        let Some(was_ino) = p.host_ino else {
            continue;
        };
        if let Ok(md) = std::fs::metadata(&p.host) {
            let now_ino = md.ino();
            if now_ino != was_ino {
                out.push(format!(
                    "{} (host inode changed: {was_ino} -> {now_ino})",
                    p.host.display()
                ));
            }
        }
    }
    out
}

/// Map a guest path of a mapped ELF image to its host path when it is backed by a read-only
/// host bind-mount; returns `None` for files on sandbox tmpfs (`/work`, `/tmp`, `/guest`,
/// `:copy` mounts).
fn guest_image_to_host(guest_path: &str, cfg: &Config, progs: &[Program]) -> Option<PathBuf> {
    let under = |p: &str, d: &str| p == d || p.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
    // Check explicit `--mount` entries first so bind-mounts under `/tmp` or `/guest` are
    // resolved to their host source (while `:copy` mounts return `None`).
    if let Some(m) = cfg.mounts.iter().rev().find(|m| under(guest_path, &m.dst)) {
        if m.copy {
            return None;
        }
        let rest = guest_path
            .strip_prefix(&m.dst)
            .unwrap_or("")
            .trim_start_matches('/');
        return Some(if rest.is_empty() {
            m.src.clone()
        } else {
            m.src.join(rest)
        });
    }
    for p in progs {
        if p.copied {
            continue;
        }
        if let (Some(d), Some(gdir)) = (
            &p.dir,
            Path::new(&p.guest).parent().and_then(|g| g.to_str()),
        ) {
            if under(guest_path, gdir) {
                let rest = guest_path
                    .strip_prefix(gdir)
                    .unwrap_or("")
                    .trim_start_matches('/');
                return Some(if rest.is_empty() {
                    d.clone()
                } else {
                    d.join(rest)
                });
            }
        }
    }
    if under(guest_path, cfg.disk_path())
        || under(guest_path, "/tmp")
        || under(guest_path, "/guest")
        || under(guest_path, "/dev/shm")
    {
        return None;
    }
    if let Some(img_src) = &cfg.image {
        if let Ok(img) = crate::image::resolve(img_src) {
            return crate::image::resolve_in_rootfs(&img.rootfs, guest_path);
        }
        return None;
    }
    for sys_root in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
        if under(guest_path, sys_root) {
            return Some(PathBuf::from(guest_path));
        }
    }
    None
}

/// Host-backed ELF images (executables and shared libraries) recorded in `recorded["rewrite"]["images"]`
/// whose host inode or content changed (or that were removed) since the run.
pub fn replaced_images(
    run: &Value,
    recorded: &Value,
    replayed: Option<&Value>,
    cfg: &Config,
) -> Vec<String> {
    let Some(was_imgs) = recorded["rewrite"]["images"].as_array() else {
        return Vec::new();
    };
    let now_imgs = replayed.and_then(|r| r["rewrite"]["images"].as_array());
    let progs = recorded_programs(run);
    let image_root = cfg
        .image
        .as_deref()
        .and_then(|p| crate::image::resolve(p).ok())
        .map(|i| i.rootfs);
    let mut out = Vec::new();
    for img in was_imgs {
        let Some(path) = img["path"].as_str() else {
            continue;
        };
        let was_ino = img["ino"].as_u64();
        let was_sha = img["sha256"].as_str().filter(|s| !s.is_empty());
        let Some(host_path) = guest_image_to_host(path, cfg, &progs) else {
            continue;
        };
        let in_image = image_root
            .as_ref()
            .is_some_and(|r| host_path.starts_with(r));
        if let Some(now_img) =
            now_imgs.and_then(|arr| arr.iter().find(|x| x["path"].as_str() == Some(path)))
        {
            if let (Some(w), Some(n)) = (
                was_sha,
                now_img["sha256"].as_str().filter(|s| !s.is_empty()),
            ) {
                if n != w {
                    out.push(format!("{path} (host file content changed)"));
                    continue;
                }
            }
            if !in_image {
                if let (Some(w), Some(n)) = (was_ino, now_img["ino"].as_u64()) {
                    if n != w {
                        out.push(format!("{path} (host inode changed: {w} -> {n})"));
                    }
                }
            }
            continue;
        }
        match std::fs::metadata(&host_path) {
            Err(_) => {
                out.push(format!("{path} (host file removed or unreadable)"));
            }
            Ok(md) => {
                if !in_image {
                    if let Some(w) = was_ino {
                        let now_ino = md.ino();
                        if now_ino != w {
                            out.push(format!("{path} (host inode changed: {w} -> {now_ino})"));
                            continue;
                        }
                    }
                }
                if let Some(w) = was_sha {
                    if crate::config::sha256_file(&host_path).is_ok_and(|now| now != w) {
                        out.push(format!("{path} (host file content changed)"));
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("patina-inputs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_link_made_elsewhere_is_no_change_and_a_new_file_is() {
        let d = tmp("a");
        std::fs::write(d.join("m.py"), "print(1)\n").unwrap();
        let before = of(&d, CAP, true).unwrap();
        let other = tmp("a-other");
        std::fs::hard_link(d.join("m.py"), other.join("hl")).unwrap();
        assert_eq!(of(&d, CAP, true).unwrap(), before);
        std::fs::write(d.join("sibling"), "").unwrap();
        assert_ne!(of(&d, CAP, true).unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn byte_identical_replacement_changes_ro_bind_not_copy_fingerprint() {
        let d = tmp("replace");
        let f = d.join("lib.so");
        std::fs::write(&f, b"identical bytes").unwrap();
        let mtime = std::fs::metadata(&f).unwrap().modified().unwrap();
        let before_ro = of(&f, CAP, true).unwrap();
        let before_copy = of(&f, CAP, false).unwrap();
        let before_dir_ro = of(&d, CAP, true).unwrap();
        let before_dir_copy = of(&d, CAP, false).unwrap();
        let tmp_f = d.join("lib.so.tmp");
        std::fs::write(&tmp_f, b"identical bytes").unwrap();
        let file = std::fs::File::options().write(true).open(&tmp_f).unwrap();
        file.set_modified(mtime).unwrap();
        drop(file);
        std::fs::rename(&tmp_f, &f).unwrap();
        assert_ne!(of(&f, CAP, true).unwrap(), before_ro);
        assert_eq!(of(&f, CAP, false).unwrap(), before_copy);
        assert_ne!(of(&d, CAP, true).unwrap(), before_dir_ro);
        assert_eq!(of(&d, CAP, false).unwrap(), before_dir_copy);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn replaced_programs_detects_inode_change() {
        let d = tmp("prog-ino");
        let bin = d.join("prog");
        std::fs::write(&bin, b"elf").unwrap();
        let old_ino = std::fs::metadata(&bin).unwrap().ino();
        let run = json!({
            "program": {
                "host": bin,
                "guest": bin.display().to_string(),
                "copied": false,
                "dir": d,
                "sha256": "deadbeef",
                "host_ino": old_ino,
            }
        });
        let cfg = Config::default();
        assert!(replaced_programs(&run, &cfg).is_empty());
        let tmp_bin = d.join("prog.tmp");
        std::fs::write(&tmp_bin, b"elf").unwrap();
        std::fs::rename(&tmp_bin, &bin).unwrap();
        let new_ino = std::fs::metadata(&bin).unwrap().ino();
        assert_ne!(old_ino, new_ino);
        let rep = replaced_programs(&run, &cfg);
        assert_eq!(rep.len(), 1);
        assert!(rep[0].contains(&format!("{old_ino} -> {new_ino}")));
        let _ = std::fs::remove_dir_all(&d);
    }
}
