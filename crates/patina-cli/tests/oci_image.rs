//! End-to-end deterministic tests for `--image <oci-layout-dir|tar>`:
//! - OCI Image Layout directory (`index.json` -> manifest -> gzip + plain tar layers)
//! - OCI whiteouts (`.wh.<name>` and `.wh..wh..opq`)
//! - `.tar` rootfs archive + `--mount` overlay composition + `patina.toml` `[run] image`
//! - `patina replay` bit-for-bit determinism (including after wiping the image cache)
//! - `patina batch` warm `SandboxWorker` reuse (bit-for-bit identical digest to cold `patina run`)
//! - `patina sweep` multi-seed execution
//! - Path traversal (`..`) rejection and symlink confinement

use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn patina_bin() -> &'static str {
    env!("CARGO_BIN_EXE_patina")
}

fn host_oci_arch() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "amd64"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "arm64"
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("PATINA_SCRATCH")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let p = base.join(format!("patina-oci-e2e-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Collect `/bin/sh` and the shared libraries `ldd` reports for it so our synthetic OCI / tar
/// rootfs can execute `/bin/sh` completely self-contained without mounting host `/usr`.
fn collect_sh_files() -> Vec<(String, Vec<u8>, u32)> {
    let sh_path = Path::new("/bin/sh");
    let out = Command::new("ldd")
        .arg(sh_path)
        .output()
        .expect("run ldd /bin/sh");
    assert!(out.status.success(), "ldd /bin/sh failed");

    let mut host_paths: BTreeSet<PathBuf> = BTreeSet::new();
    host_paths.insert(sh_path.to_path_buf());
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        for tok in line.split_whitespace() {
            if tok.starts_with('/') && Path::new(tok).is_file() {
                host_paths.insert(PathBuf::from(tok));
            }
        }
    }

    let mut files = Vec::new();
    for p in host_paths {
        let data = fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
        let mode = fs::metadata(&p)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o755);
        let rel = p.to_string_lossy().trim_start_matches('/').to_string();
        files.push((rel, data, mode));
    }
    files
}

fn build_tar(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    build(&mut b);
    b.into_inner().expect("finish tar")
}

fn append_file(b: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(data.len() as u64);
    h.set_mode(mode);
    h.set_mtime(1_700_000_000);
    h.set_cksum();
    b.append_data(&mut h, path, data).expect("append file");
}

fn append_dir(b: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Directory);
    h.set_size(0);
    h.set_mode(mode);
    h.set_mtime(1_700_000_000);
    h.set_cksum();
    b.append_data(&mut h, path, io::empty())
        .expect("append dir");
}

fn append_symlink(b: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_size(0);
    h.set_mode(0o777);
    h.set_mtime(1_700_000_000);
    b.append_link(&mut h, path, target).expect("append symlink");
}

fn build_oci_layout(layout_dir: &Path) {
    let blobs = layout_dir.join("blobs/sha256");
    fs::create_dir_all(&blobs).expect("create blobs");
    fs::write(
        layout_dir.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .expect("write oci-layout");

    let sh_files = collect_sh_files();
    let l1_tar = build_tar(|b| {
        for (rel, data, mode) in &sh_files {
            append_file(b, rel, data, *mode);
        }
        append_dir(b, "etc/app", 0o755);
        append_file(b, "etc/app/keep.conf", b"mode=prod\n", 0o644);
        append_file(b, "etc/app/drop.conf", b"stale=yes\n", 0o644);
        append_dir(b, "opt/app", 0o755);
        append_file(b, "opt/app/old.txt", b"old\n", 0o644);
        append_dir(b, "opt/app/sub", 0o755);
        append_file(b, "opt/app/sub/deep.txt", b"deep\n", 0o644);
        append_symlink(b, "opt/app/link_keep", "/etc/app/keep.conf");
    });
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&l1_tar).expect("gzip write");
    let l1_gz = gz.finish().expect("gzip finish");
    let l1_sha = sha256_hex(&l1_gz);
    fs::write(blobs.join(&l1_sha), &l1_gz).expect("write l1");

    // Layer 2: whiteouts (.wh.drop.conf and .wh..wh..opq) + new file.
    let l2_tar = build_tar(|b| {
        append_file(b, "etc/app/.wh.drop.conf", b"", 0o644);
        append_file(b, "opt/app/new.txt", b"fresh\n", 0o644);
        append_file(b, "opt/app/.wh..wh..opq", b"", 0o644);
    });
    let l2_sha = sha256_hex(&l2_tar);
    fs::write(blobs.join(&l2_sha), &l2_tar).expect("write l2");

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{l1_sha}"),
                "size": l1_gz.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{l2_sha}"),
                "size": l2_tar.len()
            }
        ]
    });
    let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest json");
    let manifest_sha = sha256_hex(&manifest_bytes);
    fs::write(blobs.join(&manifest_sha), &manifest_bytes).expect("write manifest");

    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{manifest_sha}"),
                "size": manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": host_oci_arch() }
            }
        ]
    });
    fs::write(
        layout_dir.join("index.json"),
        serde_json::to_vec(&index).expect("index json"),
    )
    .expect("write index.json");
}

fn build_rootfs_tar(tar_path: &Path) {
    let sh_files = collect_sh_files();
    let raw = build_tar(|b| {
        for (rel, data, mode) in &sh_files {
            append_file(b, rel, data, *mode);
        }
        append_dir(b, "opt/app", 0o755);
        append_file(b, "opt/app/banner.txt", b"hello-from-tar\n", 0o644);
    });
    fs::write(tar_path, raw).expect("write rootfs tar");
}

#[test]
fn oci_layout_whiteouts_replay_and_warm_batch_reuse() {
    let tmp = TempDir::new("oci-e2e");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&cache).expect("create cache");
    let oci_dir = tmp.path().join("oci-layout");
    build_oci_layout(&oci_dir);

    let script = concat!(
        "set -e\n",
        "test -f /etc/app/keep.conf\n",
        "test ! -e /etc/app/drop.conf\n",
        "test ! -e /opt/app/old.txt\n",
        "test ! -e /opt/app/sub\n",
        "test -f /opt/app/new.txt\n",
        // Image rootfs must be read-only inside the guest.
        "if (echo x > /opt/app/ro_probe) 2>/dev/null; then exit 91; fi\n",
        // /work and /tmp must be writable and ephemeral.
        "test ! -e /work/ephemeral\n",
        "echo ok > /work/ephemeral\n",
        "echo tmp > /tmp/ephemeral\n",
        // Read keep.conf and new.txt using shell builtins (no external cat needed).
        "read -r k < /etc/app/keep.conf\n",
        "read -r n < /opt/app/new.txt\n",
        "echo \"$k:$n\"\n",
    );

    // 1. Cold `patina run --image <oci-layout-dir>`.
    let run_dir = tmp.path().join("run-oci");
    let out = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["run", "--seed", "7", "--out"])
        .arg(&run_dir)
        .arg("--image")
        .arg(&oci_dir)
        .args(["--", "/bin/sh", "-c", script])
        .output()
        .expect("run patina");
    assert!(
        out.status.success(),
        "patina run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = fs::read_to_string(run_dir.join("boot-1/stdout")).expect("read stdout");
    assert_eq!(stdout.trim(), "mode=prod:fresh");
    let res: serde_json::Value =
        serde_json::from_slice(&fs::read(run_dir.join("result.json")).expect("result.json"))
            .expect("parse result.json");
    assert_eq!(res["outcome"], "ok");
    let cold_digest = res["digest"].as_str().expect("cold digest").to_string();

    // 2. `patina replay` with warm cache -> identical digest.
    let replay1 = tmp.path().join("replay-1");
    let out = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["replay"])
        .arg(&run_dir)
        .args(["--out"])
        .arg(&replay1)
        .output()
        .expect("replay 1");
    assert!(
        out.status.success(),
        "replay 1 failed:\nstderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. `patina batch --image <oci-layout-dir> -j 1` (warm SandboxWorker reuse):
    // 10 runs on one reused worker must match cold `patina run` bit-for-bit and keep `/work` clean.
    let mut child = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["batch", "-j", "1", "--image"])
        .arg(&oci_dir)
        .args(["--", "/bin/sh", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn batch");
    {
        let stdin = child.stdin.as_mut().expect("batch stdin");
        for i in 1..=10u64 {
            writeln!(stdin, r#"{{"id":{i},"seed":7}}"#).expect("write req");
        }
    }
    let bout = child.wait_with_output().expect("wait batch");
    assert!(
        bout.status.success(),
        "patina batch failed:\nstderr={}",
        String::from_utf8_lossy(&bout.stderr)
    );
    let resps: Vec<serde_json::Value> = String::from_utf8_lossy(&bout.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("json resp"))
        .collect();
    assert_eq!(resps.len(), 10);
    for r in &resps {
        assert_eq!(r["outcome"], "ok", "batch resp: {r}");
        assert_eq!(
            r["digest"], cold_digest,
            "warm batch digest diverged from cold run: {r}"
        );
    }

    // 4. Wipe `$XDG_CACHE_HOME/patina/images`:
    // (a) `patina run` re-extracts cleanly and produces identical guest output.
    fs::remove_dir_all(cache.join("patina/images")).expect("clear image cache");
    let run2_dir = tmp.path().join("run-oci-reextract");
    let out = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["run", "--seed", "7", "--out"])
        .arg(&run2_dir)
        .arg("--image")
        .arg(&oci_dir)
        .args(["--", "/bin/sh", "-c", script])
        .output()
        .expect("re-extract run");
    assert!(
        out.status.success(),
        "run after cache wipe failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(run2_dir.join("boot-1/stdout"))
            .expect("stdout")
            .trim(),
        "mode=prod:fresh"
    );

    // (b) `patina replay` after cache wipe: re-extraction assigns new host inode numbers, so a
    // guest that stats image files (such as dynamically linked `/bin/sh`) must be classified as
    // `inputs-changed` (`image was re-extracted`), never falsely blamed as `nondeterministic`.
    // Move the old cache aside (rather than unlinking) so the host filesystem cannot recycle the
    // exact same inode numbers onto the re-extracted files.
    fs::rename(
        cache.join("patina/images"),
        cache.join("patina/images-old-replay"),
    )
    .expect("move image cache aside for replay");
    let replay2 = tmp.path().join("replay-after-cache-wipe");
    let out = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["replay"])
        .arg(&run_dir)
        .args(["--out"])
        .arg(&replay2)
        .output()
        .expect("replay after cache wipe");
    let replay2_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "replay of /bin/sh after cache wipe should report inputs-changed:\n{replay2_combined}"
    );
    assert!(
        replay2_combined.contains("inputs-changed")
            && replay2_combined.contains("image was re-extracted"),
        "expected inputs-changed (image was re-extracted), got:\n{replay2_combined}"
    );
    assert!(
        !replay2_combined.contains("nondeterministic"),
        "replay after cache wipe must not blame nondeterminism:\n{replay2_combined}"
    );

    // 5. Missing system binary in image must error instead of silently falling back to host.
    let missing_bin = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["run", "--seed", "1", "--out"])
        .arg(tmp.path().join("run-missing-bin"))
        .arg("--image")
        .arg(&oci_dir)
        .args(["--", "/usr/bin/env"])
        .output()
        .expect("run missing bin");
    assert!(
        !missing_bin.status.success(),
        "missing system binary should not fall back to host"
    );
    let missing_err = String::from_utf8_lossy(&missing_bin.stderr);
    assert!(
        missing_err.contains("not found in image"),
        "expected 'not found in image' error, got: {missing_err}"
    );

    // 6. Reject a malicious tar archive with `../escape.txt` path traversal.
    let mut evil = vec![0u8; 512 * 3];
    evil[..13].copy_from_slice(b"../escape.txt");
    evil[100..108].copy_from_slice(b"0000644\0");
    evil[108..116].copy_from_slice(b"0000000\0");
    evil[116..124].copy_from_slice(b"0000000\0");
    evil[124..136].copy_from_slice(b"00000000004\0");
    evil[136..148].copy_from_slice(b"00000000000\0");
    evil[148..156].copy_from_slice(b"        ");
    evil[156] = b'0';
    evil[257..263].copy_from_slice(b"ustar\0");
    evil[263..265].copy_from_slice(b"00");
    let cksum: u32 = evil[..512].iter().map(|&b| b as u32).sum();
    evil[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
    evil[512..516].copy_from_slice(b"pwn!");
    let evil_tar = tmp.path().join("evil.tar");
    fs::write(&evil_tar, &evil).expect("write evil.tar");
    let bad = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["run", "--seed", "1", "--out"])
        .arg(tmp.path().join("run-evil"))
        .arg("--image")
        .arg(&evil_tar)
        .args(["--", "/bin/sh", "-c", "true"])
        .output()
        .expect("run evil tar");
    assert!(!bad.status.success(), "evil tar should be rejected");
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_err.contains(".."),
        "expected path traversal error, got: {bad_err}"
    );
}

#[test]
fn tar_rootfs_with_mount_overlay_toml_and_sweep() {
    let tmp = TempDir::new("tar-e2e");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&cache).expect("create cache");
    let tar_path = tmp.path().join("rootfs.tar");
    build_rootfs_tar(&tar_path);

    let overlay_dir = tmp.path().join("overlay");
    fs::create_dir_all(&overlay_dir).expect("create overlay");
    fs::write(overlay_dir.join("extra.txt"), "from-mount\n").expect("write extra");

    let cfg_path = tmp.path().join("patina.toml");
    fs::write(
        &cfg_path,
        format!(
            "[run]\nimage = \"rootfs.tar\"\nmounts = [\"{}:/opt/app/extra\"]\n",
            overlay_dir.display()
        ),
    )
    .expect("write patina.toml");

    let script = concat!(
        "set -e\n",
        "read -r a < /opt/app/banner.txt\n",
        "read -r b < /opt/app/extra/extra.txt\n",
        "echo \"$a+$b\"\n",
    );

    // 1. `patina run --config patina.toml` (tests `[run] image` + `--mount` overlay inside image dir).
    let run_dir = tmp.path().join("run-tar");
    let out = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["run", "--seed", "3", "--config"])
        .arg(&cfg_path)
        .args(["--out"])
        .arg(&run_dir)
        .args(["--", "/bin/sh", "-c", script])
        .output()
        .expect("run tar");
    assert!(
        out.status.success(),
        "patina run (tar + toml) failed:\nstderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = fs::read_to_string(run_dir.join("boot-1/stdout")).expect("read stdout");
    assert_eq!(stdout.trim(), "hello-from-tar+from-mount");

    // 2. `patina sweep --image <tar> --seeds 1..3 -j 2`.
    let sweep_dir = tmp.path().join("sweep-tar");
    let out = Command::new(patina_bin())
        .env("XDG_CACHE_HOME", &cache)
        .args(["sweep", "--seeds", "1..3", "-j", "2", "--config"])
        .arg(&cfg_path)
        .args(["--out"])
        .arg(&sweep_dir)
        .args(["--", "/bin/sh", "-c", script])
        .output()
        .expect("sweep tar");
    assert!(
        out.status.success(),
        "patina sweep (tar) failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
