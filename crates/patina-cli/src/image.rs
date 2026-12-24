//! Local-only OCI image layout directory and rootfs tar archive extraction into a
//! content-addressed read-only cache under `$XDG_CACHE_HOME/patina/images/<digest>/rootfs`.
//!
//! Pure userspace extraction (no remote registry pull, no container daemon):
//! - OCI Image Layout directories (`index.json` -> manifest -> layers, multi-member gzip /
//!   multi-frame zstd / plain tar)
//! - Rootfs `.tar` archives (plain tar, `.tar.gz`/`.tgz`, `.tar.zst`/`.tzst`)
//! - Safe symlink-confined `openat`/`O_NOFOLLOW` traversal (zero path traversal or symlink escape)
//! - OCI whiteouts (`.wh.<name>` and `.wh..wh..opq`, independent of tar entry order)
//!
//! Notes:
//! - OCI image config metadata (`Env`, `Entrypoint`, `WorkingDir`, `User`) is ignored; Patina's
//!   CLI flags and `patina.toml` remain the source of truth.
//! - Setuid/setgid bits are stripped; device nodes and FIFOs are skipped with a warning (Patina
//!   mounts its own `/dev`).
//! - Cached rootfs trees under `$XDG_CACHE_HOME/patina/images/` are not automatically evicted;
//!   delete that directory to reclaim disk space. Because the cached tree is bind-mounted
//!   read-only, re-extracting after clearing the cache allocates new host inode numbers.

use crate::cli::Res;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const CACHE_MARKER: &str = "v1\n";
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_INDEX_DEPTH: usize = 4;

/// A resolved, extracted OCI / tar rootfs in Patina's content-addressed cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedImage {
    /// Content-addressed SHA-256 hex digest of the image layers or tar archive.
    pub digest: String,
    /// Absolute path to the extracted rootfs directory on the host.
    pub rootfs: PathBuf,
    /// Unique identifier for this cache extraction (changes whenever the cache is wiped and
    /// re-extracted, even if the host filesystem recycles inode numbers).
    pub extract_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciIndex {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciDescriptor {
    #[serde(default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

enum SourcePlan {
    OciLayers {
        digest: String,
        layers: Vec<(PathBuf, String)>,
    },
    TarArchive {
        digest: String,
        path: PathBuf,
    },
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
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        std::env::consts::ARCH
    }
}

fn images_cache_dir() -> PathBuf {
    crate::launch::cache_dir().join("images")
}

fn tmp_tag() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn parse_digest(digest: &str) -> Res<(&str, &str)> {
    let (alg, hex) = digest
        .split_once(':')
        .ok_or_else(|| format!("invalid OCI digest {digest:?}: expected ALG:HEX"))?;
    let expected_len = match alg {
        "sha256" => 64,
        "sha512" => 128,
        _ => {
            return Err(format!(
                "unsupported OCI digest algorithm {alg:?} in {digest:?}"
            ))
        }
    };
    if hex.len() != expected_len || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!("invalid OCI digest {digest:?}"));
    }
    Ok((alg, hex))
}

fn verify_blob_digest(path: &Path, digest: &str) -> Res<()> {
    let (alg, expected_hex) = parse_digest(digest)?;
    let actual = match alg {
        "sha256" => crate::config::sha256_file(path)?,
        "sha512" => {
            let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mut h = Sha512::new();
            let mut buf = [0u8; 64 << 10];
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            h.finalize().iter().map(|b| format!("{b:02x}")).collect()
        }
        _ => unreachable!(),
    };
    if actual != expected_hex {
        return Err(format!(
            "OCI blob {} digest mismatch: expected {alg}:{expected_hex}, got {alg}:{actual}",
            path.display()
        ));
    }
    Ok(())
}

fn blob_path(layout_dir: &Path, digest: &str) -> Res<PathBuf> {
    let (alg, hex) = parse_digest(digest)?;
    let p = layout_dir.join("blobs").join(alg).join(hex);
    if !p.is_file() {
        return Err(format!("OCI blob {digest} missing at {}", p.display()));
    }
    Ok(p)
}

fn is_index_media_type(mt: &str) -> bool {
    mt == "application/vnd.oci.image.index.v1+json"
        || mt == "application/vnd.docker.distribution.manifest.list.v2+json"
}

fn select_descriptor<'a>(
    manifests: &'a [OciDescriptor],
    where_from: &str,
) -> Res<&'a OciDescriptor> {
    if manifests.is_empty() {
        return Err(format!("{where_from}: no manifests in OCI index"));
    }
    let arch = host_oci_arch();
    let is_attestation = |d: &OciDescriptor| {
        d.annotations
            .get("vnd.docker.reference.type")
            .is_some_and(|v| v == "attestation-manifest")
    };
    // 1. Exact linux/<host_arch> match (non-attestation).
    if let Some(d) = manifests.iter().find(|d| {
        !is_attestation(d)
            && d.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == arch)
    }) {
        return Ok(d);
    }
    // 2. Single manifest with no platform mismatch.
    if manifests.len() == 1 {
        let d = &manifests[0];
        if let Some(p) = &d.platform {
            if !p.os.is_empty() && p.os != "linux" {
                return Err(format!(
                    "{where_from}: image platform is {}/{}, expected linux/{arch}",
                    p.os, p.architecture
                ));
            }
            if !p.architecture.is_empty() && p.architecture != "unknown" && p.architecture != arch {
                return Err(format!(
                    "{where_from}: image platform is {}/{}, expected linux/{arch}",
                    p.os, p.architecture
                ));
            }
        }
        return Ok(d);
    }
    // 3. Descriptor without platform (e.g. generic local layout).
    if let Some(d) = manifests
        .iter()
        .find(|d| !is_attestation(d) && d.platform.is_none())
    {
        return Ok(d);
    }
    let avail: Vec<String> = manifests
        .iter()
        .filter_map(|d| {
            d.platform
                .as_ref()
                .map(|p| format!("{}/{}", p.os, p.architecture))
        })
        .collect();
    Err(format!(
        "{where_from}: no manifest for linux/{arch} (available: {})",
        if avail.is_empty() {
            "none".to_string()
        } else {
            avail.join(", ")
        }
    ))
}

fn plan_oci_layout(layout_dir: &Path) -> Res<SourcePlan> {
    let index_path = layout_dir.join("index.json");
    if !index_path.is_file() {
        return Err(format!(
            "--image {}: not an OCI image layout directory (missing index.json)",
            layout_dir.display()
        ));
    }
    let index_bytes =
        fs::read(&index_path).map_err(|e| format!("{}: {e}", index_path.display()))?;
    let mut index: OciIndex = serde_json::from_slice(&index_bytes)
        .map_err(|e| format!("{}: invalid JSON: {e}", index_path.display()))?;

    let mut depth = 0usize;
    let manifest_desc = loop {
        if depth > MAX_INDEX_DEPTH {
            return Err(format!(
                "--image {}: nested OCI index exceeds depth limit",
                layout_dir.display()
            ));
        }
        let desc = select_descriptor(&index.manifests, &index_path.display().to_string())?;
        let path = blob_path(layout_dir, &desc.digest)?;
        verify_blob_digest(&path, &desc.digest)?;
        if is_index_media_type(&desc.media_type) {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            index = serde_json::from_slice(&bytes)
                .map_err(|e| format!("{}: invalid nested OCI index: {e}", path.display()))?;
            depth += 1;
            continue;
        }
        break (path, desc.digest.clone());
    };

    let manifest_bytes =
        fs::read(&manifest_desc.0).map_err(|e| format!("{}: {e}", manifest_desc.0.display()))?;
    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        format!(
            "{}: invalid OCI manifest JSON: {e}",
            manifest_desc.0.display()
        )
    })?;

    let mut key_hasher = Sha256::new();
    key_hasher.update(b"patina-oci-rootfs-v1\0");
    let mut layers = Vec::with_capacity(manifest.layers.len());
    for layer in &manifest.layers {
        let lp = blob_path(layout_dir, &layer.digest)?;
        verify_blob_digest(&lp, &layer.digest)?;
        key_hasher.update(layer.digest.as_bytes());
        key_hasher.update(b"\n");
        layers.push((lp, layer.media_type.clone()));
    }
    let digest: String = key_hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(SourcePlan::OciLayers { digest, layers })
}

fn plan_source(source: &Path) -> Res<SourcePlan> {
    let md = fs::metadata(source).map_err(|e| format!("--image {}: {e}", source.display()))?;
    if md.is_dir() {
        plan_oci_layout(source)
    } else if md.is_file() {
        let file_sha = crate::config::sha256_file(source)?;
        let mut h = Sha256::new();
        h.update(b"patina-tar-rootfs-v1\0");
        h.update(file_sha.as_bytes());
        let digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok(SourcePlan::TarArchive {
            digest,
            path: source.to_path_buf(),
        })
    } else {
        Err(format!(
            "--image {}: expected an OCI layout directory or rootfs tar archive",
            source.display()
        ))
    }
}

fn read_cache_extract_id(ok_path: &Path) -> Option<String> {
    let s = fs::read_to_string(ok_path).ok()?;
    let rest = s.strip_prefix(CACHE_MARKER)?;
    let id = rest.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn new_extract_id() -> String {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{ns}-{}", tmp_tag())
}

/// Resolve and extract (or hit cache for) a local OCI layout directory or rootfs tar archive.
pub fn resolve(source: &Path) -> Res<ResolvedImage> {
    let plan = plan_source(source)?;
    let digest = match &plan {
        SourcePlan::OciLayers { digest, .. } | SourcePlan::TarArchive { digest, .. } => {
            digest.clone()
        }
    };

    let base = images_cache_dir();
    let entry_dir = base.join(&digest);
    let rootfs = entry_dir.join("rootfs");
    let ok_path = entry_dir.join(".ok");

    // Fast path: already extracted and verified.
    if rootfs.is_dir() {
        if let Some(extract_id) = read_cache_extract_id(&ok_path) {
            return Ok(ResolvedImage {
                digest,
                rootfs,
                extract_id,
            });
        }
    }

    fs::create_dir_all(&base).map_err(|e| format!("create {}: {e}", base.display()))?;
    let lock_path = base.join(format!("{digest}.lock"));
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("lock {}: {e}", lock_path.display()))?;
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(format!(
            "flock {}: {}",
            lock_path.display(),
            io::Error::last_os_error()
        ));
    }

    // Re-check after acquiring lock in case a sibling process finished extraction.
    if rootfs.is_dir() {
        if let Some(extract_id) = read_cache_extract_id(&ok_path) {
            return Ok(ResolvedImage {
                digest,
                rootfs,
                extract_id,
            });
        }
    }

    let staging = base.join(format!(".tmp-{digest}-{}", tmp_tag()));
    let staging_rootfs = staging.join("rootfs");
    fs::create_dir_all(&staging_rootfs)
        .map_err(|e| format!("create {}: {e}", staging_rootfs.display()))?;

    let extract_id = new_extract_id();
    let extract_res = (|| -> Res<()> {
        let root_fd = open_dir_nofollow(&staging_rootfs)?;
        let mut dir_meta: BTreeMap<Vec<OsString>, (u32, Option<i64>)> = BTreeMap::new();
        match &plan {
            SourcePlan::OciLayers { layers, .. } => {
                for (layer_path, media_type) in layers {
                    extract_tar_file(
                        root_fd.as_raw_fd(),
                        layer_path,
                        Some(media_type.as_str()),
                        &mut dir_meta,
                    )?;
                }
            }
            SourcePlan::TarArchive { path, .. } => {
                extract_tar_file(root_fd.as_raw_fd(), path, None, &mut dir_meta)?;
            }
        }
        apply_dir_meta(root_fd.as_raw_fd(), &dir_meta)?;
        drop(root_fd);

        fs::write(staging.join(".ok"), format!("{CACHE_MARKER}{extract_id}\n"))
            .map_err(|e| format!("write {}: {e}", staging.join(".ok").display()))?;
        if entry_dir.exists() {
            remove_tree_safe(&entry_dir)?;
        }
        fs::rename(&staging, &entry_dir)
            .map_err(|e| format!("publish {}: {e}", entry_dir.display()))?;
        Ok(())
    })();

    if let Err(err) = extract_res {
        let _ = remove_tree_safe(&staging);
        return Err(err);
    }

    Ok(ResolvedImage {
        digest,
        rootfs,
        extract_id,
    })
}

// ---------------------------------------------------------------------------
// Symlink-safe rootfs path resolution (used both by extractor and config.rs)
// ---------------------------------------------------------------------------

/// Resolve a guest absolute path strictly inside `rootfs` (following symlinks inside `rootfs`,
/// clamping `..` at `rootfs`, never escaping to the host). Returns `Some(host_path)` if the
/// target exists inside `rootfs`.
pub fn resolve_in_rootfs(rootfs: &Path, guest_path: &str) -> Option<PathBuf> {
    let mut queue: Vec<OsString> = guest_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(OsString::from)
        .collect();
    queue.reverse();

    let mut resolved: Vec<OsString> = Vec::new();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop() {
        if comp == "." || comp.is_empty() {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        let mut candidate = rootfs.to_path_buf();
        for c in &resolved {
            candidate.push(c);
        }
        candidate.push(&comp);
        let md = fs::symlink_metadata(&candidate).ok()?;
        if md.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return None;
            }
            let target = fs::read_link(&candidate).ok()?;
            if target.is_absolute() {
                resolved.clear();
            }
            let mut t_comps: Vec<OsString> = target
                .as_os_str()
                .as_bytes()
                .split(|&b| b == b'/')
                .filter(|s| !s.is_empty())
                .map(|s| OsStr::from_bytes(s).to_os_string())
                .collect();
            t_comps.reverse();
            queue.extend(t_comps);
        } else {
            resolved.push(comp);
        }
    }

    let mut out = rootfs.to_path_buf();
    for c in &resolved {
        out.push(c);
    }
    fs::symlink_metadata(&out).ok()?;
    Some(out)
}

// ---------------------------------------------------------------------------
// Safe openat / O_NOFOLLOW tar layer extractor
// ---------------------------------------------------------------------------

fn cstr(os: &OsStr) -> Res<CString> {
    CString::new(os.as_bytes()).map_err(|_| format!("invalid NUL byte in path {:?}", os))
}

fn open_dir_nofollow(path: &Path) -> Res<OwnedFd> {
    let cs = cstr(path.as_os_str())?;
    let fd = unsafe {
        libc::open(
            cs.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open {}: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn dup_fd(fd: RawFd) -> Res<OwnedFd> {
    let d = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if d < 0 {
        return Err(format!("dup fd: {}", io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(d) })
}

fn fstatat_nofollow(dirfd: RawFd, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if r == 0 {
        Ok(Some(st))
    } else {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(e)
        }
    }
}

fn readlinkat_os(dirfd: RawFd, name: &CStr) -> Res<OsString> {
    let mut buf = vec![0u8; 4096];
    loop {
        let n =
            unsafe { libc::readlinkat(dirfd, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(format!(
                "readlinkat {:?}: {}",
                name,
                io::Error::last_os_error()
            ));
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(OsStr::from_bytes(&buf).to_os_string());
        }
        if buf.len() >= 65536 {
            return Err(format!("symlink target too long for {:?}", name));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

fn list_dir_names(dirfd: RawFd) -> Res<Vec<OsString>> {
    let duped = dup_fd(dirfd)?;
    let dirp = unsafe { libc::fdopendir(duped.as_raw_fd()) };
    if dirp.is_null() {
        return Err(format!("fdopendir: {}", io::Error::last_os_error()));
    }
    // `dirp` now owns `duped`.
    std::mem::forget(duped);
    unsafe { libc::rewinddir(dirp) };

    let mut names = Vec::new();
    loop {
        // Clear errno before readdir.
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err = unsafe { *libc::__errno_location() };
            unsafe { libc::closedir(dirp) };
            if err != 0 {
                return Err(format!("readdir: {}", io::Error::from_raw_os_error(err)));
            }
            break;
        }
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    Ok(names)
}

/// Recursively remove `(dirfd, name)` without ever following symlinks.
fn remove_entry_nofollow(dirfd: RawFd, name: &CStr) -> Res<()> {
    let Some(st) = fstatat_nofollow(dirfd, name).map_err(|e| format!("fstatat {:?}: {e}", name))?
    else {
        return Ok(());
    };
    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
        let mut child_fd = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if child_fd < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
            unsafe { libc::fchmodat(dirfd, name.as_ptr(), 0o700, 0) };
            child_fd = unsafe {
                libc::openat(
                    dirfd,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
        }
        if child_fd < 0 {
            return Err(format!(
                "openat dir {:?}: {}",
                name,
                io::Error::last_os_error()
            ));
        }
        let child = unsafe { OwnedFd::from_raw_fd(child_fd) };
        if (st.st_mode & 0o700) != 0o700 {
            unsafe { libc::fchmod(child.as_raw_fd(), (st.st_mode & 0o777) | 0o700) };
        }
        for entry in list_dir_names(child.as_raw_fd())? {
            let cs = cstr(&entry)?;
            remove_entry_nofollow(child.as_raw_fd(), &cs)?;
        }
        drop(child);
        if unsafe { libc::unlinkat(dirfd, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(format!(
                "unlinkat dir {:?}: {}",
                name,
                io::Error::last_os_error()
            ));
        }
    } else if unsafe { libc::unlinkat(dirfd, name.as_ptr(), 0) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(format!("unlinkat {:?}: {e}", name));
        }
    }
    Ok(())
}

fn remove_tree_safe(path: &Path) -> Res<()> {
    let Some(parent) = path.parent() else {
        return Err(format!("cannot remove root path {}", path.display()));
    };
    let Some(name) = path.file_name() else {
        return Err(format!("cannot remove path {}", path.display()));
    };
    let pfd = open_dir_nofollow(parent)?;
    let cs = cstr(name)?;
    remove_entry_nofollow(pfd.as_raw_fd(), &cs)
}

/// Recursively remove entries under `(dirfd, resolved_dir)` that were NOT created in the current
/// layer. For directories that WERE created/touched in the current layer, recurse so lower-layer
/// files inside them are still removed when `.wh..wh..opq` appears after nested entries.
fn prune_opaque_dir(
    dirfd: RawFd,
    resolved_dir: &[OsString],
    created_in_layer: &HashSet<Vec<OsString>>,
) -> Res<()> {
    for existing in list_dir_names(dirfd)? {
        let mut full = resolved_dir.to_vec();
        full.push(existing.clone());
        let cs = cstr(&existing)?;
        if !created_in_layer.contains(&full) {
            remove_entry_nofollow(dirfd, &cs)?;
        } else if let Some(st) =
            fstatat_nofollow(dirfd, &cs).map_err(|e| format!("fstatat {:?}: {e}", existing))?
        {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                let child_fd = unsafe {
                    libc::openat(
                        dirfd,
                        cs.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if child_fd < 0 {
                    return Err(format!(
                        "openat dir {:?}: {}",
                        existing,
                        io::Error::last_os_error()
                    ));
                }
                let child = unsafe { OwnedFd::from_raw_fd(child_fd) };
                prune_opaque_dir(child.as_raw_fd(), &full, created_in_layer)?;
            }
        }
    }
    Ok(())
}

/// Resolve a directory path `comps` strictly inside `root_fd`, following symlinks clamped to
/// `root_fd`. When `create` is true, missing directories are created (0o755) and non-dir
/// components are replaced with directories, recording implicit directories in `dir_meta` with
/// a deterministic mtime (epoch 0) unless an explicit tar entry overrides them. Returns
/// `Ok(None)` when `create` is false and a component does not exist.
type DirMeta = BTreeMap<Vec<OsString>, (u32, Option<i64>)>;

fn resolve_dir_in_root(
    root_fd: RawFd,
    comps: &[OsString],
    create: bool,
    mut dir_meta: Option<&mut DirMeta>,
) -> Res<Option<(OwnedFd, Vec<OsString>)>> {
    let mut queue: Vec<OsString> = comps.iter().rev().cloned().collect();
    let mut cur_fd = dup_fd(root_fd)?;
    let mut resolved: Vec<OsString> = Vec::new();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop() {
        if comp == "." || comp.is_empty() {
            continue;
        }
        if comp == ".." {
            if !resolved.is_empty() {
                resolved.pop();
            }
            // Re-walk from root_fd to the parent.
            cur_fd = reopen_resolved(root_fd, &resolved)?;
            continue;
        }
        let cs = cstr(&comp)?;
        let st = fstatat_nofollow(cur_fd.as_raw_fd(), &cs)
            .map_err(|e| format!("fstatat {:?}: {e}", comp))?;
        match st {
            Some(s) if (s.st_mode & libc::S_IFMT) == libc::S_IFLNK => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err("symlink loop while resolving path in image rootfs".into());
                }
                let target = readlinkat_os(cur_fd.as_raw_fd(), &cs)?;
                let bytes = target.as_bytes();
                if bytes.starts_with(b"/") {
                    resolved.clear();
                    cur_fd = dup_fd(root_fd)?;
                }
                let mut t_comps: Vec<OsString> = bytes
                    .split(|&b| b == b'/')
                    .filter(|s| !s.is_empty())
                    .map(|s| OsStr::from_bytes(s).to_os_string())
                    .collect();
                t_comps.reverse();
                queue.extend(t_comps);
            }
            Some(s) if (s.st_mode & libc::S_IFMT) == libc::S_IFDIR => {
                let next = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        cs.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next < 0 {
                    return Err(format!(
                        "openat dir {:?}: {}",
                        comp,
                        io::Error::last_os_error()
                    ));
                }
                cur_fd = unsafe { OwnedFd::from_raw_fd(next) };
                resolved.push(comp);
            }
            Some(_) => {
                if !create {
                    return Ok(None);
                }
                // Replace lower-layer non-directory with directory.
                remove_entry_nofollow(cur_fd.as_raw_fd(), &cs)?;
                if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cs.as_ptr(), 0o755) } != 0 {
                    return Err(format!(
                        "mkdirat {:?}: {}",
                        comp,
                        io::Error::last_os_error()
                    ));
                }
                let next = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        cs.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next < 0 {
                    return Err(format!(
                        "openat dir {:?}: {}",
                        comp,
                        io::Error::last_os_error()
                    ));
                }
                cur_fd = unsafe { OwnedFd::from_raw_fd(next) };
                resolved.push(comp);
                if let Some(dm) = dir_meta.as_deref_mut() {
                    dm.entry(resolved.clone()).or_insert((0o755, Some(0)));
                }
            }
            None => {
                if !create {
                    return Ok(None);
                }
                if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cs.as_ptr(), 0o755) } != 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(format!("mkdirat {:?}: {e}", comp));
                    }
                }
                let next = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        cs.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next < 0 {
                    return Err(format!(
                        "openat dir {:?}: {}",
                        comp,
                        io::Error::last_os_error()
                    ));
                }
                cur_fd = unsafe { OwnedFd::from_raw_fd(next) };
                resolved.push(comp);
                if let Some(dm) = dir_meta.as_deref_mut() {
                    dm.entry(resolved.clone()).or_insert((0o755, Some(0)));
                }
            }
        }
    }

    Ok(Some((cur_fd, resolved)))
}

fn reopen_resolved(root_fd: RawFd, resolved: &[OsString]) -> Res<OwnedFd> {
    let mut cur = dup_fd(root_fd)?;
    for comp in resolved {
        let cs = cstr(comp)?;
        let next = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                cs.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            return Err(format!("reopen {:?}: {}", comp, io::Error::last_os_error()));
        }
        cur = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(cur)
}

/// Sanitize a tar entry path into clean normal components. Rejects `..` and NUL bytes.
fn sanitize_tar_path(path: &Path) -> Res<Vec<OsString>> {
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "tar entry {:?} contains '..' (path traversal rejected)",
                    path
                ));
            }
            Component::Prefix(_) => {
                return Err(format!("tar entry {:?} has unsupported prefix", path));
            }
            Component::Normal(n) => {
                if n.as_bytes().contains(&0) || n.as_bytes().contains(&b'/') {
                    return Err(format!("tar entry {:?} has invalid component", path));
                }
                out.push(n.to_os_string());
            }
        }
    }
    Ok(out)
}

fn timespecs(mtime: Option<i64>) -> [libc::timespec; 2] {
    let sec = mtime.unwrap_or(0);
    let ts = libc::timespec {
        tv_sec: sec as libc::time_t,
        tv_nsec: 0,
    };
    [ts, ts]
}

/// Small buffered reader supporting multi-byte lookahead (`peek_4`) and exact skipping,
/// used by both `MultiGzReader` (member boundary + GNU zero-padding) and `MultiZstdReader`
/// (concatenated frames + RFC 8878 skippable frames).
struct PeekReader<R: Read> {
    inner: R,
    buf: [u8; 8192],
    pos: usize,
    len: usize,
}

impl<R: Read> PeekReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: [0u8; 8192],
            pos: 0,
            len: 0,
        }
    }

    fn peek_4(&mut self) -> io::Result<&[u8]> {
        if self.len - self.pos < 4 {
            let rem = self.len - self.pos;
            if rem > 0 && self.pos > 0 {
                self.buf.copy_within(self.pos..self.len, 0);
            }
            self.pos = 0;
            self.len = rem;
            while self.len < 4 {
                let n = self.inner.read(&mut self.buf[self.len..])?;
                if n == 0 {
                    break;
                }
                self.len += n;
            }
        }
        let avail = (self.len - self.pos).min(4);
        Ok(&self.buf[self.pos..self.pos + avail])
    }

    fn skip_exact(&mut self, mut n: u64) -> io::Result<()> {
        let buffered = (self.len - self.pos) as u64;
        if buffered >= n {
            self.pos += n as usize;
            return Ok(());
        }
        self.pos = 0;
        self.len = 0;
        n -= buffered;
        let copied = io::copy(&mut self.inner.by_ref().take(n), &mut io::sink())?;
        if copied != n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated skippable zstd frame",
            ));
        }
        Ok(())
    }

    fn is_all_zero_to_eof(&mut self) -> io::Result<bool> {
        if self.buf[self.pos..self.len].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        self.pos = 0;
        self.len = 0;
        loop {
            let n = self.inner.read(&mut self.buf)?;
            if n == 0 {
                return Ok(true);
            }
            if self.buf[..n].iter().any(|&b| b != 0) {
                return Ok(false);
            }
        }
    }
}

impl<R: Read> Read for PeekReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let avail = self.len - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            return Ok(take);
        }
        self.pos = 0;
        self.len = 0;
        if out.len() >= self.buf.len() {
            return self.inner.read(out);
        }
        let n = self.inner.read(&mut self.buf)?;
        let take = n.min(out.len());
        out[..take].copy_from_slice(&self.buf[..take]);
        self.pos = take;
        self.len = n;
        Ok(take)
    }
}

impl<R: Read> BufRead for PeekReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.len {
            self.pos = 0;
            self.len = self.inner.read(&mut self.buf)?;
        }
        Ok(&self.buf[self.pos..self.len])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.len);
    }
}

fn is_zstd_skippable_magic(b: &[u8]) -> bool {
    b.len() == 4 && (b[0] & 0xf0) == 0x50 && b[1] == 0x2a && b[2] == 0x4d && b[3] == 0x18
}

/// Skip any RFC 8878 §3.1.2 skippable frames (`0x184D2A50..=0x184D2A5F`).
/// Returns `Ok(true)` if non-skippable bytes remain, `Ok(false)` on clean EOF.
fn skip_zstd_skippable_frames<R: Read>(peek: &mut PeekReader<R>) -> io::Result<bool> {
    loop {
        let head = peek.peek_4()?;
        if head.is_empty() {
            return Ok(false);
        }
        if is_zstd_skippable_magic(head) {
            let mut hdr = [0u8; 8];
            peek.read_exact(&mut hdr)?;
            let frame_size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
            peek.skip_exact(frame_size)?;
            continue;
        }
        return Ok(true);
    }
}

/// Multi-member gzip reader supporting concatenated gzip streams and GNU-style trailing
/// zero padding, while rejecting non-zero trailing garbage. Uses `flate2::bufread::GzDecoder`
/// directly on `PeekReader` so bytes belonging to the next member are never dropped.
struct MultiGzReader<R: Read> {
    dec: Option<flate2::bufread::GzDecoder<PeekReader<R>>>,
}

impl<R: Read> MultiGzReader<R> {
    fn new(inner: R) -> Self {
        Self {
            dec: Some(flate2::bufread::GzDecoder::new(PeekReader::new(inner))),
        }
    }
}

impl<R: Read> Read for MultiGzReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(dec) = self.dec.as_mut() else {
                return Ok(0);
            };
            let n = dec.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let mut peek = self.dec.take().unwrap().into_inner();
            let head = peek.peek_4()?;
            if head.is_empty() {
                return Ok(0);
            }
            if head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b {
                self.dec = Some(flate2::bufread::GzDecoder::new(peek));
                continue;
            }
            if peek.is_all_zero_to_eof()? {
                return Ok(0);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing non-gzip bytes after gzip stream",
            ));
        }
    }
}

/// Multi-frame zstd reader: `ruzstd::decoding::StreamingDecoder` decodes one frame per instance,
/// whereas `zstd:chunked` OCI layers concatenate multiple zstd frames and skippable metadata frames.
struct MultiZstdReader<R: Read> {
    dec: Option<ruzstd::decoding::StreamingDecoder<PeekReader<R>, ruzstd::decoding::FrameDecoder>>,
}

impl<R: Read> MultiZstdReader<R> {
    fn new(inner: R) -> io::Result<Self> {
        let mut peek = PeekReader::new(inner);
        if !skip_zstd_skippable_frames(&mut peek)? {
            return Ok(Self { dec: None });
        }
        let dec = ruzstd::decoding::StreamingDecoder::new(peek)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("zstd decode: {e}")))?;
        Ok(Self { dec: Some(dec) })
    }
}

impl<R: Read> Read for MultiZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(dec) = self.dec.as_mut() else {
                return Ok(0);
            };
            let n = dec.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            // Frame ended: skip any skippable frames and decode the next data frame if present.
            let mut peek = self.dec.take().unwrap().into_inner();
            if !skip_zstd_skippable_frames(&mut peek)? {
                return Ok(0);
            }
            let next = ruzstd::decoding::StreamingDecoder::new(peek).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("zstd next frame: {e}"))
            })?;
            self.dec = Some(next);
        }
    }
}

fn drain_to_eof<R: Read>(mut reader: R, path: &Path) -> Res<()> {
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("{}: trailing stream error: {e}", path.display()))?;
        if n == 0 {
            return Ok(());
        }
    }
}

fn extract_tar_file(
    root_fd: RawFd,
    path: &Path,
    media_type: Option<&str>,
    dir_meta: &mut BTreeMap<Vec<OsString>, (u32, Option<i64>)>,
) -> Res<()> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut magic = [0u8; 4];
    let n = f
        .read(&mut magic)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("{}: {e}", path.display()))?;

    let is_gzip = media_type.is_some_and(|m| m.ends_with("+gzip") || m.ends_with(".gzip"))
        || (n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b);
    let is_zstd = media_type.is_some_and(|m| m.ends_with("+zstd") || m.ends_with(".zstd"))
        || (n >= 4 && (magic == [0x28, 0xb5, 0x2f, 0xfd] || is_zstd_skippable_magic(&magic)));

    if is_gzip {
        let mut dec = MultiGzReader::new(f);
        extract_tar_stream(root_fd, &mut dec, path, dir_meta)?;
        drain_to_eof(&mut dec, path)
    } else if is_zstd {
        let mut dec = MultiZstdReader::new(f).map_err(|e| format!("{}: {e}", path.display()))?;
        extract_tar_stream(root_fd, &mut dec, path, dir_meta)?;
        drain_to_eof(&mut dec, path)
    } else {
        extract_tar_stream(root_fd, io::BufReader::new(f), path, dir_meta)
    }
}

fn extract_tar_stream<R: Read>(
    root_fd: RawFd,
    reader: R,
    source_path: &Path,
    dir_meta: &mut BTreeMap<Vec<OsString>, (u32, Option<i64>)>,
) -> Res<()> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| format!("{}: read tar: {e}", source_path.display()))?;

    // Track entries created in this layer so `.wh..wh..opq` (which can appear before or after
    // sibling entries in the same tar) only removes entries from lower layers.
    let mut created_in_layer: HashSet<Vec<OsString>> = HashSet::new();
    let mut skipped_specials = 0usize;

    for entry in entries {
        let mut entry = entry.map_err(|e| format!("{}: tar entry: {e}", source_path.display()))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("{}: tar entry path: {e}", source_path.display()))?
            .into_owned();
        // Reject POSIX/PAX sparse entries (`GNU.sparse.*`): the `tar` crate does not decode PAX
        // sparse maps, which would otherwise mis-extract `/GNUSparseFile.<pid>/<name>`.
        if let Some(exts) = entry.pax_extensions().map_err(|e| {
            format!(
                "{}: pax extensions {:?}: {e}",
                source_path.display(),
                raw_path
            )
        })? {
            for ext in exts {
                let ext = ext.map_err(|e| {
                    format!(
                        "{}: pax extension {:?}: {e}",
                        source_path.display(),
                        raw_path
                    )
                })?;
                if ext.key_bytes().starts_with(b"GNU.sparse.") {
                    return Err(format!(
                        "{}: unsupported POSIX/PAX sparse tar entry {:?} (GNU.sparse.* PAX extensions are not supported)",
                        source_path.display(),
                        raw_path
                    ));
                }
            }
        }
        let comps = sanitize_tar_path(&raw_path)?;
        let header = entry.header().clone();
        let entry_type = header.entry_type();
        let mode = header.mode().unwrap_or(0o644) & 0o0777;
        let mtime = header.mtime().ok().map(|m| m as i64);

        if comps.is_empty() {
            // Root directory entry `.` or `/`.
            if entry_type.is_dir() {
                dir_meta.insert(Vec::new(), (mode, mtime));
            }
            continue;
        }

        let (parent_comps, leaf) = (&comps[..comps.len() - 1], &comps[comps.len() - 1]);
        let leaf_bytes = leaf.as_bytes();

        // OCI opaque whiteout: `.wh..wh..opq` removes all lower-layer entries in `parent_comps`
        // (recursing into directories touched earlier in the same layer).
        if leaf_bytes == b".wh..wh..opq" {
            let Some((pfd, resolved_parent)) =
                resolve_dir_in_root(root_fd, parent_comps, true, Some(dir_meta))?
            else {
                continue;
            };
            prune_opaque_dir(pfd.as_raw_fd(), &resolved_parent, &created_in_layer)?;
            continue;
        }

        // OCI explicit whiteout: `.wh.<name>` removes `<name>` in `parent_comps`.
        if let Some(target_bytes) = leaf_bytes.strip_prefix(b".wh.") {
            if target_bytes.is_empty()
                || target_bytes == b"."
                || target_bytes == b".."
                || target_bytes.contains(&b'/')
                || target_bytes.contains(&0)
            {
                return Err(format!(
                    "{}: invalid OCI whiteout {:?}",
                    source_path.display(),
                    raw_path
                ));
            }
            if let Some((pfd, resolved_parent)) =
                resolve_dir_in_root(root_fd, parent_comps, false, None)?
            {
                let target_os = OsStr::from_bytes(target_bytes).to_os_string();
                let mut full = resolved_parent;
                full.push(target_os.clone());
                let cs = cstr(&target_os)?;
                if !created_in_layer.contains(&full) {
                    remove_entry_nofollow(pfd.as_raw_fd(), &cs)?;
                } else if let Some(st) = fstatat_nofollow(pfd.as_raw_fd(), &cs)
                    .map_err(|e| format!("fstatat {:?}: {e}", raw_path))?
                {
                    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                        let cfd = unsafe {
                            libc::openat(
                                pfd.as_raw_fd(),
                                cs.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                                0,
                            )
                        };
                        if cfd < 0 {
                            return Err(format!(
                                "openat {:?}: {}",
                                raw_path,
                                io::Error::last_os_error()
                            ));
                        }
                        let cfd = unsafe { OwnedFd::from_raw_fd(cfd) };
                        prune_opaque_dir(cfd.as_raw_fd(), &full, &created_in_layer)?;
                    }
                }
            }
            continue;
        }

        // Skip special device nodes and FIFOs with a warning (unprivileged userspace; /dev is
        // mounted by Patina's `Op::Dev`).
        if entry_type.is_block_special()
            || entry_type.is_character_special()
            || entry_type.is_fifo()
        {
            skipped_specials += 1;
            continue;
        }

        let (pfd, resolved_parent) =
            resolve_dir_in_root(root_fd, parent_comps, true, Some(dir_meta))?
                .ok_or_else(|| format!("failed to resolve parent for {:?}", raw_path))?;

        // Record all ancestors + leaf as created/touched in this layer.
        let mut anc = Vec::with_capacity(resolved_parent.len() + 1);
        for c in &resolved_parent {
            anc.push(c.clone());
            created_in_layer.insert(anc.clone());
        }
        anc.push(leaf.clone());
        created_in_layer.insert(anc.clone());

        let leaf_cs = cstr(leaf)?;

        if entry_type.is_dir() {
            if let Some(st) = fstatat_nofollow(pfd.as_raw_fd(), &leaf_cs)
                .map_err(|e| format!("fstatat {:?}: {e}", raw_path))?
            {
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    remove_entry_nofollow(pfd.as_raw_fd(), &leaf_cs)?;
                    if unsafe { libc::mkdirat(pfd.as_raw_fd(), leaf_cs.as_ptr(), 0o755) } != 0 {
                        return Err(format!(
                            "mkdirat {:?}: {}",
                            raw_path,
                            io::Error::last_os_error()
                        ));
                    }
                } else if (st.st_mode & 0o700) != 0o700 {
                    unsafe {
                        libc::fchmodat(
                            pfd.as_raw_fd(),
                            leaf_cs.as_ptr(),
                            (st.st_mode & 0o777) | 0o700,
                            0,
                        );
                    }
                }
            } else if unsafe { libc::mkdirat(pfd.as_raw_fd(), leaf_cs.as_ptr(), 0o755) } != 0 {
                return Err(format!(
                    "mkdirat {:?}: {}",
                    raw_path,
                    io::Error::last_os_error()
                ));
            }
            dir_meta.insert(anc, (mode, mtime));
        } else if entry_type.is_file() || entry_type.is_gnu_sparse() || entry_type.is_contiguous() {
            remove_entry_nofollow(pfd.as_raw_fd(), &leaf_cs)?;
            let fd = unsafe {
                libc::openat(
                    pfd.as_raw_fd(),
                    leaf_cs.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "create {:?}: {}",
                    raw_path,
                    io::Error::last_os_error()
                ));
            }
            let mut file = unsafe { File::from_raw_fd(fd) };
            io::copy(&mut entry, &mut file).map_err(|e| format!("write {:?}: {e}", raw_path))?;
            file.flush()
                .map_err(|e| format!("flush {:?}: {e}", raw_path))?;
            let final_mode = (mode & 0o0777) | 0o400;
            if unsafe { libc::fchmod(file.as_raw_fd(), final_mode) } != 0 {
                return Err(format!(
                    "fchmod {:?}: {}",
                    raw_path,
                    io::Error::last_os_error()
                ));
            }
            let ts = timespecs(mtime);
            unsafe { libc::futimens(file.as_raw_fd(), ts.as_ptr()) };
        } else if entry_type.is_symlink() {
            let link_target = entry
                .link_name()
                .map_err(|e| format!("symlink target {:?}: {e}", raw_path))?
                .ok_or_else(|| format!("symlink {:?} has no target", raw_path))?
                .into_owned();
            let target_cs = cstr(link_target.as_os_str())?;
            remove_entry_nofollow(pfd.as_raw_fd(), &leaf_cs)?;
            if unsafe { libc::symlinkat(target_cs.as_ptr(), pfd.as_raw_fd(), leaf_cs.as_ptr()) }
                != 0
            {
                return Err(format!(
                    "symlinkat {:?} -> {:?}: {}",
                    raw_path,
                    link_target,
                    io::Error::last_os_error()
                ));
            }
            let ts = timespecs(mtime);
            unsafe {
                libc::utimensat(
                    pfd.as_raw_fd(),
                    leaf_cs.as_ptr(),
                    ts.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                );
            }
        } else if entry_type.is_hard_link() {
            let link_target = entry
                .link_name()
                .map_err(|e| format!("hardlink target {:?}: {e}", raw_path))?
                .ok_or_else(|| format!("hardlink {:?} has no target", raw_path))?
                .into_owned();
            let target_comps = sanitize_tar_path(&link_target)?;
            if target_comps.is_empty() {
                return Err(format!("hardlink {:?} has empty target", raw_path));
            }
            let (tp_comps, t_leaf) = (
                &target_comps[..target_comps.len() - 1],
                &target_comps[target_comps.len() - 1],
            );
            let Some((tpfd, _)) = resolve_dir_in_root(root_fd, tp_comps, false, None)? else {
                return Err(format!(
                    "hardlink {:?} target {:?} does not exist in rootfs",
                    raw_path, link_target
                ));
            };
            let t_leaf_cs = cstr(t_leaf)?;
            remove_entry_nofollow(pfd.as_raw_fd(), &leaf_cs)?;
            if unsafe {
                libc::linkat(
                    tpfd.as_raw_fd(),
                    t_leaf_cs.as_ptr(),
                    pfd.as_raw_fd(),
                    leaf_cs.as_ptr(),
                    0,
                )
            } != 0
            {
                return Err(format!(
                    "linkat {:?} -> {:?}: {}",
                    raw_path,
                    link_target,
                    io::Error::last_os_error()
                ));
            }
        } else {
            return Err(format!(
                "{}: unsupported tar entry type {:?} for {:?}",
                source_path.display(),
                entry_type,
                raw_path
            ));
        }
    }

    if skipped_specials > 0 {
        eprintln!(
            "patina: warning: skipped {skipped_specials} device/FIFO entry(s) in image {} (/dev is provided by the sandbox)",
            source_path.display()
        );
    }

    Ok(())
}

fn apply_dir_meta(
    root_fd: RawFd,
    dir_meta: &BTreeMap<Vec<OsString>, (u32, Option<i64>)>,
) -> Res<()> {
    // Apply deepest directories first so child updates don't disturb parent mtimes.
    let mut entries: Vec<_> = dir_meta.iter().collect();
    entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));

    for (comps, &(mode, mtime)) in entries {
        let Some((dfd, _)) = resolve_dir_in_root(root_fd, comps, false, None)? else {
            continue;
        };
        // Keep owner rwx (0o700) so the cache directory remains traversable and removable by
        // `rm -rf`; the sandbox enforces read-only via `MOUNT_ATTR_RDONLY`.
        let final_mode = (mode & 0o0777) | 0o700;
        unsafe { libc::fchmod(dfd.as_raw_fd(), final_mode) };
        let ts = timespecs(mtime);
        unsafe { libc::futimens(dfd.as_raw_fd(), ts.as_ptr()) };
    }
    if !dir_meta.contains_key(&Vec::new()) {
        let ts = timespecs(Some(0));
        unsafe { libc::futimens(root_fd, ts.as_ptr()) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    fn make_temp_dir(label: &str) -> PathBuf {
        let base = std::env::var_os("PATINA_SCRATCH")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("patina-image-test-{label}-{}", tmp_tag()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_tar_bytes(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        build(&mut b);
        b.into_inner().unwrap()
    }

    fn append_file(b: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(data.len() as u64);
        h.set_mode(mode);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, path, data).unwrap();
    }

    fn append_dir(b: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_size(0);
        h.set_mode(mode);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, path, io::empty()).unwrap();
    }

    fn append_symlink(b: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        h.set_mtime(1_700_000_000);
        b.append_link(&mut h, path, target).unwrap();
    }

    fn sha256_hex(data: &[u8]) -> String {
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn extracts_oci_layout_with_gzip_and_whiteouts() {
        let tmp = make_temp_dir("oci-whiteout");
        let layout = tmp.join("oci");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        // Layer 1: base files + directory to be made opaque.
        let l1_tar = build_tar_bytes(|b| {
            append_dir(b, "etc", 0o755);
            append_file(b, "etc/keep.txt", b"keep\n", 0o644);
            append_file(b, "etc/drop.txt", b"drop\n", 0o644);
            append_dir(b, "opt/app", 0o755);
            append_file(b, "opt/app/old1.txt", b"old1", 0o644);
            append_file(b, "opt/app/old2.txt", b"old2", 0o644);
            append_dir(b, "opt/app/sub", 0o755);
            append_file(b, "opt/app/sub/nested.txt", b"nested", 0o644);
        });
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&l1_tar).unwrap();
        let l1_gz = gz.finish().unwrap();
        let l1_sha = sha256_hex(&l1_gz);
        fs::write(blobs.join(&l1_sha), &l1_gz).unwrap();

        // Layer 2: explicit whiteout on etc/drop.txt, opaque whiteout on opt/app (with a new file
        // BEFORE the opaque marker to verify entry-order independence!).
        let l2_tar = build_tar_bytes(|b| {
            append_file(b, "etc/.wh.drop.txt", b"", 0o644);
            append_file(b, "opt/app/new.txt", b"new", 0o644);
            append_file(b, "opt/app/.wh..wh..opq", b"", 0o644);
        });
        let l2_sha = sha256_hex(&l2_tar);
        fs::write(blobs.join(&l2_sha), &l2_tar).unwrap();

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
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_sha = sha256_hex(&manifest_bytes);
        fs::write(blobs.join(&manifest_sha), &manifest_bytes).unwrap();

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
            layout.join("index.json"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();

        let rootfs = tmp.join("out");
        fs::create_dir_all(&rootfs).unwrap();
        let plan = plan_oci_layout(&layout).unwrap();
        let SourcePlan::OciLayers { layers, .. } = plan else {
            panic!("expected OciLayers");
        };
        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();
        for (lp, mt) in &layers {
            extract_tar_file(root_fd.as_raw_fd(), lp, Some(mt), &mut dir_meta).unwrap();
        }
        apply_dir_meta(root_fd.as_raw_fd(), &dir_meta).unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.join("etc/keep.txt")).unwrap(),
            "keep\n"
        );
        assert!(!rootfs.join("etc/drop.txt").exists());
        assert!(!rootfs.join("etc/.wh.drop.txt").exists());
        assert!(!rootfs.join("opt/app/old1.txt").exists());
        assert!(!rootfs.join("opt/app/old2.txt").exists());
        assert!(!rootfs.join("opt/app/sub").exists());
        assert!(!rootfs.join("opt/app/.wh..wh..opq").exists());
        assert_eq!(
            fs::read_to_string(rootfs.join("opt/app/new.txt")).unwrap(),
            "new"
        );

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn rejects_dotdot_path_traversal() {
        let tmp = make_temp_dir("dotdot");
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        // Manually craft a tar header with `../escape.txt` (tar::Builder refuses `..`).
        let mut raw = vec![0u8; 512 * 3];
        raw[..13].copy_from_slice(b"../escape.txt");
        raw[100..108].copy_from_slice(b"0000644\0");
        raw[108..116].copy_from_slice(b"0000000\0");
        raw[116..124].copy_from_slice(b"0000000\0");
        raw[124..136].copy_from_slice(b"00000000004\0");
        raw[136..148].copy_from_slice(b"00000000000\0");
        raw[148..156].copy_from_slice(b"        ");
        raw[156] = b'0';
        raw[257..263].copy_from_slice(b"ustar\0");
        raw[263..265].copy_from_slice(b"00");
        let cksum: u32 = raw[..512].iter().map(|&b| b as u32).sum();
        let ck = format!("{cksum:06o}\0 ");
        raw[148..156].copy_from_slice(ck.as_bytes());
        raw[512..516].copy_from_slice(b"pwn!");

        let tar_path = tmp.join("evil.tar");
        fs::write(&tar_path, &raw).unwrap();

        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();
        let err =
            extract_tar_file(root_fd.as_raw_fd(), &tar_path, None, &mut dir_meta).unwrap_err();
        assert!(err.contains(".."), "unexpected error: {err}");
        assert!(!tmp.join("escape.txt").exists());

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn confines_symlink_writes_strictly_inside_rootfs() {
        let tmp = make_temp_dir("symlink-escape");
        let host_victim = tmp.join("victim");
        fs::create_dir_all(&host_victim).unwrap();
        let victim_file = host_victim.join("secret.txt");
        fs::write(&victim_file, "host-untouched").unwrap();

        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        // Layer tries to escape via both an absolute symlink and a relative `../../../` symlink.
        let tar_bytes = build_tar_bytes(|b| {
            append_symlink(b, "abs_esc", &host_victim.display().to_string());
            append_file(b, "abs_esc/secret.txt", b"escaped-abs", 0o644);
            append_symlink(b, "rel_esc", "../../../../victim");
            append_file(b, "rel_esc/secret.txt", b"escaped-rel", 0o644);
            // Also overwrite a symlink directly (must replace symlink, never write through it).
            append_symlink(b, "direct_link", &victim_file.display().to_string());
            append_file(b, "direct_link", b"replaced-not-followed", 0o644);
        });
        let tar_path = tmp.join("symlink.tar");
        fs::write(&tar_path, &tar_bytes).unwrap();

        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();
        extract_tar_file(root_fd.as_raw_fd(), &tar_path, None, &mut dir_meta).unwrap();

        // Host victim MUST be completely untouched!
        assert_eq!(fs::read_to_string(&victim_file).unwrap(), "host-untouched");
        // Writes stayed inside rootfs.
        assert_eq!(
            fs::read_to_string(rootfs.join("victim/secret.txt")).unwrap(),
            "escaped-rel"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("direct_link")).unwrap(),
            "replaced-not-followed"
        );
        assert!(!fs::symlink_metadata(rootfs.join("direct_link"))
            .unwrap()
            .file_type()
            .is_symlink());

        let _ = remove_tree_safe(&tmp);
    }

    fn zstd_raw_frame(data: &[u8]) -> Vec<u8> {
        // Minimal valid RFC 8878 zstd frame with single-segment 4-byte FCS and raw blocks.
        let mut out = Vec::with_capacity(data.len() + 16);
        out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]); // magic
        out.push(0xa0); // FHD: Single_Segment=1, FCS_Field_Size=2 (4 bytes)
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let max_block = 128 * 1024;
        if data.is_empty() {
            out.extend_from_slice(&[1, 0, 0]); // Last_Block=1, Raw, size=0
        } else {
            let chunks: Vec<&[u8]> = data.chunks(max_block).collect();
            for (i, chunk) in chunks.iter().enumerate() {
                let is_last = i + 1 == chunks.len();
                let hdr: u32 = ((chunk.len() as u32) << 3) | u32::from(is_last);
                out.extend_from_slice(&hdr.to_le_bytes()[..3]);
                out.extend_from_slice(chunk);
            }
        }
        out
    }

    fn raw_tar_entry(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
        let blocks = payload.len().div_ceil(512);
        let mut raw = vec![0u8; 512 * (1 + blocks + 2)];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        raw[100..108].copy_from_slice(b"0000644\0");
        raw[108..116].copy_from_slice(b"0000000\0");
        raw[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{:011o}\0", payload.len());
        raw[124..136].copy_from_slice(sz.as_bytes());
        raw[136..148].copy_from_slice(b"00000000000\0");
        raw[148..156].copy_from_slice(b"        ");
        raw[156] = typeflag;
        raw[257..263].copy_from_slice(b"ustar\0");
        raw[263..265].copy_from_slice(b"00");
        let cksum: u32 = raw[..512].iter().map(|&b| b as u32).sum();
        raw[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        raw[512..512 + payload.len()].copy_from_slice(payload);
        raw
    }

    #[test]
    fn extracts_multi_member_gzip_and_rejects_trailing_garbage() {
        let tmp = make_temp_dir("multi-gzip");
        let tar_bytes = build_tar_bytes(|b| {
            append_file(b, "a.txt", b"alpha", 0o644);
            append_file(b, "b.txt", b"beta", 0o644);
        });
        let mid = tar_bytes.len() / 2;
        let mut multi_gz = Vec::new();
        for part in [&tar_bytes[..mid], &tar_bytes[mid..]] {
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            gz.write_all(part).unwrap();
            multi_gz.extend_from_slice(&gz.finish().unwrap());
        }

        let gz_path = tmp.join("multi.tar.gz");
        fs::write(&gz_path, &multi_gz).unwrap();
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();
        extract_tar_file(
            root_fd.as_raw_fd(),
            &gz_path,
            Some("application/vnd.oci.image.layer.v1.tar+gzip"),
            &mut dir_meta,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("a.txt")).unwrap(), "alpha");
        assert_eq!(fs::read_to_string(rootfs.join("b.txt")).unwrap(), "beta");

        // GNU-style trailing all-zero padding after a gzip stream is accepted.
        let mut padded_gz = multi_gz.clone();
        padded_gz.extend_from_slice(&[0u8; 64]);
        let padded_path = tmp.join("padded.tar.gz");
        fs::write(&padded_path, &padded_gz).unwrap();
        let rootfs_pad = tmp.join("rootfs-pad");
        fs::create_dir_all(&rootfs_pad).unwrap();
        let root_fd_pad = open_dir_nofollow(&rootfs_pad).unwrap();
        extract_tar_file(
            root_fd_pad.as_raw_fd(),
            &padded_path,
            Some("application/vnd.oci.image.layer.v1.tar+gzip"),
            &mut BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(rootfs_pad.join("a.txt")).unwrap(),
            "alpha"
        );
        assert_eq!(
            fs::read_to_string(rootfs_pad.join("b.txt")).unwrap(),
            "beta"
        );

        // Trailing non-gzip garbage must be rejected.
        let mut bad_gz = multi_gz;
        bad_gz.extend_from_slice(b"not-a-gzip-member");
        let bad_path = tmp.join("bad.tar.gz");
        fs::write(&bad_path, &bad_gz).unwrap();
        let rootfs2 = tmp.join("rootfs2");
        fs::create_dir_all(&rootfs2).unwrap();
        let root_fd2 = open_dir_nofollow(&rootfs2).unwrap();
        let err = extract_tar_file(
            root_fd2.as_raw_fd(),
            &bad_path,
            Some("application/vnd.oci.image.layer.v1.tar+gzip"),
            &mut BTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("trailing") || err.contains("gzip"),
            "unexpected error: {err}"
        );

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn extracts_multi_frame_zstd_and_rejects_trailing_garbage() {
        let tmp = make_temp_dir("multi-zstd");
        let tar_bytes = build_tar_bytes(|b| {
            append_file(b, "first.txt", b"one", 0o644);
            append_file(b, "second.txt", b"two", 0o644);
        });
        let mid = tar_bytes.len() / 2;
        let skip_frame = |variant: u8, payload: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(8 + payload.len());
            v.extend_from_slice(&[0x50 | (variant & 0x0f), 0x2a, 0x4d, 0x18]);
            v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            v.extend_from_slice(payload);
            v
        };
        // Skippable frames before, between, and after data frames (e.g. zstd:chunked metadata),
        // tested with `media_type: None` so magic detection covers leading skippable frames too.
        let mut multi_zst = skip_frame(0, b"zstd:chunked-head");
        multi_zst.extend_from_slice(&zstd_raw_frame(&tar_bytes[..mid]));
        multi_zst.extend_from_slice(&skip_frame(5, b"mid-meta"));
        multi_zst.extend_from_slice(&zstd_raw_frame(&tar_bytes[mid..]));
        multi_zst.extend_from_slice(&skip_frame(15, b"footer-toc"));

        let zst_path = tmp.join("multi.tar.zst");
        fs::write(&zst_path, &multi_zst).unwrap();
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();
        extract_tar_file(root_fd.as_raw_fd(), &zst_path, None, &mut dir_meta).unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("first.txt")).unwrap(), "one");
        assert_eq!(
            fs::read_to_string(rootfs.join("second.txt")).unwrap(),
            "two"
        );

        // Trailing non-zstd garbage must be rejected.
        let mut bad_zst = multi_zst;
        bad_zst.extend_from_slice(b"trailing-garbage");
        let bad_path = tmp.join("bad.tar.zst");
        fs::write(&bad_path, &bad_zst).unwrap();
        let rootfs2 = tmp.join("rootfs2");
        fs::create_dir_all(&rootfs2).unwrap();
        let root_fd2 = open_dir_nofollow(&rootfs2).unwrap();
        let err = extract_tar_file(
            root_fd2.as_raw_fd(),
            &bad_path,
            Some("application/vnd.oci.image.layer.v1.tar+zstd"),
            &mut BTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("zstd") || err.contains("trailing"),
            "unexpected error: {err}"
        );

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn extracts_gnu_sparse_and_rejects_unknown_entry_type() {
        let tmp = make_temp_dir("entry-types");
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let root_fd = open_dir_nofollow(&rootfs).unwrap();

        // Real GNU sparse tar header (`ustar  \0`): 4-byte zero hole + 5-byte "hello" = 9 bytes.
        let mut sparse = vec![0u8; 512 * 4];
        sparse[..10].copy_from_slice(b"sparse.bin");
        sparse[100..108].copy_from_slice(b"0000644\0");
        sparse[108..116].copy_from_slice(b"0000000\0");
        sparse[116..124].copy_from_slice(b"0000000\0");
        sparse[124..136].copy_from_slice(b"00000000005\0"); // stored size = 5
        sparse[136..148].copy_from_slice(b"00000000000\0");
        sparse[148..156].copy_from_slice(b"        ");
        sparse[156] = b'S';
        sparse[257..265].copy_from_slice(b"ustar  \0"); // GNU magic
        sparse[386..398].copy_from_slice(b"00000000004\0"); // sparse[0].offset = 4
        sparse[398..410].copy_from_slice(b"00000000005\0"); // sparse[0].numbytes = 5
        sparse[483..495].copy_from_slice(b"00000000011\0"); // realsize = 9 (0o11)
        let cksum: u32 = sparse[..512].iter().map(|&b| b as u32).sum();
        sparse[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        sparse[512..517].copy_from_slice(b"hello");

        let sparse_tar = tmp.join("sparse.tar");
        fs::write(&sparse_tar, &sparse).unwrap();
        extract_tar_file(root_fd.as_raw_fd(), &sparse_tar, None, &mut BTreeMap::new()).unwrap();
        assert_eq!(
            fs::read(rootfs.join("sparse.bin")).unwrap(),
            b"\0\0\0\0hello"
        );

        let unknown_tar = tmp.join("unknown.tar");
        fs::write(&unknown_tar, raw_tar_entry("weird", b'Z', b"")).unwrap();
        let err = extract_tar_file(
            root_fd.as_raw_fd(),
            &unknown_tar,
            None,
            &mut BTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("unsupported tar entry type"),
            "unexpected error: {err}"
        );

        // POSIX/PAX sparse entry (`GNU.sparse.*` PAX header) must be rejected instead of
        // mis-extracting `/GNUSparseFile.<pid>/<name>`.
        let pax_rec = b"22 GNU.sparse.major=1\n";
        let mut pax_tar = Vec::new();
        let pax_hdr = raw_tar_entry("PaxHeaders.0/sparse", b'x', pax_rec);
        // Strip trailing 2 EOF zero blocks from `pax_hdr` so the following regular entry attaches.
        pax_tar.extend_from_slice(&pax_hdr[..pax_hdr.len() - 1024]);
        pax_tar.extend_from_slice(&raw_tar_entry(
            "GNUSparseFile.1234/sparse",
            b'0',
            b"raw-map",
        ));
        let pax_path = tmp.join("pax-sparse.tar");
        fs::write(&pax_path, &pax_tar).unwrap();
        let err = extract_tar_file(root_fd.as_raw_fd(), &pax_path, None, &mut BTreeMap::new())
            .unwrap_err();
        assert!(
            err.contains("GNU.sparse"),
            "expected GNU.sparse error, got: {err}"
        );

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn late_explicit_whiteout_prunes_lower_layer_nested_files() {
        let tmp = make_temp_dir("late-explicit-wh");
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();

        let l1 = tmp.join("l1.tar");
        fs::write(
            &l1,
            build_tar_bytes(|b| {
                append_file(b, "a/b/old.txt", b"old-b", 0o644);
                append_file(b, "a/keep.txt", b"keep-a", 0o644);
            }),
        )
        .unwrap();
        let l2 = tmp.join("l2.tar");
        fs::write(
            &l2,
            build_tar_bytes(|b| {
                // `a/b/new.txt` appears BEFORE `a/.wh.b` in the same layer.
                append_file(b, "a/b/new.txt", b"new-b", 0o644);
                append_file(b, "a/.wh.b", b"", 0o644);
            }),
        )
        .unwrap();

        extract_tar_file(root_fd.as_raw_fd(), &l1, None, &mut dir_meta).unwrap();
        extract_tar_file(root_fd.as_raw_fd(), &l2, None, &mut dir_meta).unwrap();
        apply_dir_meta(root_fd.as_raw_fd(), &dir_meta).unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.join("a/b/new.txt")).unwrap(),
            "new-b"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("a/keep.txt")).unwrap(),
            "keep-a"
        );
        assert!(
            !rootfs.join("a/b/old.txt").exists(),
            "lower-layer file a/b/old.txt must be pruned by late explicit whiteout a/.wh.b"
        );

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn late_opaque_whiteout_prunes_lower_layer_nested_files() {
        let tmp = make_temp_dir("late-opaque-nested");
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();

        let l1 = tmp.join("l1.tar");
        fs::write(
            &l1,
            build_tar_bytes(|b| {
                append_file(b, "a/b/old.txt", b"old-b", 0o644);
                append_file(b, "a/c/old.txt", b"old-c", 0o644);
            }),
        )
        .unwrap();
        let l2 = tmp.join("l2.tar");
        fs::write(
            &l2,
            build_tar_bytes(|b| {
                // Created BEFORE `a/.wh..wh..opq` in the same layer.
                append_file(b, "a/b/new.txt", b"new-b", 0o644);
                append_file(b, "a/.wh..wh..opq", b"", 0o644);
            }),
        )
        .unwrap();

        extract_tar_file(root_fd.as_raw_fd(), &l1, None, &mut dir_meta).unwrap();
        extract_tar_file(root_fd.as_raw_fd(), &l2, None, &mut dir_meta).unwrap();
        apply_dir_meta(root_fd.as_raw_fd(), &dir_meta).unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.join("a/b/new.txt")).unwrap(),
            "new-b"
        );
        assert!(
            !rootfs.join("a/b/old.txt").exists(),
            "lower-layer nested file a/b/old.txt must be pruned by late opaque whiteout"
        );
        assert!(
            !rootfs.join("a/c").exists(),
            "lower-layer sibling dir a/c must be pruned by late opaque whiteout"
        );

        let _ = remove_tree_safe(&tmp);
    }

    #[test]
    fn implicit_parent_dirs_have_deterministic_epoch_mtime() {
        let tmp = make_temp_dir("implicit-mtime");
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let root_fd = open_dir_nofollow(&rootfs).unwrap();
        let mut dir_meta = BTreeMap::new();

        let tar_path = tmp.join("implicit.tar");
        fs::write(
            &tar_path,
            build_tar_bytes(|b| {
                // No explicit dir entries for `im` or `im/plicit`.
                append_file(b, "im/plicit/file.txt", b"hi", 0o644);
            }),
        )
        .unwrap();

        extract_tar_file(root_fd.as_raw_fd(), &tar_path, None, &mut dir_meta).unwrap();
        apply_dir_meta(root_fd.as_raw_fd(), &dir_meta).unwrap();

        for rel in ["", "im", "im/plicit"] {
            let p = if rel.is_empty() {
                rootfs.clone()
            } else {
                rootfs.join(rel)
            };
            use std::os::unix::fs::MetadataExt;
            let mtime = fs::symlink_metadata(&p).unwrap().mtime();
            assert_eq!(mtime, 0, "expected epoch-0 mtime for {rel:?}, got {mtime}");
        }

        let _ = remove_tree_safe(&tmp);
    }
}
