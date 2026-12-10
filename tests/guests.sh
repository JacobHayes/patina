#!/bin/bash
# tests/guests.sh: build the guests once per source change and print the directory of the set.
#
# Each tests/guests/<name>/ (and tests/determinism/attack/, tests/sandbox/guests/) is built by
# its build.sh into $PATINA_CHECK_DIR/guests/cache/<name>-<key>, where <key> hashes that
# directory's files, the machine and the compiler versions. A cache entry is built once, then made
# read-only. The set for this tree, $PATINA_CHECK_DIR/guests/sets/<key of all keys>/, holds
# hard links:
#   guests/      every guest-style build (build.sh writes into its argument)
#   workloads/   whole-program workloads, one directory each (go-static, cpython, fjall-harness, ...)
#   attack/      the determinism attack guests
#   sandbox/     the sandbox guests
# so a set never changes once made: checks of different trees, in parallel, read their own.
# Builds take the build lock and share PATINA_BUILD_DIR (cargo targets, the Go cache), running up
# to GUEST_BUILD_JOBS (default CHECK_SLOTS, capped at 4) independent guest builds in parallel with
# bounded per-build Cargo/Go concurrency. Sets and cache entries unused for 3 days are deleted.
# A failed build fails this script, and ./check with it. Each build.sh runs in the checks' strict
# mode (tests/run.py), as this script does.
set -euo pipefail; shopt -s inherit_errexit
root=$(cd "$(dirname "$0")/.." && pwd)
base=${PATINA_CHECK_DIR:-$root/target/patina-check}
export PATINA_BUILD_DIR="$base/build"
exec python3 -I - "$root" "$base" <<'PY'
import concurrent.futures
import fcntl
import glob
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time

root, base = sys.argv[1], sys.argv[2]
build_dir = os.environ["PATINA_BUILD_DIR"]
cache = os.path.join(base, "guests", "cache")
sets = os.path.join(base, "guests", "sets")
os.makedirs(cache, exist_ok=True)
os.makedirs(sets, exist_ok=True)
os.makedirs(build_dir, exist_ok=True)

WORKLOAD_STYLE = {
    "c-sqlite", "cpython", "fjall-harness", "go-static",
    "rust-threads-files", "shell-pipeline", "tokio-mt",
}


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_json(path, data):
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def tool_versions():
    """Hash machine + gcc/rustc/go/clang versions, cached by resolved binary (path, mtime, size)."""
    cache_path = os.path.join(build_dir, "tools-cache.json")
    tc = load_json(cache_path)
    changed = False
    lines = [platform.machine()]
    for name, argv, optional in (
        ("gcc", ["gcc", "--version"], False),
        ("rustc", ["rustc", "-V"], False),
        ("go", ["go", "version"], False),
        ("clang", ["clang", "--version"], True),
    ):
        exe = shutil.which(argv[0])
        if not exe:
            if optional:
                continue
            sys.exit(f"guests.sh: {argv[0]} not found on PATH")
        real = os.path.realpath(exe)
        st = os.stat(real)
        sig = [real, st.st_mtime_ns, st.st_size, os.environ.get("RUSTUP_TOOLCHAIN", "") if name == "rustc" else ""]
        hit = tc.get(name)
        if hit and hit.get("sig") == sig:
            first = hit["line"]
        else:
            r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            if r.returncode != 0:
                if optional:
                    continue
                sys.exit(f"guests.sh: {' '.join(argv)} failed (exit {r.returncode})")
            first = r.stdout.splitlines()[0] if r.stdout else ""
            tc[name] = {"sig": sig, "line": first}
            changed = True
        lines.append(first)
    if changed:
        save_json(cache_path, tc)
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()[:16]


def file_sha256(rel, stat_cache, dirty):
    full = os.path.join(root, rel)
    st = os.stat(full)
    key = [st.st_mtime_ns, st.st_size]
    hit = stat_cache.get(rel)
    if hit and hit[0] == key:
        return hit[1]
    h = hashlib.sha256()
    with open(full, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    dig = h.hexdigest()
    stat_cache[rel] = [key, dig]
    dirty[0] = True
    return dig


def collect_files(rel_dirs):
    out = []
    for rel in rel_dirs:
        top = os.path.join(root, rel)
        if os.path.isfile(top):
            out.append(rel)
            continue
        for d, subs, files in os.walk(top):
            subs[:] = [s for s in subs if s != "target"]
            for fn in files:
                p = os.path.join(d, fn)
                if not os.path.islink(p) and os.path.isfile(p):
                    out.append(os.path.relpath(p, root))
    return sorted(set(out))


def entry_name(bpath):
    if bpath == os.path.join(root, "tests/determinism/attack/build.sh"):
        return "attack"
    if bpath == os.path.join(root, "tests/sandbox/guests/build.sh"):
        return "sandbox"
    return os.path.basename(os.path.dirname(bpath))


def chmod_tree_writable(path):
    for d, subs, files in os.walk(path):
        try:
            os.chmod(d, os.stat(d).st_mode | stat.S_IWUSR)
        except OSError:
            pass
        for fn in files:
            p = os.path.join(d, fn)
            try:
                if not os.path.islink(p):
                    os.chmod(p, os.stat(p).st_mode | stat.S_IWUSR)
            except OSError:
                pass


def chmod_tree_readonly(path):
    for d, subs, files in os.walk(path, topdown=False):
        for fn in files:
            p = os.path.join(d, fn)
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode & ~0o222)
        os.chmod(d, os.stat(d).st_mode & ~0o222)


def hardlink_tree(src, dst):
    os.makedirs(dst, exist_ok=True)
    for d, subs, files in os.walk(src):
        rel = os.path.relpath(d, src)
        target_dir = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(target_dir, exist_ok=True)
        for fn in files:
            sp = os.path.join(d, fn)
            dp = os.path.join(target_dir, fn)
            if os.path.lexists(dp):
                os.unlink(dp)
            if os.path.islink(sp):
                os.symlink(os.readlink(sp), dp)
            else:
                os.link(sp, dp)


tools = tool_versions()
stat_cache_path = os.path.join(build_dir, "stat-cache.json")
stat_cache = load_json(stat_cache_path)
dirty = [False]

build_scripts = sorted(glob.glob(os.path.join(root, "tests/guests/*/build.sh")))
for extra in ("tests/determinism/attack/build.sh", "tests/sandbox/guests/build.sh"):
    p = os.path.join(root, extra)
    if os.path.exists(p):
        build_scripts.append(p)

entries = []  # [(name, entry_id, build_sh)]
for b in build_scripts:
    rel = os.path.relpath(os.path.dirname(b), root)
    deps_file = os.path.join(root, rel, "deps")
    dirs = [rel]
    if os.path.isfile(deps_file):
        with open(deps_file) as f:
            dirs.extend(f.read().split())
    files = collect_files(dirs)
    sums = "\n".join(f"{file_sha256(f, stat_cache, dirty)}  {f}" for f in files)
    key = hashlib.sha256(f"{sums}\n{tools}\n".encode()).hexdigest()[:16]
    n = entry_name(b)
    entries.append((n, f"{n}-{key}", b))

if dirty[0]:
    save_json(stat_cache_path, stat_cache)

entries_str = "".join(f" {e}" for _, e, _ in entries)
setkey = hashlib.sha256((entries_str + "\n").encode()).hexdigest()[:16]
set_dir = os.path.join(sets, setkey)

if not os.path.isdir(set_dir):
    lock_path = os.path.join(base, "guests", "build.lock")
    with open(lock_path, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        if not os.path.isdir(set_dir):
            missing = [(n, e, b) for n, e, b in entries if not os.path.isdir(os.path.join(cache, e))]
            # Build heaviest suites first so bounded concurrency finishes with minimal tail.
            heavy = {"compute": 0, "fjall-harness": 1, "tokio-mt": 2, "sockets": 3, "udp": 4, "examples": 5}
            missing.sort(key=lambda x: (heavy.get(x[0], 10), x[0]))
            raw_jobs = os.environ.get("GUEST_BUILD_JOBS") or os.environ.get("CHECK_SLOTS") or "4"
            jobs = max(1, min(4, int(float(raw_jobs))))
            sub_jobs = str(max(1, min(2, jobs))) if len(missing) > 1 and jobs > 1 else str(jobs)

            def build_one(item):
                n, e, b = item
                tmp = os.path.join(cache, f".tmp-{e}")
                log = f"{tmp}.log"
                if os.path.exists(tmp):
                    chmod_tree_writable(tmp)
                    shutil.rmtree(tmp)
                os.makedirs(tmp)
                env = dict(os.environ, CARGO_BUILD_JOBS=sub_jobs, GOMAXPROCS=sub_jobs)
                t0 = time.monotonic()
                with open(log, "w") as out_f:
                    r = subprocess.run(
                        ["bash", "-euo", "pipefail", "-O", "inherit_errexit", b, tmp],
                        env=env, stdout=out_f, stderr=subprocess.STDOUT,
                    )
                if r.returncode != 0:
                    tail = open(log, errors="replace").read().splitlines()[-20:]
                    sys.stderr.write("\n".join(tail) + f"\nguests.sh: {b} failed (log {log})\n")
                    return False
                chmod_tree_readonly(tmp)
                os.replace(tmp, os.path.join(cache, e))
                try:
                    os.unlink(log)
                except OSError:
                    pass
                dt = int(time.monotonic() - t0)
                sys.stderr.write(f"guests.sh: built {n} ({dt} s)\n")
                sys.stderr.flush()
                return True

            if missing:
                with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
                    ok_all = all(ex.map(build_one, missing))
                if not ok_all:
                    sys.exit(1)

            tmp_set = os.path.join(sets, f".tmp-{setkey}")
            if os.path.exists(tmp_set):
                chmod_tree_writable(tmp_set)
                shutil.rmtree(tmp_set)
            for sub in ("guests", "workloads", "attack", "sandbox"):
                os.makedirs(os.path.join(tmp_set, sub), exist_ok=True)
            for n, e, _ in entries:
                src = os.path.join(cache, e)
                if n == "attack":
                    hardlink_tree(src, os.path.join(tmp_set, "attack"))
                elif n == "sandbox":
                    hardlink_tree(src, os.path.join(tmp_set, "sandbox"))
                elif n in WORKLOAD_STYLE:
                    hardlink_tree(os.path.join(src, n), os.path.join(tmp_set, "workloads", n))
                else:
                    hardlink_tree(src, os.path.join(tmp_set, "guests"))
            for sub in ("guests", "workloads", "attack", "sandbox"):
                p = os.path.join(tmp_set, sub)
                os.chmod(p, os.stat(p).st_mode & ~0o222)
            os.replace(tmp_set, set_dir)

            # Unused for 3 days: deleted (every check touches its set and the entries it uses).
            cutoff = time.time() - 3 * 86400
            for parent in (sets, cache):
                for item in os.listdir(parent):
                    p = os.path.join(parent, item)
                    try:
                        if os.stat(p).st_mtime < cutoff:
                            chmod_tree_writable(p)
                            shutil.rmtree(p)
                    except OSError:
                        pass

now = time.time()
try:
    os.utime(set_dir, (now, now))
except OSError:
    pass
for _, e, _ in entries:
    try:
        os.utime(os.path.join(cache, e), (now, now))
    except OSError:
        pass
print(set_dir)
PY
