"""tests/sweep/04-shared-plan-fds.sh: verify shared `.plan` FDs and RLIMIT_NOFILE raise in sweep."""
import json
import os
import resource
import subprocess
import sys
import time

PATINA = os.environ["PATINA"]
RUNS = os.environ["RUNS"]
N_LIBS = 24
JOBS = 8


def die(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def build_multilib_guest(dst):
    """Build a small C binary dynamically linked against N_LIBS shared libraries."""
    os.makedirs(dst, exist_ok=True)
    lib_flags = []
    decls = []
    calls = []
    for i in range(N_LIBS):
        c_path = os.path.join(dst, f"d{i:02d}.c")
        so_path = os.path.join(dst, f"libd{i:02d}.so")
        with open(c_path, "w") as f:
            f.write(f"int fn_{i:02d}(void) {{ return {i + 1}; }}\n")
        subprocess.run(
            ["cc", "-O1", "-shared", "-fPIC", "-o", so_path, c_path],
            check=True,
        )
        lib_flags.append(f"-ld{i:02d}")
        decls.append(f"int fn_{i:02d}(void);")
        calls.append(f"sum += fn_{i:02d}();")

    main_c = os.path.join(dst, "main.c")
    exe = os.path.join(dst, "multilib")
    with open(main_c, "w") as f:
        f.write("#include <stdio.h>\n")
        for d in decls:
            f.write(d + "\n")
        f.write("int main(void) {\n  int sum = 0;\n")
        for c in calls:
            f.write("  " + c + "\n")
        f.write('  printf("sum=%d\\n", sum);\n  return 0;\n}\n')
    subprocess.run(
        [
            "cc",
            "-O1",
            "-o",
            exe,
            main_c,
            f"-L{dst}",
            "-Wl,--no-as-needed",
            f"-Wl,-rpath,{dst}",
            *lib_flags,
        ],
        check=True,
    )
    return exe


def count_proc_fds(pid):
    """Return (total_fds, plan_fds, soft_nofile) for `pid`, or None if already exited."""
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = os.listdir(fd_dir)
    except OSError:
        return None
    total = len(entries)
    plans = 0
    for name in entries:
        try:
            target = os.readlink(os.path.join(fd_dir, name))
        except OSError:
            continue
        if target.endswith(".plan"):
            plans += 1
    soft_nofile = None
    try:
        with open(f"/proc/{pid}/limits") as f:
            for line in f:
                if line.startswith("Max open files"):
                    parts = line[len("Max open files"):].split()
                    if parts:
                        soft_nofile = None if parts[0] == "unlimited" else int(parts[0])
                    break
    except OSError:
        pass
    return total, plans, soft_nofile


def run_sweep_monitored(out, exe, seeds, nofile_soft, nofile_hard):
    def set_lim():
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile_soft, nofile_hard))

    proc = subprocess.Popen(
        [
            PATINA,
            "sweep",
            "-j",
            str(JOBS),
            "--seeds",
            seeds,
            "--keep",
            "fail",
            "--out",
            out,
            "--",
            exe,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=set_lim,
    )
    peak_total = 0
    peak_plan = 0
    max_soft_seen = 0
    while proc.poll() is None:
        snap = count_proc_fds(proc.pid)
        if snap is not None:
            total, plans, soft = snap
            if total > peak_total:
                peak_total = total
            if plans > peak_plan:
                peak_plan = plans
            if soft is not None and soft > max_soft_seen:
                max_soft_seen = soft
        time.sleep(0.01)
    so, se = proc.communicate(timeout=30)
    return proc.returncode, so, se, peak_total, peak_plan, max_soft_seen


def main():
    guest_dir = os.path.join(RUNS, "guest")
    exe = build_multilib_guest(guest_dir)

    # Warm once via standalone `patina run` so we know exact planned image count and reference output.
    ref_out = os.path.join(RUNS, "ref-seed-1")
    p = subprocess.run(
        [PATINA, "run", "--seed", "1", "--out", ref_out, "--", exe],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if p.returncode != 0:
        die(f"reference run failed ({p.returncode}): {p.stderr}")
    with open(os.path.join(ref_out, "result.json")) as f:
        ref_res = json.load(f)
    with open(os.path.join(ref_out, "boot-1", "stdout")) as f:
        ref_stdout = f.read()
    expected_sum = sum(range(1, N_LIBS + 1))
    if ref_stdout.strip() != f"sum={expected_sum}":
        die(f"unexpected guest stdout: {ref_stdout!r}")
    ref_images = [
        img
        for img in ref_res.get("rewrite", {}).get("images", [])
        if img.get("status") == "planned"
    ]
    if len(ref_images) < N_LIBS + 1:
        die(f"expected at least {N_LIBS + 1} planned images, got {len(ref_images)}")

    _, cur_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want_raise = 65536 if cur_hard == resource.RLIM_INFINITY else min(65536, cur_hard)

    # 1) Default Linux soft limit (1024) with -j 8 on 27-image binary:
    #    `.plan` FDs must be shared (O(#images), never O(jobs * #images)) and soft limit raised.
    soft_default = 1024 if cur_hard == resource.RLIM_INFINITY else min(1024, cur_hard)
    out_shared = os.path.join(RUNS, "sweep-shared-default")
    rc, so, se, peak_total, peak_plan, max_soft = run_sweep_monitored(
        out_shared, exe, "1..48", soft_default, cur_hard
    )
    if rc != 0:
        die(f"default-nofile sweep failed ({rc}): {so}\n{se}")
    with open(os.path.join(out_shared, "report.json")) as f:
        rep = json.load(f)
    if rep["outcomes"].get("ok") != 48 or rep["outcomes"].get("internal", 0) != 0:
        die(f"unexpected outcomes: {rep['outcomes']}")
    # Without sharing, 8 workers * ~27 images would open ~216 `.plan` FDs.
    max_allowed_plans = len(ref_images) + 2
    if peak_plan > max_allowed_plans:
        die(
            f"plan FDs multiplied across workers: peak_plan={peak_plan} > "
            f"max_allowed={max_allowed_plans} (images={len(ref_images)}, jobs={JOBS})"
        )
    if max_soft > 0 and max_soft < want_raise:
        die(f"expected sweep to raise soft RLIMIT_NOFILE to {want_raise}, saw {max_soft}")
    print(
        f"ok: soft={soft_default} -> raised={max_soft}, -j {JOBS} 48/48 ok, "
        f"peak_plan_fds={peak_plan}/{len(ref_images)}, peak_total_fds={peak_total}"
    )

    # 2) Tight soft limit (128) below even worker baseline FDs: must raise soft limit and pass.
    if want_raise >= 512:
        out_tight = os.path.join(RUNS, "sweep-tight-soft")
        rc, so, se, peak_total2, peak_plan2, max_soft2 = run_sweep_monitored(
            out_tight, exe, "1..24", 128, cur_hard
        )
        if rc != 0:
            die(f"tight-soft-limit sweep failed ({rc}): {so}\n{se}")
        with open(os.path.join(out_tight, "report.json")) as f:
            rep2 = json.load(f)
        if rep2["outcomes"].get("ok") != 24 or rep2["outcomes"].get("internal", 0) != 0:
            die(f"unexpected outcomes under soft=128: {rep2['outcomes']}")
        if peak_plan2 > max_allowed_plans:
            die(f"plan FDs multiplied under soft=128: peak_plan={peak_plan2} > {max_allowed_plans}")
        if max_soft2 > 0 and max_soft2 < want_raise:
            die(f"expected sweep to raise soft RLIMIT_NOFILE from 128 to {want_raise}, saw {max_soft2}")
        print(
            f"ok: soft=128 -> raised={max_soft2}, -j {JOBS} 24/24 ok, "
            f"peak_plan_fds={peak_plan2}/{len(ref_images)}, peak_total_fds={peak_total2}"
        )

    # 3) Determinism parity: seed 1 from multi-worker `--keep all` sweep matches standalone run.
    out_det = os.path.join(RUNS, "sweep-det")
    p = subprocess.run(
        [
            PATINA,
            "sweep",
            "-j",
            "4",
            "--seeds",
            "1..4",
            "--keep",
            "all",
            "--out",
            out_det,
            "--",
            exe,
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if p.returncode != 0:
        die(f"determinism sweep failed ({p.returncode}): {p.stderr}")
    s1 = os.path.join(out_det, "seed-1")
    with open(os.path.join(s1, "result.json")) as f:
        s1_res = json.load(f)
    with open(os.path.join(s1, "boot-1", "stdout")) as f:
        s1_stdout = f.read()
    if s1_stdout != ref_stdout:
        die(f"stdout mismatch: sweep={s1_stdout!r} vs run={ref_stdout!r}")
    for field in ("outcome", "exit", "digest", "sched", "boots"):
        if s1_res.get(field) != ref_res.get(field):
            die(f"{field} mismatch: sweep={s1_res.get(field)!r} vs run={ref_res.get(field)!r}")
    s1_imgs = [
        (i["path"], i["sha256"], i["status"])
        for i in s1_res.get("rewrite", {}).get("images", [])
    ]
    ref_imgs = [
        (i["path"], i["sha256"], i["status"])
        for i in ref_res.get("rewrite", {}).get("images", [])
    ]
    if s1_imgs != ref_imgs:
        die(f"images report mismatch between sweep and standalone run")
    print("ok: determinism parity verified (stdout, verdict, rewrite.images)")


if __name__ == "__main__":
    main()
