#!/usr/bin/env python3
"""Benchmark: shared RO ratarmount + per-task kernel overlayfs + PEP 552 .pyc precompilation.

Compares N isolated Python import + read/write tasks across:
  1. plain-extracted              - direct extracted directory + per-task scratch
  2. per-task-ratarmount-w        - one `ratarmount -w` FUSE daemon per task
  3. shared-ro-kernel-overlay     - ONE shared RO `ratarmount` + `ratarmount overlay-run` (tmpfs, userxattr,volatile)
  4. shared-ro-kernel-overlay-pyc - same shared RO + kernel overlay over a `--precompile-python` shard
                                    (defaults to safe `checked-hash`; pass `--pyc-mode unchecked-hash` for immutable RO trees)
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from common import (
    Skip,
    binary,
    command,
    fuse_available,
    main,
    parallel,
    parser,
    positive,
)


WORKLOAD_CODE = r"""
import importlib, os, pathlib, sys

root = os.getcwd()
sys.path.insert(0, root)
n_modules = int(os.environ["BENCH_MODULES"])
task_id = os.environ["BENCH_TASK_ID"]
out_root = pathlib.Path(os.environ.get("BENCH_WRITE_DIR", root))

checksum = 0
for idx in range(n_modules):
    mod = importlib.import_module(f"benchpkg.sub_{idx % 10}.mod_{idx:04d}")
    checksum += mod.compute(idx)

# Exercise isolated per-task writes and copy-up.
(out_root / f"result_{task_id}.txt").write_text(f"{task_id}:{checksum}\n")
marker = out_root / "shared_marker.txt"
marker.write_text(f"written-by-{task_id}\n")
assert marker.read_text().strip() == f"written-by-{task_id}"
"""


def generate_python_tree(root: Path, n_modules: int) -> None:
    """Create a realistic multi-package Python tree for import + write benchmarking."""
    pkg = root / "benchpkg"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text('"""Synthetic benchmark package."""\n')
    for sub in range(10):
        sub_dir = pkg / f"sub_{sub}"
        sub_dir.mkdir(exist_ok=True)
        (sub_dir / "__init__.py").write_text("")
    for idx in range(n_modules):
        sub_dir = pkg / f"sub_{idx % 10}"
        body = [
            f"CONST_{idx} = {idx * 17 + 3}",
            f"TABLE_{idx} = {{{', '.join(f'{k}: {k * k}' for k in range(16))}}}",
            "",
            "def compute(x: int) -> int:",
            f"    acc = CONST_{idx} + TABLE_{idx}.get(x & 15, 0)",
            "    for step in range(4):",
            "        acc = (acc * 31 + x + step) & 0xFFFF",
            "    return acc",
            "",
        ]
        (sub_dir / f"mod_{idx:04d}.py").write_text("\n".join(body))
    (root / "shared_marker.txt").write_text("base-marker\n")


def wait_for_mount(
    proc: subprocess.Popen,
    mountpoint: Path,
    ready_file: str,
    stderr_file,
    timeout: float = 30.0,
) -> None:
    deadline = time.monotonic() + timeout
    target = mountpoint / ready_file
    while not target.exists():
        if proc.poll() is not None:
            stderr_file.flush()
            stderr_file.seek(0)
            stderr = stderr_file.read().decode("utf-8", "replace")
            raise RuntimeError(f"ratarmount exited early ({proc.returncode}): {stderr.strip()}")
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out waiting for FUSE mount at {mountpoint}")
        time.sleep(0.02)


@contextmanager
def ro_fuse_mount(ratarmount_bin: str, archive: Path, mountpoint: Path, ready_file: str):
    mountpoint.mkdir(parents=True, exist_ok=True)
    fuse_opts = f"uid={os.geteuid()},gid={os.getegid()}"
    with tempfile.TemporaryFile() as stderr_file:
        proc = subprocess.Popen(
            [ratarmount_bin, "-f", "--passthrough", "off", "-o", fuse_opts, str(archive), str(mountpoint)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
        )
        try:
            wait_for_mount(proc, mountpoint, ready_file, stderr_file)
            yield mountpoint
        finally:
            unmounter = "fusermount3" if shutil.which("fusermount3") else "fusermount"
            subprocess.run(
                [unmounter, "-u", "-z", str(mountpoint)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def probe_kernel_overlay(ratarmount_bin: str, probe_dir: Path) -> None:
    if not sys.platform.startswith("linux"):
        raise Skip("kernel overlay-run requires Linux")
    res = subprocess.run(
        [ratarmount_bin, "overlay-run", "--lower", str(probe_dir), "--", "true"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode != 0:
        raise Skip(f"unprivileged kernel overlayfs unavailable: {res.stderr.strip()}")


def pack_shard(ratarmount_bin: str, src: Path, out_dir: Path, pyc_mode: str | None) -> Path:
    argv = [ratarmount_bin, "shard", str(src), "-o", str(out_dir), "--size", "1G"]
    env = None
    if pyc_mode is not None:
        argv.append(f"--precompile-python={pyc_mode}")
        # Ensure compiled .pyc bytecode tags match the exact Python interpreter running the benchmark.
        env = os.environ.copy()
        env["RATARMOUNT_PYTHON"] = sys.executable
    command(argv, env=env)
    return out_dir / "shard-000000.tar.zst"


def run_benchmark(r, work: Path) -> None:
    args = r.args
    ratarmount_bin = binary()
    python_bin = sys.executable

    src_tree = work / "python-src"
    generate_python_tree(src_tree, args.modules)

    plain_archive = pack_shard(ratarmount_bin, src_tree, work / "shards-plain", pyc_mode=None)
    pyc_archive = pack_shard(ratarmount_bin, src_tree, work / "shards-pyc", pyc_mode=args.pyc_mode)

    summary = []

    def measure(case_name: str, fn, note: str) -> None:
        for _ in range(args.runs):
            start = time.perf_counter()
            latencies = parallel(fn, range(args.tasks), args.workers)
            wall = time.perf_counter() - start
            mean_task = sum(latencies) / len(latencies)
            r.emit(
                case_name,
                seconds=round(wall, 6),
                value=round(mean_task, 6),
                unit="seconds/task",
                items=args.tasks,
                workers=args.workers,
                note=f"modules={args.modules}; {note}",
            )
            summary.append((case_name, wall, mean_task))

    # Case 1: Plain extracted directory (direct host tree read + per-task scratch directory).
    def case_plain():
        def one(task_id: int) -> float:
            t0 = time.perf_counter()
            with tempfile.TemporaryDirectory(dir=work, prefix=f"plain-{task_id}-") as td:
                td_path = Path(td)
                env = os.environ.copy()
                env["BENCH_MODULES"] = str(args.modules)
                env["BENCH_TASK_ID"] = str(task_id)
                env["BENCH_WRITE_DIR"] = str(td_path)
                subprocess.run(
                    [python_bin, "-I", "-B", "-c", WORKLOAD_CODE],
                    cwd=src_tree,
                    env=env,
                    check=True,
                )
            return time.perf_counter() - t0

        measure("plain-extracted", one, "direct host tree + per-task scratch (-B, no .pyc writes)")

    r.case("plain-extracted", case_plain)

    # Case 2: Per-task `ratarmount -w` FUSE mount (mount -> run -> unmount per task).
    def case_per_task_fuse():
        fuse_available()
        unmounter = "fusermount3" if shutil.which("fusermount3") else "fusermount"

        def one(task_id: int) -> float:
            t0 = time.perf_counter()
            with tempfile.TemporaryDirectory(dir=work, prefix=f"per-task-{task_id}-") as td:
                td_path = Path(td)
                ovl = td_path / "ovl"
                mnt = td_path / "mnt"
                ovl.mkdir()
                mnt.mkdir()
                with tempfile.TemporaryFile() as stderr_file:
                    proc = subprocess.Popen(
                        [
                            ratarmount_bin,
                            "-f",
                            "--passthrough",
                            "off",
                            "-w",
                            str(ovl),
                            "--overlay-durability=relaxed",
                            str(plain_archive),
                            str(mnt),
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_file,
                    )
                    try:
                        wait_for_mount(proc, mnt, "shared_marker.txt", stderr_file)
                        env = os.environ.copy()
                        env["BENCH_MODULES"] = str(args.modules)
                        env["BENCH_TASK_ID"] = str(task_id)
                        subprocess.run(
                            [python_bin, "-I", "-c", WORKLOAD_CODE],
                            cwd=mnt,
                            env=env,
                            check=True,
                        )
                    finally:
                        subprocess.run(
                            [unmounter, "-u", "-z", str(mnt)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
            return time.perf_counter() - t0

        measure("per-task-ratarmount-w", one, "one ratarmount -w FUSE daemon per task")

    if not args.skip_per_task_fuse:
        r.case("per-task-ratarmount-w", case_per_task_fuse)

    # Case 3: Shared RO `ratarmount` FUSE mount + per-task `ratarmount overlay-run` (no precompiled .pyc).
    def case_shared_ro_overlay():
        fuse_available()
        probe_kernel_overlay(ratarmount_bin, src_tree)
        ro_mnt = work / "ro-mnt-plain"
        with ro_fuse_mount(ratarmount_bin, plain_archive, ro_mnt, "shared_marker.txt"):
            def one(task_id: int) -> float:
                t0 = time.perf_counter()
                env = os.environ.copy()
                env["BENCH_MODULES"] = str(args.modules)
                env["BENCH_TASK_ID"] = str(task_id)
                subprocess.run(
                    [
                        ratarmount_bin,
                        "overlay-run",
                        "--lower",
                        str(ro_mnt),
                        "--tmpfs",
                        "256m",
                        "--",
                        python_bin,
                        "-I",
                        "-c",
                        WORKLOAD_CODE,
                    ],
                    env=env,
                    check=True,
                )
                return time.perf_counter() - t0

            measure(
                "shared-ro-kernel-overlay",
                one,
                "single shared RO FUSE mount + overlay-run (tmpfs, userxattr,volatile); no .pyc",
            )

    r.case("shared-ro-kernel-overlay", case_shared_ro_overlay)

    # Case 4: Shared RO `ratarmount` FUSE mount + per-task `ratarmount overlay-run` + PEP 552 .pyc.
    def case_shared_ro_overlay_pyc():
        fuse_available()
        probe_kernel_overlay(ratarmount_bin, src_tree)
        ro_mnt = work / "ro-mnt-pyc"
        with ro_fuse_mount(ratarmount_bin, pyc_archive, ro_mnt, "shared_marker.txt"):
            def one(task_id: int) -> float:
                t0 = time.perf_counter()
                env = os.environ.copy()
                env["BENCH_MODULES"] = str(args.modules)
                env["BENCH_TASK_ID"] = str(task_id)
                subprocess.run(
                    [
                        ratarmount_bin,
                        "overlay-run",
                        "--lower",
                        str(ro_mnt),
                        "--tmpfs",
                        "256m",
                        "--",
                        python_bin,
                        "-I",
                        "-c",
                        WORKLOAD_CODE,
                    ],
                    env=env,
                    check=True,
                )
                return time.perf_counter() - t0

            measure(
                "shared-ro-kernel-overlay-pyc",
                one,
                f"single shared RO FUSE mount + overlay-run + --precompile-python={args.pyc_mode}",
            )

    r.case("shared-ro-kernel-overlay-pyc", case_shared_ro_overlay_pyc)

    if summary:
        print("\nShared-RO Kernel Overlay Summary:", file=sys.stderr)
        for name, wall, mean_task in summary:
            print(f"  {name:30s}  wall={wall:7.3f}s  mean={mean_task*1000:7.1f} ms/task", file=sys.stderr)


if __name__ == "__main__":
    p = parser(__doc__)
    p.add_argument("--tasks", type=positive, default=16, help="total isolated tasks to run")
    p.add_argument("--workers", type=positive, default=8, help="concurrent task workers")
    p.add_argument("--modules", type=positive, default=150, help="number of Python modules to import per task")
    p.add_argument(
        "--pyc-mode",
        choices=["checked-hash", "unchecked-hash"],
        default="checked-hash",
        help="PEP 552 mode for --precompile-python (default: checked-hash; use unchecked-hash only for immutable RO trees)",
    )
    p.add_argument("--skip-per-task-fuse", action="store_true", help="skip the slower per-task ratarmount -w case")
    sys.exit(main("shared-overlay", p.parse_args(), run_benchmark))
