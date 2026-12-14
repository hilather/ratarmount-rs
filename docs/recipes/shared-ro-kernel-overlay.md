# Shared Read-Only FUSE + Per-Task Linux Kernel OverlayFS (`overlay-run`) + Warmed `.pyc`

When running dozens or hundreds of isolated evaluation, build, or AI-agent tasks
against the same archived repository or Python environment (for example,
370-task Python/pandas/matplotlib suites), mounting a separate writable
`ratarmount -w` FUSE daemon per task pays three recurring costs:

1. **Cold per-mount caches**: each FUSE mount starts with an empty kernel
   dentry, negative-dentry, inode, and page cache and decompresses the same hot
   archive frames independently.
2. **Per-task daemon overhead**: every task spawns and tears down a FUSE
   process, allocates daemon memory, and routes every temporary write/copy-up
   through userspace FUSE round-trips.
3. **Python bytecode invalidation storms**: archive/git/overlay `mtime`
   differences cause CPython to discard timestamp-based `.pyc` files, stat and
   re-parse thousands of `.py` files, and copy up `__pycache__/*.pyc` files into
   every task's writable layer.

On Linux 5.11+, you can eliminate all three bottlenecks **without root** by
combining:

1. **One shared read-only `ratarmount` FUSE mount** for the archive.
2. **Per-task Linux kernel `overlayfs` via `ratarmount overlay-run`** using
   unprivileged user + mount namespaces (`userxattr,volatile`) over a private
   `tmpfs` upper layer.
3. **PEP 552 hash-based `.pyc` bytecode** packed directly into the archive via
   `ratarmount shard --precompile-python` (safe `checked-hash` by default, or
   explicit `--precompile-python=unchecked-hash` for immutable read-only trees).

---

## Step 1: Pack the archive with PEP 552 hash-based `.pyc` files

`ratarmount shard --precompile-python` compiles `.py` files into a temporary
staging tree and packs their PEP 3147 `__pycache__/*.pyc` files into the shard
**without mutating the source directory**:

```sh
# Safe default (`checked-hash`): validates source hashes so edits to `.py` files
# in writable overlays are always respected.
ratarmount shard ./my-python-env -o ./shards --precompile-python

# Explicit opt-in for strictly immutable read-only environments (`--read-only`):
ratarmount shard ./my-python-env -o ./shards --precompile-python=unchecked-hash
```

The default invalidation mode for bare `--precompile-python` is **`checked-hash`**
(you can also pass `--precompile-python=unchecked-hash` or
`--precompile-python=timestamp --keep-metadata`).

### Choosing between `checked-hash` (default) and `unchecked-hash` (read-only opt-in)

PEP 552 defines three `.pyc` header modes (stored in bytes `4..8`, little-endian
`bit_field`):

| Mode | `bit_field` | Behavior on `import` |
| --- | --- | --- |
| `timestamp` | `0` | Stats `.py`, compares `mtime` and size; fails whenever archive/overlay `mtime` differs (such as deterministic `--mtime 0` shards). Requires `--keep-metadata`. |
| `checked-hash` (default) | `3` | Validates the `.py` source hash on import. Works with normalized `--mtime 0` shards, avoids bytecode recompilation / `__pycache__` copy-up when `.py` is unchanged, AND safely sees edits to `.py` files in writable overlays. |
| `unchecked-hash` (read-only opt-in) | `1` | Trusts the `.pyc` directly without reading or hashing `.py`, and never triggers `__pycache__` copy-up writes. **Only valid for immutable `--read-only` trees that are never modified** — edits to `.py` files in a writable overlay will silently be ignored! |

Because `ratarmount shard` normalizes archive timestamps (`--mtime 0` by
default), hash-based `.pyc` files avoid the timestamp invalidation storm across
tasks. Use the default `checked-hash` whenever tasks might edit `.py` files in a
writable overlay; opt into `--precompile-python=unchecked-hash` only for
strictly read-only shared environments (such as a read-only Python venv mounted
with `ratarmount overlay-run --read-only`).

---

## Step 2: Mount ONE shared read-only `ratarmount` FUSE instance

Start a single read-only FUSE mount that all tasks share. Pass
`-o "uid=$(id -u),gid=$(id -g)"` when mounting normalized (`uid=0`) shards so
that non-root tasks own the lower files and can copy-up / modify them in place:

```sh
mkdir -p ./ro-env
ratarmount -o "uid=$(id -u),gid=$(id -g)" ./shards/shard-000000.tar.zst ./ro-env
```

Every task now shares **one warm kernel dentry, negative-dentry, inode, and page
cache** on `./ro-env`. Once the first task warms the hot Python/data frames,
subsequent tasks hit the kernel VFS/page cache directly — especially when paired
with ratarmount's immutable read-only FUSE TTLs and multi-threaded FUSE request
handling.

---

## Step 3: Run a worker pool or isolated tasks with `ratarmount overlay-run`

### Shared read-only overlay for a worker pool (plain-folder speed, zero FUSE ioctl overhead)

When your tasks treat the mounted environment as read-only (for example, a
shared Python virtualenv/conda tree read by a pool of workers or nested `bwrap`
sandboxes that already write to their own scratch directories), mount ONE shared
**read-only** kernel `overlayfs` inside the harness namespace with `--read-only`
and `--keep-cwd`:

```sh
ratarmount overlay-run --read-only --keep-cwd --lower "$MNT" -- \
  python3 worker_pool.py --root "$RATARMOUNT_OVERLAY_DIR"
```

Why this is a huge win on Linux:

- **Plain-folder speed**: in 370-task BigCodeBench runs, a shared read-only
  kernel overlay over a single RO `ratarmount` FUSE mount matched a fully
  extracted plain folder (`275–277 s` vs `269–274 s` at 4 workers; `251 s` vs
  `247 s` serial) while using 3.3× less disk and running 35–44% faster than
  Docker.
- **Zero FUSE round-trips once warm — including `TCGETS` ioctls**: Linux
  `overlayfs` caches dentries, negative dentries, inodes, and pages in the
  kernel and handles `isatty()` / `TCGETS` checks directly without forwarding
  ioctls to the FUSE daemon.
- **Zero `tmpfs`, `upperdir`, or `workdir` overhead**: `--read-only` mounts
  with `MS_RDONLY` (automatically padding a single `--lower` with an ephemeral
  empty lower dir as required by Linux `overlayfs`, and removing it on exit).
- **Stays in your project directory**: `--keep-cwd` keeps the harness's current
  working directory intact while exporting the warm read-only overlay path in
  `$RATARMOUNT_OVERLAY_DIR` (or a custom `--env-var` / `--mount-point`).

Use **`--read-only`** when tasks only read the archived environment (e.g. shared
runtime/venv + `bwrap` or per-task temp working dirs). Use the **default
writable `--tmpfs` or `--upper`** mode below when tasks need to create, modify,
or delete files inside the mounted tree itself.

### Writable per-task isolated overlay (`--tmpfs` default or `--upper`)

Launch each task inside its own private unprivileged writable kernel `overlayfs`:

```sh
ratarmount overlay-run \
  --lower ./ro-env \
  --tmpfs 512m \
  -- pytest -q
```

Under the hood, `ratarmount overlay-run` (Linux 5.11+, no root or `sudo` needed):

1. `fork()`s a child and enters a private user + mount namespace
   (`unshare(CLONE_NEWUSER | CLONE_NEWNS)`).
2. Writes `"deny"` to `/proc/self/setgroups` and identity-maps your exact
   non-root UID and GID (`<uid> <uid> 1`, `<gid> <gid> 1`) so tools like
   `pytest`, `pip`, `git`, and `cargo` still see your real non-root user rather
   than UID 0.
3. Sets mount propagation private (`MS_REC | MS_PRIVATE`), mounts a private
   `tmpfs` (default `512m`), and mounts Linux kernel `overlayfs` directly via
   `mount(2)` with **`userxattr,volatile`**:
   - **`userxattr`**: stores overlayfs whiteout/opaque metadata in `user.overlay.*`
     xattrs instead of root-only `trusted.overlay.*`, enabling unprivileged
     mounts on Linux 5.11+.
   - **`volatile`**: enabled by default for ephemeral `--tmpfs` overlays to skip
     `syncfs` on mount/unmount (automatically falls back if an older kernel
     returns `EINVAL`; disable with `--no-volatile`). Persistent `--upper`
     directories omit `volatile` by default for durability (opt in explicitly
     with `--volatile` if desired).
4. Exports `RATARMOUNT_OVERLAY_DIR=<merged>` (customizable via `--env-var`),
   `chdir`s into `<merged>` (or `<merged>/<REL>` with `--chdir`), sets
   `PR_SET_NO_NEW_PRIVS`, and calls `execve` (dropping user-namespace
   capabilities).

### Performance and lifecycle properties

- **~0.3 ms setup**: a handful of kernel syscalls, no FUSE daemon startup.
- **~0 ms automatic teardown (even on `SIGKILL`)**: when the task process tree
  exits, the kernel automatically destroys its mount namespace and reclaims both
  the `overlayfs` and private `tmpfs` mounts with zero leftover mounts.
- **~0 MiB daemon RAM per task**: all N tasks share the single read-only
  `ratarmount` daemon.
- **Native kernel writes**: all writes, temp files, build artifacts, and
  whiteouts run at native `tmpfs` / host-filesystem speed with zero FUSE
  round-trips.

### Capturing persistent changes with `--upper`

To inspect or retain a task's modifications after exit (for example, to import
the upperdir with `ratarmount overlay import-upperdir` or run `diff`), pass a
host directory via `--upper`:

```sh
ratarmount overlay-run \
  --lower ./ro-env \
  --upper ./task-42-upper \
  -- python3 run_task.py
```

`overlay-run` disables `volatile` by default for `--upper` and automatically
creates and cleans up a sibling `workdir` on the same filesystem as `--upper`
(as required by Linux `overlayfs`).

### Stacking multiple read-only lowers

Pass `--lower` multiple times (first has highest priority, matching Linux
`overlayfs` `lowerdir=L1:L2`):

```sh
ratarmount overlay-run \
  --lower ./repo-ro-mnt \
  --lower ./venv-ro-mnt \
  --chdir src \
  -- pytest -q
```

---

## Benchmarking on your machine

Run the included benchmark comparing plain extracted directories, per-task
`ratarmount -w`, shared RO FUSE + `overlay-run`, and shared RO FUSE +
`overlay-run` + `--precompile-python` (defaults to safe `checked-hash`; pass
`--pyc-mode unchecked-hash` to benchmark immutable read-only `.pyc` mode):

```sh
RATARMOUNT_BIN=./target/release/ratarmount \
  python3 benchmarks/ai/shared-overlay.py --tasks 16 --workers 8 --modules 150
```

## Host requirements and troubleshooting

- **Linux 5.11+** with unprivileged user namespaces enabled
  (`kernel.unprivileged_userns_clone=1` on kernels with that sysctl, and
  unprivileged userns permitted by AppArmor/seccomp).
- **Ubuntu 24.04+ AppArmor userns restriction**: Ubuntu 24.04 restricts
  unprivileged user namespaces by default via AppArmor. Enable them with
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (or install
  an AppArmor profile granting `userns` to `ratarmount`). In CI lanes where
  real-kernel tests must not silently skip, set
  `RATARMOUNT_REQUIRE_KERNEL_OVERLAY_TESTS=1`.
- **Non-Linux hosts (macOS/BSD/Windows)**: `ratarmount overlay-run` exits with a
  clear error; use `ratarmount -w` / `--overlay-tmpfs` or `ratarmount sandbox`
  instead.
- **Teardown of the shared RO mount**: when all tasks finish, unmount the single
  shared mount with `ratarmount -u ./ro-env`.
