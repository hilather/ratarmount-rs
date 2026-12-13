"""Read indexed archives, supervise CLI mounts and publish indexes.

All blocking native operations release the GIL. An Archive may be shared by
threads and perform Session I/O concurrently. Closing prevents new operations
while in-flight work finishes.
"""
from __future__ import annotations

import builtins
import collections
import heapq
import io
import mmap as _mmap
import operator
import os
import posixpath
import threading
from typing import BinaryIO, Iterable, Iterator, Literal, Optional, Union, cast

from . import _native
from ._native import BadPassword, Entry, MemberNotFound, NotMappable, RatarmountError, split_url
from ._process import Mount, _is_url, mount
from ._publish import ArchiveIndex, PublishedIndex, publish_index

__all__ = [
    "Archive", "Entry", "open", "split_url", "RatarmountError",
    "MemberNotFound", "BadPassword", "NotMappable",
    "Mount", "mount", "PublishedIndex", "publish_index",
]

Path = Union[str, os.PathLike[str]]


def _path(path: Path) -> str:
    return os.fsdecode(os.fspath(path))


class Archive:
    """An indexed archive, owned until close() or context manager exit.

    Use open() to construct an Archive. Entries have archive-relative paths
    starting with '/'. mtime is Unix seconds, or None on cheap listing pages;
    stat() requests complete metadata.
    """

    _MMAP_CACHE_MAX = 64

    def __init__(self, native: _native.Archive, source=None, process_options=None) -> None:
        self._native = native
        self._source = source
        self._process_options = process_options or {}
        self._mmaps: collections.OrderedDict[str, _mmap.mmap] = collections.OrderedDict()
        self._mmap_lock = threading.Lock()
        self._closed = False
        self._mmap_cache_max = self._MMAP_CACHE_MAX

    @property
    def index(self) -> ArchiveIndex:
        """Publish a validated index with archive.index.publish(destination)."""
        self._check_open()
        return ArchiveIndex(self)

    def mount(self, mountpoint: Path, **opts) -> Mount:
        """Supervise a separate CLI mount using this Archive's source/options."""
        self._check_open()
        if self._source is None:
            raise ValueError("mount requires an Archive created by ratarmount_rs.open")
        return mount(self._source, mountpoint, **(self._process_options | opts))

    @property
    def closed(self) -> bool:
        """Whether close() has released this archive's Session reference."""
        return self._closed or self._native.closed

    def _check_open(self) -> None:
        if self.closed:
            raise ValueError("archive is closed")

    def ls(self, path: str = "/") -> list[Entry]:
        """List all immediate children using keyset pages, without duplicates."""
        return self._native.ls(path)

    def stat(self, path: str) -> Entry:
        """Return complete metadata or raise MemberNotFound."""
        return self._native.stat(path)

    def read(self, path: str, offset: int = 0, size: int = -1) -> bytes:
        """Read bytes from offset; size=-1 reads to EOF, size=0 reads nothing.

        Negative offsets or sizes below -1 raise ValueError. Reads beyond EOF
        return b''; reads extending past EOF return the remaining bytes.
        """
        return self._native.read(path, offset, size)

    def read_into(self, path: str, buffer: object, offset: int = 0) -> int:
        """Read bytes from offset into a C-contiguous writable buffer object.

        v1 supported inputs:
        - path: str archive member path (missing -> MemberNotFound, directory -> IsADirectoryError).
        - buffer: any C-contiguous writable Python buffer-protocol object
          (bytearray, writable memoryview/slice, numpy.ndarray, torch.Tensor,
          array.array, writable mmap). Non-buffers or read-only buffers raise
          TypeError; non-C-contiguous buffers raise ValueError.
        - offset: non-negative int (bool raises TypeError; < 0 raises ValueError).

        Streams in bounded Rust-owned chunks with the GIL released during I/O
        and returns the number of bytes written.
        """
        if isinstance(offset, bool):
            raise TypeError("offset must be an int, not bool")
        offset = operator.index(offset)
        return self._native.read_into(path, buffer, offset)

    def open(self, path: str) -> BinaryIO:
        """Open a readable, seekable binary stream with its own file position.

        The stream keeps a persistent native reader handle across sequential
        reads so compressed archives keep decode-ahead state hot. The parent
        Archive must remain open. Closing this file leaves the Archive open.
        Blocking reads release the GIL.
        """
        handle = self._native.open_member(path)
        return cast(BinaryIO, _MemberFile(self, path, handle))

    def mmap(self, path: str, *, allow_mutable: bool = False) -> memoryview:
        """Map a local contiguous payload read-only without copying.

        Reuses a bounded LRU cache (up to 64 entries) of read-only whole-file
        mmaps per backing file path on this Archive and returns a memoryview
        sliced to the exact member range. Unsupported members (compressed,
        remote, split, recursive, sparse, generated, directories, symlinks)
        raise NotMappable; use read() or read_into() for those members.

        Safety (SIGBUS hazard):
        - Immutable archive/tensor containers (plain TAR, .safetensors, .gguf)
          are mappable by default (allow_mutable=False).
        - Mutable local sources (local folders and plain single files) are
          refused by default with NotMappable because truncating a mapped file
          triggers SIGBUS and terminates the Python interpreter. Pass
          allow_mutable=True only when you guarantee the backing file will not
          be truncated or modified for the entire lifetime of the mapping.
        """
        if not isinstance(allow_mutable, bool):
            raise TypeError("allow_mutable must be a bool")
        file, offset, length = self._native.extent(path, allow_mutable=allow_mutable)
        key = os.fspath(file)
        evicted: list[_mmap.mmap] = []
        with self._mmap_lock:
            if self._closed or self._native.closed:
                raise ValueError("archive is closed")
            mapping = self._mmaps.get(key)
            if mapping is not None and not mapping.closed:
                self._mmaps.move_to_end(key)
            else:
                with builtins.open(key, "rb") as backing:
                    size = os.fstat(backing.fileno()).st_size
                    if size == 0:
                        if length == 0 and offset == 0:
                            return memoryview(b"")
                        raise NotMappable("backing file is empty; use read() instead")
                    mapping = _mmap.mmap(backing.fileno(), 0, access=_mmap.ACCESS_READ)
                self._mmaps[key] = mapping
                self._mmaps.move_to_end(key)
                while len(self._mmaps) > self._mmap_cache_max:
                    _, old = self._mmaps.popitem(last=False)
                    evicted.append(old)
            if offset + length > len(mapping):
                raise NotMappable(
                    "backing file is shorter than the member extent; use read() instead"
                )
            view = memoryview(mapping)[offset:offset + length]
        for old in evicted:
            if not old.closed:
                try:
                    old.close()
                except BufferError:
                    pass
        return view

    def iter(
        self, prefix: str = "/", order: Literal["archive", "name"] = "archive"
    ) -> Iterator[Entry]:
        """Iterate regular payloads recursively under a component path prefix.

        Archive order uses bounded offset keyset pages and requires a disk SQL
        catalog. It excludes directories, links and generated entries. Name
        order walks directory listings and includes regular-file hardlinks.
        """
        self._check_open()
        if order not in ("archive", "name"):
            raise ValueError("order must be 'archive' or 'name'")
        prefix = posixpath.normpath("/" + prefix.lstrip("/"))
        return self._iter_entries(prefix, order)

    def _iter_entries(self, prefix: str, order: str) -> Iterator[Entry]:
        if order == "archive":
            cursor = None
            while True:
                entries, cursor = self._native.offset_page(cursor)
                for entry in entries:
                    if prefix == "/" or entry.path == prefix or entry.path.startswith(prefix + "/"):
                        self._check_open()
                        yield entry
                if cursor is None:
                    return
        else:
            first = self.stat(prefix)
            if not first.is_dir:
                if first.is_file:
                    yield first
                return
            pending = [(entry.path, entry) for entry in self.ls(prefix)]
            heapq.heapify(pending)
            while pending:
                _, entry = heapq.heappop(pending)
                self._check_open()
                if entry.is_dir:
                    for child in self.ls(entry.path):
                        heapq.heappush(pending, (child.path, child))
                elif entry.is_file:
                    yield entry

    def extract(
        self, members: Iterable[str], dest: Path, *, existing: Literal["skip", "replace"] = "skip"
    ) -> None:
        """Stream selected members into dest; an empty iterable extracts all.

        Skip preserves existing paths. Replace overwrites existing files.
        Unsafe member paths and symlink directory escapes are rejected.
        """
        self._native.extract(list(members), os.fspath(dest), existing)

    def close(self) -> None:
        """Release the Session and cached mmaps, idempotently; new operations raise ValueError.

        Existing mmap views remain valid while their backing file is unchanged.
        """
        with self._mmap_lock:
            self._closed = True
            mmaps = list(self._mmaps.values())
            self._mmaps.clear()
        self._native.close()
        for mapping in mmaps:
            if not mapping.closed:
                try:
                    mapping.close()
                except BufferError:
                    # Caller still holds an exported memoryview; Python will
                    # unmap the backing mmap once all views are released.
                    pass
        self._process_options.pop("password", None)

    def __enter__(self) -> Archive:
        self._check_open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class _MemberFile(io.RawIOBase):
    """Binary archive stream backed by a persistent native MemberHandle."""

    def __init__(self, archive: Archive, path: str, handle: _native.MemberHandle) -> None:
        super().__init__()
        self._archive = archive
        self._handle = handle
        self.name = path
        self.mode = "rb"

    def _check(self) -> None:
        self._checkClosed()
        self._archive._check_open()

    def readable(self) -> bool:
        self._check()
        return True

    def seekable(self) -> bool:
        self._check()
        return True

    def writable(self) -> bool:
        self._check()
        return False

    def read(self, size: int = -1) -> bytes:
        self._check()
        size = -1 if size is None else operator.index(size)
        if size < 0:
            size = -1
        return self._handle.read(size)

    def readinto(self, buffer: object) -> int:
        self._check()
        return self._handle.readinto(buffer)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        self._check()
        return self._handle.seek(operator.index(offset), operator.index(whence))

    def tell(self) -> int:
        self._check()
        return self._handle.tell()

    def close(self) -> None:
        self._handle.close()
        super().close()


def open(
    path_or_url: Path, *, password: Optional[str] = None,
    index: Optional[Path] = None, recursive: bool = False, parallelization: int = 1,
    recreate: Optional[Literal["if_invalid", "never", "always"]] = None,
    read_only: bool = False,
) -> Archive:
    """Open a local archive or any URL scheme supported by Session.

    v1 supported inputs:
    - path_or_url: str or os.PathLike[str] (local path or supported URL).
    - password: Optional[str] for encrypted archives.
    - index: None, 'temp', 'sidecar', or an explicit non-empty filesystem path.
      When recreate='never' or read_only=True, index=None defaults to 'sidecar'
      and index='temp' raises ValueError.
    - recursive: bool (default False) enables nested archives.
    - parallelization: int in [0, 2**32-1] (0 uses available CPUs; default 1).
    - recreate: None or one of 'if_invalid', 'never', 'always'.
    - read_only: bool (default False). Shorthand for recreate='never'; passing
      read_only=True with recreate='if_invalid' or recreate='always' raises
      ValueError.

    SQLite immutable=1 contract (recreate='never' / read_only=True):
    Opening a prepared sidecar index with recreate='never' or read_only=True
    uses SQLite `immutable=1` lock-free mode for high-concurrency multi-worker
    reads (e.g. PyTorch DataLoader workers). SQLite skips file locking in this
    mode, so NO process may rewrite, replace, or checkpoint the sidecar file
    while any Archive holds it open (violating this contract causes undefined
    results or errors). Archive-vs-sidecar tarstats identity and open-time
    sidecar stat identity are verified on open, failing closed with
    RatarmountError on mismatch.
    """
    if password is not None and not isinstance(password, str):
        raise TypeError("password must be str or None")
    if not isinstance(recursive, bool):
        raise TypeError("recursive must be a bool")
    if not isinstance(read_only, bool):
        raise TypeError("read_only must be a bool")
    if recreate is not None and not isinstance(recreate, str):
        raise TypeError("recreate must be None or one of 'if_invalid', 'never', 'always'")
    if isinstance(parallelization, bool):
        raise TypeError("parallelization must be an int, not bool")
    parallelization = operator.index(parallelization)
    if parallelization < 0 or parallelization > 2**32 - 1:
        raise ValueError("parallelization must be between 0 and 2**32-1")
    source = split_url(_path(path_or_url))
    if not _is_url(source) and not source.lower().startswith("restic:"):
        source = os.path.abspath(source)
    return Archive(_native.open(
        source, password=password,
        index=None if index is None else _path(index),
        recursive=recursive, parallelization=parallelization,
        recreate=recreate, read_only=read_only,
    ), source, {"password": password, "recursive": recursive, "parallelization": parallelization})
