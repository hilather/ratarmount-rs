//! Native Session operations. Blocking work and final Session drops run detached.

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pyo3::exceptions::{
    PyException, PyImportError, PyIsADirectoryError, PyKeyError, PyTypeError, PyValueError,
};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyDict, PyMemoryView, PySlice, PyType};
use ratarmount_index::checked_open::{self, InstallStatus, Witness};
use ratarmount_session::{
    is_dir_mode, DirCursor, DirEnt, Error, ExtractRequest, IndexPolicy, OffsetCursor, OpenRequest,
    Overwrite, ParallelizationSpec, RangeReader, Recreate, Session,
};
use secrecy::SecretString;

/// CPython `PyBUF_READ` flag for `PyMemoryView_FromMemory` (stable across Python 3.x).
const PY_BUF_READ: std::ffi::c_int = 0x100;

/// Cap upfront buffer pre-allocation on a single `read()` (16 MiB).
const READ_PREALLOC_CAP: usize = 16 * 1024 * 1024;

/// Bounded Rust-side streaming chunk size for `read_into` / `MemberHandle::readinto` (512 KiB).
const READ_INTO_CHUNK: usize = 512 * 1024;

/// Ensures a Python `memoryview` export is released even on early return.
struct ViewGuard<'py>(Bound<'py, PyAny>);

impl Drop for ViewGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.call_method0("release");
    }
}

/// Validated 1D writable byte view over any C-contiguous Python buffer object.
struct WritableByteView<'py> {
    _parent: ViewGuard<'py>,
    byte_view: ViewGuard<'py>,
    len: usize,
}

impl<'py> WritableByteView<'py> {
    fn new(buf: &Bound<'py, PyAny>) -> PyResult<Self> {
        let parent = ViewGuard(PyMemoryView::from(buf)?.into_any());
        if parent.0.getattr("readonly")?.extract::<bool>()? {
            return Err(PyTypeError::new_err(
                "read_into() requires a writable buffer",
            ));
        }
        if !parent.0.getattr("c_contiguous")?.extract::<bool>()? {
            return Err(PyValueError::new_err(
                "read_into() requires a C-contiguous buffer",
            ));
        }
        let byte_view = ViewGuard(parent.0.call_method1("cast", ("B",))?);
        let len = byte_view.0.len()?;
        Ok(Self {
            _parent: parent,
            byte_view,
            len,
        })
    }

    /// Copy `src` into `self[offset..offset + src.len()]` while holding the GIL,
    /// without allocating an intermediate `PyBytes`.
    fn copy_from_slice(&self, py: Python<'py>, offset: usize, src: &[u8]) -> PyResult<()> {
        let n = src.len();
        if n == 0 {
            return Ok(());
        }
        // SAFETY: `src` stays alive and unmodified while `src_view` is live,
        // `PY_BUF_READ` marks it read-only, and `src_view` is explicitly released
        // before returning.
        let src_ptr = unsafe {
            ffi::PyMemoryView_FromMemory(
                src.as_ptr().cast_mut().cast(),
                n as ffi::Py_ssize_t,
                PY_BUF_READ,
            )
        };
        let src_view = if src_ptr.is_null() {
            return Err(PyErr::fetch(py));
        } else {
            // SAFETY: non-null new reference returned by `PyMemoryView_FromMemory`.
            ViewGuard(unsafe { Bound::from_owned_ptr(py, src_ptr) })
        };
        let slice = PySlice::new(py, offset as isize, (offset + n) as isize, 1);
        let res = self.byte_view.0.set_item(slice, &src_view.0);
        drop(src_view);
        res
    }
}

pyo3::create_exception!(
    ratarmount_rs,
    RatarmountError,
    PyException,
    "Archive operation failed."
);
pyo3::create_exception!(
    ratarmount_rs,
    BadPassword,
    RatarmountError,
    "Password rejected or required."
);
pyo3::create_exception!(
    ratarmount_rs,
    NotMappable,
    RatarmountError,
    "Member has no contiguous local extent; use read()."
);

fn member_not_found_type<'py>(py: Python<'py>) -> PyResult<&'py Bound<'py, PyType>> {
    static TYPE: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    TYPE.get_or_try_init(py, || {
        let dict = PyDict::new(py);
        dict.set_item("__module__", "ratarmount_rs")?;
        dict.set_item("__doc__", "Archive member or source was not found.")?;
        py.get_type::<PyType>()
            .call1((
                "MemberNotFound",
                (
                    py.get_type::<PyKeyError>(),
                    py.get_type::<RatarmountError>(),
                ),
                dict,
            ))?
            .cast_into::<PyType>()
            .map(Bound::unbind)
            .map_err(Into::into)
    })
    .map(|ty| ty.bind(py))
}

fn to_py(err: Error) -> PyErr {
    match err {
        Error::NotFound => Python::attach(|py| match member_not_found_type(py) {
            Ok(ty) => PyErr::from_type(ty.clone(), "not found"),
            Err(err) => err,
        }),
        Error::BadPassword => BadPassword::new_err("password rejected or required"),
        Error::PathEscape(path) => {
            PyValueError::new_err(format!("member path escapes destination: {path}"))
        }
        Error::UnsupportedFormat(kind) => {
            RatarmountError::new_err(format!("unsupported format: {kind}"))
        }
        Error::CorruptIndex(detail) => {
            RatarmountError::new_err(format!("corrupt or mismatched index: {detail}"))
        }
        other => RatarmountError::new_err(other.to_string()),
    }
}

fn parse_recreate(recreate: Option<&str>, read_only: bool) -> PyResult<Recreate> {
    if read_only {
        return match recreate {
            None | Some("never") => Ok(Recreate::Never),
            Some("if_invalid") => Err(PyValueError::new_err(
                "read_only=True conflicts with recreate='if_invalid'; pass recreate='never' or omit recreate",
            )),
            Some("always") => Err(PyValueError::new_err(
                "read_only=True conflicts with recreate='always'",
            )),
            Some(_) => Err(PyValueError::new_err(
                "recreate must be 'if_invalid', 'never', or 'always'",
            )),
        };
    }
    match recreate {
        None | Some("if_invalid") => Ok(Recreate::IfInvalid),
        Some("never") => Ok(Recreate::Never),
        Some("always") => Ok(Recreate::Always),
        Some(_) => Err(PyValueError::new_err(
            "recreate must be 'if_invalid', 'never', or 'always'",
        )),
    }
}

fn validate_index_option(index: Option<&str>, recreate: Recreate) -> PyResult<()> {
    match index {
        Some("") => Err(PyValueError::new_err("index path must not be empty")),
        Some("temp") if matches!(recreate, Recreate::Never) => Err(PyValueError::new_err(
            "index='temp' cannot be combined with recreate='never' or read_only=True; \
             use index='sidecar' or an explicit prepared index path",
        )),
        _ => Ok(()),
    }
}

fn open_request(
    path: &str,
    password: Option<String>,
    index: Option<String>,
    recursive: bool,
    parallelization: u32,
    recreate: Recreate,
) -> OpenRequest {
    let (policy, explicit_index) = match index.as_deref() {
        None if matches!(recreate, Recreate::Never) => (IndexPolicy::Sibling, None),
        None | Some("temp") => (IndexPolicy::Temp, None),
        Some("sidecar") => (IndexPolicy::Sibling, None),
        Some(path) => (IndexPolicy::Explicit, Some(PathBuf::from(path))),
    };
    OpenRequest {
        source: crate::split_ratar_url(path),
        index: policy,
        explicit_index,
        extra_dirs: Vec::new(),
        password: password.map(SecretString::new),
        recursive,
        recursion_depth: None,
        parallelization: ParallelizationSpec::new(parallelization),
        recreate,
    }
}

/// Metadata for an archive entry. `mtime` is Unix seconds, or None on cheap pages.
#[pyclass(frozen, get_all, module = "ratarmount_rs")]
struct Entry {
    name: String,
    path: String,
    is_dir: bool,
    is_file: bool,
    is_symlink: bool,
    size: u64,
    mtime: Option<i64>,
    mode: u32,
}

impl From<DirEnt> for Entry {
    fn from(ent: DirEnt) -> Self {
        Self {
            name: ent.name,
            path: ent.path,
            is_dir: ent.is_dir,
            is_file: ent.mode & 0o170000 == 0o100000,
            is_symlink: ent.mode & 0o170000 == 0o120000,
            size: ent.size,
            mtime: ent.mtime,
            mode: ent.mode,
        }
    }
}

#[pyclass(frozen, module = "ratarmount_rs._native")]
struct Archive {
    // Only lifecycle changes are locked. I/O retains its own Session reference.
    session: Mutex<Option<Arc<Session>>>,
    closed_flag: Arc<AtomicBool>,
}

impl Archive {
    fn session(&self) -> PyResult<Arc<Session>> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| PyValueError::new_err("archive is closed"))
    }
}

impl Drop for Archive {
    fn drop(&mut self) {
        self.closed_flag.store(true, Ordering::Release);
        let session = self
            .session
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        Python::try_attach(move |py| py.detach(move || drop(session)));
    }
}

struct MemberState {
    /// Retains the parent `Session` while this handle is open so concurrent
    /// `Archive::close()` cannot drop backing resources mid-read.
    _session: Option<Arc<Session>>,
    reader: Option<RangeReader>,
    /// Logical stream position (may exceed `size` after seek past EOF).
    pos: u64,
    /// Known underlying reader offset, or `None` after an I/O error so the next
    /// read always re-seeks cleanly.
    reader_pos: Option<u64>,
    size: u64,
}

/// Persistent seekable native member reader backing Python's `_MemberFile`.
///
/// Keeps the underlying `ArchiveRead` (such as `ZstdFrameReader`) open across
/// sequential `read()` / `readinto()` calls instead of reopening per chunk.
#[pyclass(frozen, module = "ratarmount_rs._native")]
struct MemberHandle {
    state: Mutex<MemberState>,
    handle_closed: AtomicBool,
    archive_closed: Arc<AtomicBool>,
    size: u64,
}

impl MemberHandle {
    fn check_closed_fast(&self) -> PyResult<()> {
        if self.handle_closed.load(Ordering::Acquire) {
            return Err(PyValueError::new_err("I/O operation on closed file"));
        }
        if self.archive_closed.load(Ordering::Acquire) {
            return Err(PyValueError::new_err("archive is closed"));
        }
        Ok(())
    }

    fn check_open(&self, state: &MemberState) -> PyResult<()> {
        if self.handle_closed.load(Ordering::Acquire) || state.reader.is_none() {
            return Err(PyValueError::new_err("I/O operation on closed file"));
        }
        if self.archive_closed.load(Ordering::Acquire) {
            return Err(PyValueError::new_err("archive is closed"));
        }
        Ok(())
    }

    /// Position `state.reader` at `state.pos` if needed, resetting `reader_pos`
    /// to `None` on any error.
    fn ensure_positioned(state: &mut MemberState, need_cap: u64) -> PyResult<()> {
        let available = state.size.saturating_sub(state.pos);
        let reader = state
            .reader
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("I/O operation on closed file"))?;
        if state.reader_pos != Some(state.pos) || reader.remaining() < need_cap {
            if let Err(e) = reader.seek_member(state.pos, available) {
                state.reader_pos = None;
                return Err(RatarmountError::new_err(e.to_string()));
            }
            state.reader_pos = Some(state.pos);
        }
        Ok(())
    }

    fn read_chunk_locked(&self, state: &mut MemberState, dst: &mut [u8]) -> PyResult<usize> {
        self.check_open(state)?;
        if dst.is_empty() || state.pos >= state.size {
            return Ok(0);
        }
        let available = state.size - state.pos;
        let to_read = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(dst.len());
        if to_read == 0 {
            return Ok(0);
        }
        Self::ensure_positioned(state, to_read as u64)?;
        let reader = state
            .reader
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("I/O operation on closed file"))?;
        let mut filled = 0usize;
        while filled < to_read {
            match reader.read(&mut dst[filled..to_read]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    // Underlying stream position is unknown after an error; force
                    // a re-seek on the next read without advancing `state.pos`.
                    state.reader_pos = None;
                    return Err(RatarmountError::new_err(e.to_string()));
                }
            }
        }
        state.pos += filled as u64;
        state.reader_pos = Some(state.pos);
        Ok(filled)
    }
}

impl Drop for MemberHandle {
    fn drop(&mut self) {
        self.handle_closed.store(true, Ordering::Release);
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        let dropped = (state.reader.take(), state._session.take());
        Python::try_attach(move |py| py.detach(move || drop(dropped)));
    }
}

#[pymethods]
impl MemberHandle {
    #[getter]
    fn size(&self) -> u64 {
        self.size
    }

    /// Read up to `size` bytes (`size < 0` reads through EOF) with GIL released.
    fn read<'py>(&self, py: Python<'py>, size: i64) -> PyResult<Bound<'py, PyBytes>> {
        self.check_closed_fast()?;
        let bytes = py.detach(move || -> PyResult<Vec<u8>> {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let state = &mut *guard;
            self.check_open(state)?;
            if size == 0 || state.pos >= state.size {
                return Ok(Vec::new());
            }
            let available = state.size - state.pos;
            let to_read = if size < 0 {
                available
            } else {
                available.min(size as u64)
            };
            if to_read == 0 {
                return Ok(Vec::new());
            }
            Self::ensure_positioned(state, to_read)?;
            let reader = state
                .reader
                .as_mut()
                .ok_or_else(|| PyValueError::new_err("I/O operation on closed file"))?;
            let mut out = Vec::with_capacity(
                usize::try_from(to_read)
                    .unwrap_or(READ_PREALLOC_CAP)
                    .min(READ_PREALLOC_CAP),
            );
            let mut total_filled: u64 = 0;
            if to_read <= READ_PREALLOC_CAP as u64 {
                let target = to_read as usize;
                out.resize(target, 0);
                let mut filled = 0usize;
                while filled < target {
                    match reader.read(&mut out[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) => {
                            // Caller receives no bytes on error; keep `state.pos`
                            // unchanged and force re-seek on the next read.
                            state.reader_pos = None;
                            return Err(RatarmountError::new_err(e.to_string()));
                        }
                    }
                }
                out.truncate(filled);
                total_filled = filled as u64;
            } else {
                let mut remaining = to_read;
                let mut chunk = [0u8; 64 * 1024];
                while remaining > 0 {
                    let step = usize::try_from(remaining)
                        .unwrap_or(chunk.len())
                        .min(chunk.len());
                    match reader.read(&mut chunk[..step]) {
                        Ok(0) => break,
                        Ok(n) => {
                            out.extend_from_slice(&chunk[..n]);
                            remaining -= n as u64;
                            total_filled += n as u64;
                        }
                        Err(e) => {
                            state.reader_pos = None;
                            return Err(RatarmountError::new_err(e.to_string()));
                        }
                    }
                }
            }
            state.pos += total_filled;
            state.reader_pos = Some(state.pos);
            Ok(out)
        })?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Read directly into a writable Python buffer in bounded Rust-owned chunks
    /// with the GIL released during blocking I/O.
    fn readinto(&self, py: Python<'_>, buf: &Bound<'_, PyAny>) -> PyResult<usize> {
        self.check_closed_fast()?;
        let dst = WritableByteView::new(buf)?;
        if dst.len == 0 {
            py.detach(move || {
                let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                self.check_open(&state)
            })?;
            return Ok(0);
        }
        let mut chunk_buf: Vec<u8> = Vec::new();
        let mut written = 0usize;
        while written < dst.len {
            let want = (dst.len - written).min(READ_INTO_CHUNK);
            let (n, returned_buf) = py.detach(move || -> PyResult<(usize, Vec<u8>)> {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let state = &mut *guard;
                self.check_open(state)?;
                let available = state.size.saturating_sub(state.pos);
                let step = usize::try_from(available).unwrap_or(want).min(want);
                if step == 0 {
                    return Ok((0, chunk_buf));
                }
                if chunk_buf.len() < step {
                    chunk_buf.resize(step, 0);
                }
                let n = self.read_chunk_locked(state, &mut chunk_buf[..step])?;
                Ok((n, chunk_buf))
            })?;
            chunk_buf = returned_buf;
            if n == 0 {
                break;
            }
            dst.copy_from_slice(py, written, &chunk_buf[..n])?;
            written += n;
            if n < want {
                break;
            }
        }
        Ok(written)
    }

    /// Reposition the stream cursor (SEEK_SET=0, SEEK_CUR=1, SEEK_END=2).
    fn seek(&self, py: Python<'_>, offset: i64, whence: i32) -> PyResult<u64> {
        self.check_closed_fast()?;
        py.detach(move || {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.check_open(&state)?;
            let target: i128 = match whence {
                0 => i128::from(offset),
                1 => i128::from(state.pos) + i128::from(offset),
                2 => i128::from(state.size) + i128::from(offset),
                _ => return Err(PyValueError::new_err("invalid whence")),
            };
            if target < 0 {
                return Err(PyValueError::new_err("negative seek position"));
            }
            let new_pos = u64::try_from(target)
                .map_err(|_| PyValueError::new_err("seek position out of range"))?;
            state.pos = new_pos;
            Ok(new_pos)
        })
    }

    /// Return the current logical stream position.
    fn tell(&self, py: Python<'_>) -> PyResult<u64> {
        self.check_closed_fast()?;
        py.detach(move || {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.check_open(&state)?;
            Ok(state.pos)
        })
    }

    /// Close this member handle idempotently, releasing its reader and Session
    /// reference detached so the GIL is never blocked on concurrent I/O.
    fn close(&self, py: Python<'_>) {
        self.handle_closed.store(true, Ordering::Release);
        py.detach(move || {
            let dropped = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                (state.reader.take(), state._session.take())
            };
            drop(dropped);
        });
    }
}

type OffsetKey = (Option<i64>, String);
type EntryPage = (Vec<Entry>, Option<OffsetKey>);

#[pymethods]
impl Archive {
    /// List every immediate child using directory keyset pages.
    fn ls(&self, py: Python<'_>, path: String) -> PyResult<Vec<Entry>> {
        let session = self.session()?;
        py.detach(move || {
            let info = session.lookup(&path)?.ok_or(Error::NotFound)?;
            if !info.is_dir {
                return Err(Error::UnsupportedFormat("ls requires a directory".into()));
            }
            let mut cursor = DirCursor::Start;
            let mut entries = Vec::new();
            loop {
                let page = session.list_dirents_page(&path, cursor, 1024)?;
                entries.extend(page.entries.into_iter().map(Entry::from));
                match page.next_cursor {
                    Some(next) => cursor = next,
                    None => return Ok(entries),
                }
            }
        })
        .map_err(to_py)
    }

    /// Look up complete metadata for one entry.
    fn stat(&self, py: Python<'_>, path: String) -> PyResult<Entry> {
        let session = self.session()?;
        py.detach(move || session.lookup(&path)?.ok_or(Error::NotFound))
            .map(Entry::from)
            .map_err(to_py)
    }

    /// Read a bounded range as bytes. -1 reads through EOF; zero reads nothing.
    fn read<'py>(
        &self,
        py: Python<'py>,
        path: String,
        offset: i64,
        size: i64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if offset < 0 || size < -1 {
            return Err(PyValueError::new_err("offset must be >= 0 and size >= -1"));
        }
        let session = self.session()?;
        let bytes = py.detach(move || -> PyResult<Vec<u8>> {
            let fi = session
                .lookup_file_info(&path)
                .map_err(to_py)?
                .ok_or_else(|| to_py(Error::NotFound))?;
            if is_dir_mode(fi.mode) {
                return Err(PyIsADirectoryError::new_err(path));
            }
            let remaining = fi.size.saturating_sub(offset as u64);
            let max_len = if size == -1 {
                remaining
            } else {
                remaining.min(size as u64)
            };
            let mut bytes = Vec::with_capacity(
                usize::try_from(max_len)
                    .unwrap_or(READ_PREALLOC_CAP)
                    .min(READ_PREALLOC_CAP),
            );
            session
                .read_range_from_info(&fi, offset as u64, max_len, &mut bytes)
                .map_err(to_py)?;
            Ok(bytes)
        })?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Read bytes starting at `offset` into a writable Python buffer in bounded
    /// Rust-owned chunks with the GIL released during blocking I/O.
    #[pyo3(signature = (path, buf, offset=0))]
    fn read_into(
        &self,
        py: Python<'_>,
        path: String,
        buf: &Bound<'_, PyAny>,
        offset: i64,
    ) -> PyResult<usize> {
        if offset < 0 {
            return Err(PyValueError::new_err("offset must be >= 0"));
        }
        let session = self.session()?;
        let dst = WritableByteView::new(buf)?;
        let offset_u64 = offset as u64;
        let max_len = dst.len;
        let (mut reader, target) =
            py.detach(move || -> PyResult<(Option<RangeReader>, usize)> {
                let fi = session
                    .lookup_file_info(&path)
                    .map_err(to_py)?
                    .ok_or_else(|| to_py(Error::NotFound))?;
                if is_dir_mode(fi.mode) {
                    return Err(PyIsADirectoryError::new_err(path));
                }
                let available = fi.size.saturating_sub(offset_u64);
                let target = usize::try_from(available).unwrap_or(max_len).min(max_len);
                if target == 0 {
                    return Ok((None, 0));
                }
                let reader = session
                    .open_range_from_info(&fi, offset_u64, target as u64)
                    .map_err(to_py)?;
                Ok((Some(reader), target))
            })?;
        let Some(mut active_reader) = reader.take() else {
            return Ok(0);
        };
        let mut chunk_buf = vec![0u8; target.min(READ_INTO_CHUNK)];
        let mut written = 0usize;
        let mut result: PyResult<usize> = Ok(0);
        while written < target {
            let step = (target - written).min(chunk_buf.len());
            let (read_res, returned_reader, returned_buf) = py.detach(move || {
                let mut filled = 0usize;
                let mut err: Option<PyErr> = None;
                while filled < step {
                    match active_reader.read(&mut chunk_buf[filled..step]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) => {
                            err = Some(RatarmountError::new_err(e.to_string()));
                            break;
                        }
                    }
                }
                let outcome = match err {
                    Some(e) => Err(e),
                    None => Ok(filled),
                };
                (outcome, active_reader, chunk_buf)
            });
            active_reader = returned_reader;
            chunk_buf = returned_buf;
            match read_res {
                Ok(0) => {
                    result = Ok(written);
                    break;
                }
                Ok(n) => {
                    if let Err(e) = dst.copy_from_slice(py, written, &chunk_buf[..n]) {
                        result = Err(e);
                        break;
                    }
                    written += n;
                    result = Ok(written);
                    if n < step {
                        break;
                    }
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        py.detach(move || drop(active_reader));
        result
    }

    /// Open a persistent seekable native handle for one member.
    fn open_member(&self, py: Python<'_>, path: String) -> PyResult<MemberHandle> {
        let session = self.session()?;
        let archive_closed = Arc::clone(&self.closed_flag);
        let session_keep = Arc::clone(&session);
        let (reader, size) = py.detach(move || -> PyResult<(RangeReader, u64)> {
            let fi = session
                .lookup_file_info(&path)
                .map_err(to_py)?
                .ok_or_else(|| to_py(Error::NotFound))?;
            if is_dir_mode(fi.mode) {
                return Err(PyIsADirectoryError::new_err(path));
            }
            let size = fi.size;
            let reader = session.open_range_from_info(&fi, 0, size).map_err(to_py)?;
            Ok((reader, size))
        })?;
        Ok(MemberHandle {
            state: Mutex::new(MemberState {
                _session: Some(session_keep),
                reader: Some(reader),
                pos: 0,
                reader_pos: Some(0),
                size,
            }),
            handle_closed: AtomicBool::new(false),
            archive_closed,
            size,
        })
    }

    /// Return the local backing path, data offset and length, or NotMappable.
    ///
    /// Immutable archive/tensor containers are mapped by default. Mutable local
    /// sources (`Folder` / plain `SingleFile`) are refused unless
    /// `allow_mutable=True` because truncating a mapped file triggers SIGBUS.
    #[pyo3(signature = (path, *, allow_mutable=false))]
    fn extent(
        &self,
        py: Python<'_>,
        path: String,
        allow_mutable: bool,
    ) -> PyResult<(PathBuf, u64, u64)> {
        let session = self.session()?;
        let extent = py
            .detach(move || session.member_extent_with_mutability(&path))
            .map_err(to_py)?;
        match extent {
            Some((e, false)) => Ok((e.file, e.offset, e.len)),
            Some((e, true)) if allow_mutable => Ok((e.file, e.offset, e.len)),
            Some((_, true)) => Err(NotMappable::new_err(
                "refusing to mmap mutable local file without allow_mutable=True: \
                 truncating a mapped file triggers SIGBUS and terminates Python; \
                 use read() or pass allow_mutable=True",
            )),
            None => Err(NotMappable::new_err(
                "member is not a contiguous local payload; use read() instead",
            )),
        }
    }

    /// One bounded page of newest-wins regular payloads in archive order.
    fn offset_page(&self, py: Python<'_>, cursor: Option<OffsetKey>) -> PyResult<EntryPage> {
        let session = self.session()?;
        let cursor = cursor.map_or(OffsetCursor::Start, |(offsetheader, path)| {
            OffsetCursor::AfterOffset { offsetheader, path }
        });
        let page = py
            .detach(move || session.iter_by_offset_page(cursor, 1024))
            .map_err(to_py)?;
        let next = match page.next {
            Some(OffsetCursor::AfterOffset { offsetheader, path }) => Some((offsetheader, path)),
            _ => None,
        };
        Ok((page.entries.into_iter().map(Entry::from).collect(), next))
    }

    /// Stream members to a directory, rejecting path escapes.
    fn extract(
        &self,
        py: Python<'_>,
        members: Vec<String>,
        dest: PathBuf,
        existing: &str,
    ) -> PyResult<()> {
        let overwrite = match existing {
            "skip" => Overwrite::Skip,
            "replace" => Overwrite::Replace,
            _ => {
                return Err(PyValueError::new_err(
                    "existing must be 'skip' or 'replace'",
                ))
            }
        };
        let session = self.session()?;
        py.detach(move || {
            session.extract_to(
                ExtractRequest {
                    members,
                    dest_dir: dest,
                    overwrite,
                    allow_unsafe_paths: false,
                },
                None,
                None,
            )
        })
        .map_err(to_py)
    }

    /// Close the archive. In-flight operations may finish using their Session reference.
    fn close(&self, py: Python<'_>) {
        self.closed_flag.store(true, Ordering::Release);
        let session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        py.detach(move || drop(session));
    }

    #[getter]
    fn closed(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
    }
}

/// Open any local path or archive URL supported by Session.
#[pyfunction]
#[pyo3(signature = (path, *, password=None, index=None, recursive=false, parallelization=1, recreate=None, read_only=false))]
#[allow(clippy::too_many_arguments)]
fn open(
    py: Python<'_>,
    path: &str,
    password: Option<String>,
    index: Option<String>,
    recursive: bool,
    parallelization: u32,
    recreate: Option<String>,
    read_only: bool,
) -> PyResult<Archive> {
    let recreate = parse_recreate(recreate.as_deref(), read_only)?;
    validate_index_option(index.as_deref(), recreate)?;
    let path = path.to_string();
    let session = py
        .detach(move || {
            Session::open(open_request(
                &path,
                password,
                index,
                recursive,
                parallelization,
                recreate,
            ))
        })
        .map_err(to_py)?;
    Ok(Archive {
        session: Mutex::new(Some(Arc::new(session))),
        closed_flag: Arc::new(AtomicBool::new(false)),
    })
}

/// Strip an optional ratar:// prefix without splitting an inner archive URL.
#[pyfunction]
fn split_url(url: &str) -> String {
    match crate::split_ratar_url(url) {
        ratarmount_session::SourceSpec::Url(url) => url,
        ratarmount_session::SourceSpec::Path(path) => path.to_string_lossy().into_owned(),
    }
}

/// Bound pointer readback while filling short remote reads.
fn read_pointer_bytes(reader: impl Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 {
        return Err(std::io::Error::other("published pointer exceeds 64 KiB"));
    }
    Ok(bytes)
}

/// Read back the published pointer with native credentials, pinning Hub PR commits.
#[pyfunction]
#[pyo3(signature = (target, commit=None))]
fn published_pointer(
    py: Python<'_>,
    target: String,
    commit: Option<String>,
) -> PyResult<(Vec<u8>, String)> {
    py.detach(move || -> ratarmount_remote::Result<(Vec<u8>, String)> {
        let pointer_url = format!("{target}.index.ptr");
        let (reader, base): (Box<dyn Read>, String) = if target.starts_with("hf://") {
            let repo = ratarmount_remote::HfRepo::resolve(&target)?;
            let repo = match commit {
                Some(commit) => repo.at_revision(&commit)?,
                None => repo,
            };
            let reader = repo.open_file(&format!("{}.index.ptr", repo.location.path))?;
            let base = repo.resolve_url(&repo.location.path);
            (Box::new(reader), base)
        } else if target.starts_with("s3://") {
            (
                Box::new(ratarmount_remote::open_s3_range(&pointer_url)?),
                target,
            )
        } else if target.starts_with("gs://") {
            (
                Box::new(ratarmount_remote::open_gcs_range(&pointer_url)?),
                target,
            )
        } else if target.starts_with("az://") {
            (
                Box::new(ratarmount_remote::open_azure_range(&pointer_url)?),
                target,
            )
        } else {
            return Err(ratarmount_remote::RemoteError::UnsupportedScheme(
                "pointer readback requires hf://, s3://, gs:// or az://".into(),
            ));
        };
        let bytes = read_pointer_bytes(reader)?;
        Ok((bytes, base))
    })
    .map_err(|_| {
        RatarmountError::new_err("publication succeeded but remote pointer readback failed")
    })
}

/// Status of the checked SQLite opens (#151), for tests and diagnostics:
/// `installed`, `why` (`"SingleThread"` / `"PrivateInstance"`),
/// `threads_at_install`, `exports_checked` (how many exported dynamic
/// symbols the Linux private-instance proof inspected; `None` otherwise),
/// `status` (the `InstallStatus` when not installed), `detail` and
/// `constructor` (what the load-time constructor saw). Installs nothing.
#[pyfunction]
fn _checked_open_status(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let status = PyDict::new(py);
    match checked_open::installed() {
        Ok(witness) => {
            status.set_item("installed", true)?;
            status.set_item("why", format!("{:?}", witness.why))?;
            status.set_item("threads_at_install", witness.threads_at_install)?;
            status.set_item("exports_checked", witness.exports_checked)?;
            status.set_item("status", "Installed")?;
            status.set_item("detail", "")?;
        }
        Err(why_not) => {
            status.set_item("installed", false)?;
            status.set_item("why", py.None())?;
            status.set_item("threads_at_install", py.None())?;
            status.set_item("exports_checked", py.None())?;
            status.set_item("status", format!("{why_not:?}"))?;
            status.set_item("detail", why_not.to_string())?;
        }
    }
    status.set_item(
        "constructor",
        checked_open::constructor_observation().map(|seen| format!("{seen:?}")),
    )?;
    Ok(status)
}

/// Code in this module's image: the private-instance proof requires it, the
/// constructor and SQLite to share one image that is not the executable.
#[cfg(feature = "extension-module")]
#[inline(never)]
extern "C" fn module_anchor() {
    std::hint::black_box(());
}

/// The installation result the initializer acts on. Only the extension module
/// (a wheel's `_native`, whose bundled SQLite is private to it and not yet
/// reachable) may take the private-instance path; an embedding relies on the
/// load-time constructor alone (design §9).
fn checked_open_installation() -> Result<Witness, InstallStatus> {
    #[cfg(feature = "extension-module")]
    {
        // SAFETY: this is the first operation of the module initializer,
        // before anything is published. The wheel links its SQLite
        // statically with no `sqlite3_*` export (the wheel export audit,
        // packaging/audit_native_exports.py, checks that; on Linux the
        // private proof walks every export too), nothing in this
        // image reaches SQLite before this returns, and nothing replaces the
        // hooks or reconfigures SQLite afterwards. A second import (or a
        // reload) gets the terminal result back without installing again.
        unsafe { checked_open::install_private_instance(module_anchor as *const std::ffi::c_void) }
    }
    #[cfg(not(feature = "extension-module"))]
    {
        checked_open::installed()
    }
}

/// Publication rule (design §4, "Publication behavior"): on a supported Unix
/// target the module is published only when the wrappers are installed.
/// Windows and unverified Unix ABIs have no wrappers to install; there the
/// module is published and checked opens refuse (or take the Windows
/// path-type check) on their own.
fn publication_gate(installation: Result<Witness, InstallStatus>) -> Result<(), String> {
    match installation {
        Ok(_) | Err(InstallStatus::UnsupportedPlatform | InstallStatus::UnsupportedAbi) => Ok(()),
        Err(status) => Err(format!(
            "ratarmount_rs._native was not initialized: checked SQLite opens are unavailable \
             ({status:?}: {status})"
        )),
    }
}

/// Gate, then publish. Nothing is added to `module` when the gate refuses.
fn publish(
    py: Python<'_>,
    module: &Bound<'_, PyModule>,
    installation: Result<Witness, InstallStatus>,
) -> PyResult<()> {
    publication_gate(installation).map_err(PyImportError::new_err)?;
    module.add_class::<Archive>()?;
    module.add_class::<MemberHandle>()?;
    module.add_class::<Entry>()?;
    module.add("RatarmountError", py.get_type::<RatarmountError>())?;
    module.add("MemberNotFound", member_not_found_type(py)?)?;
    module.add("BadPassword", py.get_type::<BadPassword>())?;
    module.add("NotMappable", py.get_type::<NotMappable>())?;
    module.add_function(wrap_pyfunction!(open, module)?)?;
    module.add_function(wrap_pyfunction!(split_url, module)?)?;
    module.add_function(wrap_pyfunction!(published_pointer, module)?)?;
    module.add_function(wrap_pyfunction!(_checked_open_status, module)?)?;
    Ok(())
}

#[pymodule]
fn _native(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    publish(py, module, checked_open_installation())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyByteArray;
    use ratarmount_formats_tar::{write_tar_eof, write_ustar_members, UstarMember, UstarPayload};

    /// Regression: (#151, design §4 "Publication behavior"): `_native` must not
    /// publish on a supported Unix target when the SQLite system-call
    /// wrappers are not installed (constructor abstained and the private
    /// proof refused, a failed install, nothing run); the import error names
    /// the status. Windows and unverified Unix ABIs publish (their checked
    /// opens refuse or take the path-type check on their own).
    #[test]
    fn regression_native_publication_gate_table() {
        use ratarmount_index::checked_open::{
            ElfError, HostFailure, InstallFailure, InstallWhy, SymbolName,
        };
        for why in [InstallWhy::SingleThread, InstallWhy::PrivateInstance] {
            let witness = Witness {
                why,
                threads_at_install: Some(1),
                exports_checked: Some(7),
            };
            assert_eq!(publication_gate(Ok(witness)), Ok(()));
        }
        for status in [
            InstallStatus::UnsupportedPlatform,
            InstallStatus::UnsupportedAbi,
        ] {
            assert_eq!(publication_gate(Err(status)), Ok(()), "{status:?}");
        }
        for (status, text) in [
            (InstallStatus::NotRun, "NotRun"),
            (
                InstallStatus::AbstainedThreads(Some(3)),
                "AbstainedThreads(Some(3))",
            ),
            (
                InstallStatus::AbstainedThreads(None),
                "AbstainedThreads(None)",
            ),
            (
                InstallStatus::NotPrivate(HostFailure::MainExecutable {
                    what: "constructor",
                }),
                "is in the main executable",
            ),
            (
                InstallStatus::NotPrivate(HostFailure::SqliteExported),
                "exports sqlite3_libversion",
            ),
            (
                InstallStatus::NotPrivate(HostFailure::SqliteExportedNamed(
                    SymbolName::from_prefix(b"sqlite3_open_v2", false),
                )),
                "exports sqlite3_open_v2",
            ),
            (
                InstallStatus::NotPrivate(HostFailure::ExportInspection(ElfError::Bounds(
                    "symbol table",
                ))),
                "could not be inspected",
            ),
            (
                InstallStatus::Failed(InstallFailure::RestoreFailed("open")),
                "RestoreFailed",
            ),
        ] {
            let error = publication_gate(Err(status)).unwrap_err();
            assert!(error.contains("not initialized"), "{error}");
            assert!(error.contains(text), "{status:?}: {error}");
        }
    }

    /// Regression: (#151): a refused initialization adds nothing to the module
    /// (no class, function or exception is reachable) and raises ImportError;
    /// an accepted one publishes everything, the status function included.
    #[test]
    fn regression_native_refused_init_publishes_nothing() {
        Python::initialize();
        Python::attach(|py| {
            let refused = PyModule::new(py, "refused").unwrap();
            let error =
                publish(py, &refused, Err(InstallStatus::AbstainedThreads(Some(2)))).unwrap_err();
            assert!(error.is_instance_of::<PyImportError>(py), "{error}");
            assert!(error.to_string().contains("AbstainedThreads(Some(2))"));
            let fresh = PyModule::new(py, "fresh").unwrap().dict().len();
            assert_eq!(refused.dict().len(), fresh, "nothing was added");
            for name in ["Archive", "open", "RatarmountError", "_checked_open_status"] {
                assert!(!refused.hasattr(name).unwrap(), "{name} was published");
            }
            let published = PyModule::new(py, "published").unwrap();
            publish(py, &published, Err(InstallStatus::UnsupportedAbi)).unwrap();
            for name in ["Archive", "open", "RatarmountError", "_checked_open_status"] {
                assert!(published.hasattr(name).unwrap(), "{name} missing");
            }
        });
    }

    /// Regression: (#151): the status function reports the installation this
    /// process has. This test binary starts with one thread, so on a verified
    /// target (`checked_open::VERIFIED_TARGET`) its load-time constructor
    /// installed the wrappers (`SingleThread`). Regression: (r11 S4 skeptic
    /// P2): elsewhere nothing is installed and the status is the documented
    /// fallback (`UnsupportedPlatform` on Windows, `UnsupportedAbi` on another
    /// Unix ABI), which the publication gate accepts; the real module
    /// initializer published in both cases.
    #[test]
    fn regression_native_status_reports_constructor_install() {
        Python::initialize();
        Python::attach(|py| -> PyResult<()> {
            let module = pyo3::wrap_pymodule!(_native)(py);
            let status = module.getattr(py, "_checked_open_status")?.call0(py)?;
            let status = status.bind(py).cast::<PyDict>()?;
            let get = |key: &str| status.get_item(key).unwrap().unwrap();
            if checked_open::VERIFIED_TARGET {
                assert!(get("installed").extract::<bool>()?, "{status}");
                assert_eq!(get("why").extract::<String>()?, "SingleThread");
                assert_eq!(get("threads_at_install").extract::<u32>()?, 1);
                assert!(get("exports_checked").is_none(), "{status}");
                assert_eq!(get("status").extract::<String>()?, "Installed");
                assert_eq!(
                    get("constructor").extract::<String>()?,
                    "AttemptedSingleThread"
                );
            } else {
                let fallback = if cfg!(unix) {
                    "UnsupportedAbi"
                } else {
                    "UnsupportedPlatform"
                };
                assert!(!get("installed").extract::<bool>()?, "{status}");
                assert!(get("why").is_none(), "{status}");
                assert!(get("threads_at_install").is_none(), "{status}");
                assert_eq!(get("status").extract::<String>()?, fallback);
                assert!(get("constructor").is_none(), "{status}");
            }
            Ok(())
        })
        .unwrap();
    }

    /// Regression: remote pointer readback must fill short reads and reject oversized JSON.
    #[test]
    fn regression_published_pointer_short_reads_and_size_limit() {
        struct ShortReader(std::io::Cursor<Vec<u8>>);
        impl Read for ShortReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let len = buffer.len().min(1);
                self.0.read(&mut buffer[..len])
            }
        }
        let bytes = b"{\"index_id\":\"test\"}";
        assert_eq!(
            read_pointer_bytes(ShortReader(std::io::Cursor::new(bytes.to_vec()))).unwrap(),
            bytes
        );
        assert_eq!(
            read_pointer_bytes(&[b'x'; 64 * 1024][..]).unwrap().len(),
            64 * 1024
        );
        assert!(read_pointer_bytes(&[b'x'; 64 * 1024 + 1][..]).is_err());
    }

    /// Regression: private remote diagnostics must not disclose the supplied URL credentials.
    #[test]
    fn regression_published_pointer_errors_redact_credentials() {
        Python::initialize();
        Python::attach(|py| {
            let error =
                published_pointer(py, "https://user:secret@host/a.tar".into(), None).unwrap_err();
            assert!(error.is_instance_of::<RatarmountError>(py));
            assert!(!error.to_string().contains("secret"));
            assert!(error.to_string().contains("publication succeeded"));
        });
    }

    /// Regression: Session errors retain their Python exception families.
    #[test]
    fn regression_error_mapping_preserves_exception_families() {
        Python::initialize();
        Python::attach(|py| {
            let missing = to_py(Error::NotFound);
            assert!(missing.is_instance_of::<PyKeyError>(py));
            assert!(missing.is_instance_of::<RatarmountError>(py));
            assert!(to_py(Error::BadPassword).is_instance_of::<BadPassword>(py));
            assert!(to_py(Error::PathEscape("../x".into())).is_instance_of::<PyValueError>(py));
            for error in [
                Error::NotWritable("/x".into()),
                Error::SiblingNotWritable("/x".into()),
                Error::UnsupportedFormat("format".into()),
                Error::CorruptIndex("bad".into()),
                Error::Cancelled,
                Error::Internal("io".into()),
            ] {
                assert!(to_py(error).is_instance_of::<RatarmountError>(py));
            }
        });
    }

    /// Regression: request options and secrets survive the Python boundary.
    #[test]
    fn regression_open_request_keeps_options_and_redacts_password() {
        let request = open_request(
            "set.tar",
            Some("secret-password".into()),
            Some("index.sqlite".into()),
            true,
            4,
            Recreate::IfInvalid,
        );
        assert!(!format!("{request:?}").contains("secret-password"));
        assert!(request.password.is_some());
        assert!(request.recursive);
        assert_eq!(request.index, IndexPolicy::Explicit);
        assert_eq!(request.explicit_index, Some("index.sqlite".into()));
        assert_eq!(request.parallelization, ParallelizationSpec::new(4));
        assert_eq!(request.recreate, Recreate::IfInvalid);
        assert_eq!(
            open_request("x", None, None, false, 1, Recreate::IfInvalid).index,
            IndexPolicy::Temp
        );
        assert_eq!(
            open_request(
                "x",
                None,
                Some("sidecar".into()),
                false,
                0,
                Recreate::IfInvalid
            )
            .index,
            IndexPolicy::Sibling
        );
        let ro = open_request("x", None, None, false, 1, Recreate::Never);
        assert_eq!(ro.index, IndexPolicy::Sibling);
        assert_eq!(ro.recreate, Recreate::Never);
    }

    /// Regression: the in-process module still opens, pages, reads bytes and extracts.
    #[test]
    fn regression_embedding_open_list_read_extract() {
        let dir = tempfile::tempdir().unwrap();
        let tar = dir.path().join("set.tar");
        let mut file = std::fs::File::create(&tar).unwrap();
        write_ustar_members(
            &mut file,
            &[UstarMember {
                xattrs: &[],
                path: "hello.txt",
                payload: UstarPayload::File { bytes: b"abcdWXYZ" },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
            }],
        )
        .unwrap();
        write_tar_eof(&mut file).unwrap();
        drop(file);
        Python::initialize();
        Python::attach(|py| -> PyResult<()> {
            let module = pyo3::wrap_pymodule!(_native)(py);
            let archive = module
                .getattr(py, "open")?
                .call1(py, (tar.to_str().unwrap(),))?;
            assert_eq!(archive.call_method1(py, "ls", ("/",))?.bind(py).len()?, 1);
            let bytes: Vec<u8> = archive
                .call_method1(py, "read", ("/hello.txt", 0, 4))?
                .extract(py)?;
            assert_eq!(bytes, b"abcd");
            let out = dir.path().join("out");
            archive.call_method1(py, "extract", (vec!["hello.txt"], &out, "skip"))?;
            assert_eq!(std::fs::read(out.join("hello.txt")).unwrap(), b"abcdWXYZ");
            archive.call_method0(py, "close")?;
            assert!(archive.getattr(py, "closed")?.extract::<bool>(py)?);
            Ok(())
        })
        .unwrap();
    }

    /// Regression: `read_into`, persistent `MemberHandle` (`open_member` +
    /// sequential `read`/`seek`/`tell`/`readinto`), and `recreate="never"` /
    /// `read_only=True` prepared opens work end-to-end across the PyO3 boundary.
    #[test]
    fn regression_embedding_read_into_member_handle_and_recreate_never() {
        let dir = tempfile::tempdir().unwrap();
        let tar = dir.path().join("dl.tar");
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let mut file = std::fs::File::create(&tar).unwrap();
        write_ustar_members(
            &mut file,
            &[UstarMember {
                xattrs: &[],
                path: "sample.bin",
                payload: UstarPayload::File { bytes: &payload },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
            }],
        )
        .unwrap();
        write_tar_eof(&mut file).unwrap();
        drop(file);

        Python::initialize();
        Python::attach(|py| -> PyResult<()> {
            let module = pyo3::wrap_pymodule!(_native)(py);
            let open_fn = module.getattr(py, "open")?;

            // Build sidecar index first.
            let kw_build = PyDict::new(py);
            kw_build.set_item("index", "sidecar")?;
            let build_arch = open_fn.call(py, (tar.to_str().unwrap(),), Some(&kw_build))?;
            build_arch.call_method0(py, "close")?;
            let sidecar = dir.path().join("dl.tar.index.sqlite");
            ratarmount_index::SqliteIndex::finalize_prepared(&sidecar).unwrap();

            // Open read-only with recreate="never" (immutable=1 prepared index).
            let kw_ro = PyDict::new(py);
            kw_ro.set_item("index", "sidecar")?;
            kw_ro.set_item("recreate", "never")?;
            let archive = open_fn.call(py, (tar.to_str().unwrap(),), Some(&kw_ro))?;

            // read_into with bytearray (direct zero-copy path).
            let ba = PyByteArray::new(py, &[0u8; 64]);
            let n: usize = archive
                .call_method1(py, "read_into", ("/sample.bin", &ba, 100i64))?
                .extract(py)?;
            assert_eq!(n, 64);
            assert_eq!(ba.to_vec(), &payload[100..164]);

            // read_into with sliced memoryview (general buffer path).
            let backing = PyByteArray::new(py, &[0xAAu8; 128]);
            let mv = PyMemoryView::from(backing.as_any())?;
            let sliced = mv.get_item(PySlice::new(py, 16, 80, 1))?;
            let n2: usize = archive
                .call_method1(py, "read_into", ("/sample.bin", &sliced, 500i64))?
                .extract(py)?;
            assert_eq!(n2, 64);
            let _ = sliced.call_method0("release");
            let _ = mv.call_method0("release");
            let got = backing.to_vec();
            assert!(got[..16].iter().all(|&b| b == 0xAA));
            assert_eq!(&got[16..80], &payload[500..564]);
            assert!(got[80..].iter().all(|&b| b == 0xAA));

            // read_into rejects read-only bytes buffer with TypeError.
            let ro_bytes = PyBytes::new(py, b"readonly");
            let err = archive
                .call_method1(py, "read_into", ("/sample.bin", ro_bytes, 0i64))
                .unwrap_err();
            assert!(err.is_instance_of::<PyTypeError>(py));

            // Persistent MemberHandle sequential reads, seek, tell, readinto.
            let handle = archive.call_method1(py, "open_member", ("/sample.bin",))?;
            assert_eq!(handle.getattr(py, "size")?.extract::<u64>(py)?, 4096);
            assert_eq!(handle.call_method0(py, "tell")?.extract::<u64>(py)?, 0);
            let c1: Vec<u8> = handle.call_method1(py, "read", (100i64,))?.extract(py)?;
            let c2: Vec<u8> = handle.call_method1(py, "read", (150i64,))?.extract(py)?;
            assert_eq!(c1, &payload[0..100]);
            assert_eq!(c2, &payload[100..250]);
            assert_eq!(handle.call_method0(py, "tell")?.extract::<u64>(py)?, 250);
            let pos: u64 = handle
                .call_method1(py, "seek", (1000i64, 0i32))?
                .extract(py)?;
            assert_eq!(pos, 1000);
            let ba2 = PyByteArray::new(py, &[0u8; 32]);
            let rn: usize = handle.call_method1(py, "readinto", (&ba2,))?.extract(py)?;
            assert_eq!(rn, 32);
            assert_eq!(ba2.to_vec(), &payload[1000..1032]);
            // Seek relative to EOF.
            let end_pos: u64 = handle
                .call_method1(py, "seek", (-10i64, 2i32))?
                .extract(py)?;
            assert_eq!(end_pos, 4086);
            let tail: Vec<u8> = handle.call_method1(py, "read", (-1i64,))?.extract(py)?;
            assert_eq!(tail, &payload[4086..]);
            // Closing archive invalidates open MemberHandle.
            archive.call_method0(py, "close")?;
            let closed_err = handle.call_method1(py, "read", (1i64,)).unwrap_err();
            assert!(closed_err.is_instance_of::<PyValueError>(py));
            handle.call_method0(py, "close")?;

            // read_only=True with recreate="always" raises ValueError.
            let kw_conflict = PyDict::new(py);
            kw_conflict.set_item("read_only", true)?;
            kw_conflict.set_item("recreate", "always")?;
            let conflict_err = open_fn
                .call(py, (tar.to_str().unwrap(),), Some(&kw_conflict))
                .unwrap_err();
            assert!(conflict_err.is_instance_of::<PyValueError>(py));

            // read_only=True with index=None defaults to prepared sibling sidecar.
            let kw_ro2 = PyDict::new(py);
            kw_ro2.set_item("read_only", true)?;
            let arch2 = open_fn.call(py, (tar.to_str().unwrap(),), Some(&kw_ro2))?;
            let head: Vec<u8> = arch2
                .call_method1(py, "read", ("/sample.bin", 0i64, 16i64))?
                .extract(py)?;
            assert_eq!(head, &payload[..16]);
            arch2.call_method0(py, "close")?;

            Ok(())
        })
        .unwrap();
    }

    /// Regression: `read_into` streams payloads larger than `READ_INTO_CHUNK`
    /// in bounded Rust-owned chunks without truncation or corruption.
    #[test]
    fn regression_embedding_read_into_streams_multichunk_payload() {
        let dir = tempfile::tempdir().unwrap();
        let tar = dir.path().join("big.tar");
        let len = READ_INTO_CHUNK + 123_457;
        let payload: Vec<u8> = (0..len).map(|i| ((i * 31) % 251) as u8).collect();
        let mut file = std::fs::File::create(&tar).unwrap();
        write_ustar_members(
            &mut file,
            &[UstarMember {
                xattrs: &[],
                path: "big.bin",
                payload: UstarPayload::File { bytes: &payload },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
            }],
        )
        .unwrap();
        write_tar_eof(&mut file).unwrap();
        drop(file);

        Python::initialize();
        Python::attach(|py| -> PyResult<()> {
            let module = pyo3::wrap_pymodule!(_native)(py);
            let archive = module
                .getattr(py, "open")?
                .call1(py, (tar.to_str().unwrap(),))?;

            let ba = PyByteArray::new(py, &vec![0u8; len]);
            let n: usize = archive
                .call_method1(py, "read_into", ("/big.bin", &ba, 0i64))?
                .extract(py)?;
            assert_eq!(n, len);
            assert_eq!(ba.to_vec(), payload);

            // Also verify multi-chunk MemberHandle::readinto.
            let handle = archive.call_method1(py, "open_member", ("/big.bin",))?;
            let ba2 = PyByteArray::new(py, &vec![0u8; len]);
            let n2: usize = handle.call_method1(py, "readinto", (&ba2,))?.extract(py)?;
            assert_eq!(n2, len);
            assert_eq!(ba2.to_vec(), payload);
            assert_eq!(
                handle.call_method0(py, "tell")?.extract::<u64>(py)?,
                len as u64
            );

            handle.call_method0(py, "close")?;
            archive.call_method0(py, "close")?;
            Ok(())
        })
        .unwrap();
    }

    /// Regression: mid-loop I/O errors in `MemberHandle::read` and `readinto`
    /// invalidate `reader_pos` so the next call re-seeks cleanly with no desync.
    #[test]
    fn regression_member_handle_mid_read_error_recovers_without_cursor_desync() {
        use std::io::{self, Read, Seek, SeekFrom};

        struct FlakyReader {
            data: Vec<u8>,
            pos: usize,
            calls: usize,
            fail_on_call: usize,
        }
        impl Read for FlakyReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == self.fail_on_call {
                    // Advance underlying cursor slightly before failing to simulate
                    // an unknown stream position after a mid-stream error.
                    self.pos = (self.pos + 7).min(self.data.len());
                    return Err(io::Error::other("injected transient read error"));
                }
                let rem = self.data.len().saturating_sub(self.pos);
                let n = rem.min(buf.len()).min(16);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl Seek for FlakyReader {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                let target = match from {
                    SeekFrom::Start(o) => o as usize,
                    SeekFrom::Current(d) => (self.pos as isize + d as isize).max(0) as usize,
                    SeekFrom::End(d) => (self.data.len() as isize + d as isize).max(0) as usize,
                };
                self.pos = target.min(self.data.len());
                Ok(self.pos as u64)
            }
        }

        let payload: Vec<u8> = (0u8..128).collect();
        Python::initialize();
        Python::attach(|py| -> PyResult<()> {
            // Case 1: failure inside MemberHandle::read().
            let flaky = FlakyReader {
                data: payload.clone(),
                pos: 0,
                calls: 0,
                fail_on_call: 2,
            };
            let handle = Py::new(
                py,
                MemberHandle {
                    state: Mutex::new(MemberState {
                        _session: None,
                        reader: Some(RangeReader::from_archive_read(Box::new(flaky), 128)),
                        pos: 0,
                        reader_pos: Some(0),
                        size: 128,
                    }),
                    handle_closed: AtomicBool::new(false),
                    archive_closed: Arc::new(AtomicBool::new(false)),
                    size: 128,
                },
            )?;
            let err = handle.call_method1(py, "read", (48i64,)).unwrap_err();
            assert!(err.is_instance_of::<RatarmountError>(py));
            // Position did not advance on failed read, and retry re-seeks to 0 cleanly.
            assert_eq!(handle.call_method0(py, "tell")?.extract::<u64>(py)?, 0);
            let recovered: Vec<u8> = handle.call_method1(py, "read", (48i64,))?.extract(py)?;
            assert_eq!(recovered, &payload[0..48]);
            assert_eq!(handle.call_method0(py, "tell")?.extract::<u64>(py)?, 48);

            // Case 2: failure inside MemberHandle::readinto().
            let flaky2 = FlakyReader {
                data: payload.clone(),
                pos: 0,
                calls: 0,
                fail_on_call: 2,
            };
            let handle2 = Py::new(
                py,
                MemberHandle {
                    state: Mutex::new(MemberState {
                        _session: None,
                        reader: Some(RangeReader::from_archive_read(Box::new(flaky2), 128)),
                        pos: 0,
                        reader_pos: Some(0),
                        size: 128,
                    }),
                    handle_closed: AtomicBool::new(false),
                    archive_closed: Arc::new(AtomicBool::new(false)),
                    size: 128,
                },
            )?;
            let ba = PyByteArray::new(py, &[0u8; 48]);
            let err2 = handle2.call_method1(py, "readinto", (&ba,)).unwrap_err();
            assert!(err2.is_instance_of::<RatarmountError>(py));
            assert_eq!(handle2.call_method0(py, "tell")?.extract::<u64>(py)?, 0);
            let n: usize = handle2.call_method1(py, "readinto", (&ba,))?.extract(py)?;
            assert_eq!(n, 48);
            assert_eq!(ba.to_vec(), &payload[0..48]);
            Ok(())
        })
        .unwrap();
    }

    /// Regression: concurrent `MemberHandle::tell`/`seek`/`close` must release
    /// the GIL before waiting on `self.state.lock()`, so blocking I/O in `read()`
    /// never stalls unrelated Python threads.
    #[test]
    fn regression_member_handle_concurrent_read_does_not_block_gil_for_tell_seek_close() {
        use std::io::{self, Read, Seek, SeekFrom};
        use std::sync::mpsc;

        struct BlockingReader {
            data: Vec<u8>,
            pos: usize,
            entered: Option<mpsc::Sender<()>>,
            release: Option<mpsc::Receiver<()>>,
        }
        impl Read for BlockingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.take() {
                    let _ = rx.recv();
                }
                let rem = self.data.len().saturating_sub(self.pos);
                let n = rem.min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl Seek for BlockingReader {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                let target = match from {
                    SeekFrom::Start(o) => o as usize,
                    SeekFrom::Current(d) => (self.pos as isize + d as isize).max(0) as usize,
                    SeekFrom::End(d) => (self.data.len() as isize + d as isize).max(0) as usize,
                };
                self.pos = target.min(self.data.len());
                Ok(self.pos as u64)
            }
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let reader = BlockingReader {
            data: b"0123456789abcdef".to_vec(),
            pos: 0,
            entered: Some(entered_tx),
            release: Some(release_rx),
        };

        Python::initialize();
        let handle = Python::attach(|py| {
            Py::new(
                py,
                MemberHandle {
                    state: Mutex::new(MemberState {
                        _session: None,
                        reader: Some(RangeReader::from_archive_read(Box::new(reader), 16)),
                        pos: 0,
                        reader_pos: Some(0),
                        size: 16,
                    }),
                    handle_closed: AtomicBool::new(false),
                    archive_closed: Arc::new(AtomicBool::new(false)),
                    size: 16,
                },
            )
            .unwrap()
        });

        let h_read = Python::attach(|py| handle.clone_ref(py));
        let t_read = std::thread::spawn(move || {
            Python::attach(|py| {
                let bytes: Vec<u8> = h_read
                    .call_method1(py, "read", (8i64,))
                    .unwrap()
                    .extract(py)
                    .unwrap();
                assert_eq!(bytes, b"01234567");
            });
        });

        // Wait until `t_read` holds `self.state.lock()` inside `read()`.
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reader entered");

        // Launch a thread calling `tell()` — if `tell()` locked while holding the
        // GIL, acquiring the GIL below would deadlock until `release_tx` fires.
        let h_tell = Python::attach(|py| handle.clone_ref(py));
        let (tell_started_tx, tell_started_rx) = mpsc::channel();
        let t_tell = std::thread::spawn(move || {
            let _ = tell_started_tx.send(());
            Python::attach(|py| {
                h_tell
                    .call_method0(py, "tell")
                    .unwrap()
                    .extract::<u64>(py)
                    .unwrap()
            })
        });
        tell_started_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Main thread must still acquire the GIL immediately while `t_read` is
        // blocked and `t_tell` is waiting on `self.state.lock()`.
        Python::attach(|py| {
            let dict = PyDict::new(py);
            dict.set_item("ok", true).unwrap();
            assert!(dict
                .get_item("ok")
                .unwrap()
                .unwrap()
                .extract::<bool>()
                .unwrap());
        });

        // Unblock `t_read`; `t_tell` should observe post-read position 8.
        release_tx.send(()).unwrap();
        t_read.join().unwrap();
        assert_eq!(t_tell.join().unwrap(), 8);

        Python::attach(|py| {
            assert_eq!(
                handle
                    .call_method1(py, "seek", (2i64, 0i32))
                    .unwrap()
                    .extract::<u64>(py)
                    .unwrap(),
                2
            );
            handle.call_method0(py, "close").unwrap();
        });
    }

    /// Regression: mutable `Folder`/`SingleFile` extents are refused by default
    /// (`allow_mutable=False`, SIGBUS guard) and permitted with `allow_mutable=True`,
    /// while immutable plain-TAR extents succeed by default. Also verifies v1
    /// `open()` fail-closed option validation and replaced-sidecar detection.
    #[test]
    fn regression_embedding_mutable_extent_guard_and_v1_open_validation() {
        let dir = tempfile::tempdir().unwrap();
        let tar = dir.path().join("imm.tar");
        let mut f = std::fs::File::create(&tar).unwrap();
        write_ustar_members(
            &mut f,
            &[UstarMember {
                xattrs: &[],
                path: "hello.txt",
                payload: UstarPayload::File {
                    bytes: b"hello-tar",
                },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
            }],
        )
        .unwrap();
        write_tar_eof(&mut f).unwrap();
        drop(f);

        let folder = dir.path().join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("item.bin"), b"folder-bytes").unwrap();
        let single = dir.path().join("single.bin");
        std::fs::write(&single, b"single-bytes").unwrap();

        Python::initialize();
        Python::attach(|py| -> PyResult<()> {
            let module = pyo3::wrap_pymodule!(_native)(py);
            let open_fn = module.getattr(py, "open")?;

            // Immutable TAR extent succeeds with default allow_mutable=False.
            let arch_tar = open_fn.call1(py, (tar.to_str().unwrap(),))?;
            let (_, _, len): (PathBuf, u64, u64) = arch_tar
                .call_method1(py, "extent", ("/hello.txt",))?
                .extract(py)?;
            assert_eq!(len, 9);
            arch_tar.call_method0(py, "close")?;

            // Mutable folder & single-file extents refuse by default, allow with allow_mutable=True.
            for (src, member_path, expected_len) in [
                (&folder, "/item.bin", 12u64),
                (&single, "/single.bin", 12u64),
            ] {
                let arch = open_fn.call1(py, (src.to_str().unwrap(),))?;
                let err = arch.call_method1(py, "extent", (member_path,)).unwrap_err();
                assert!(err.is_instance_of::<NotMappable>(py), "{err}");
                assert!(err.to_string().contains("SIGBUS"), "{err}");
                assert!(err.to_string().contains("allow_mutable=True"), "{err}");
                let kw = PyDict::new(py);
                kw.set_item("allow_mutable", true)?;
                let (_, offset, len): (PathBuf, u64, u64) = arch
                    .call_method(py, "extent", (member_path,), Some(&kw))?
                    .extract(py)?;
                assert_eq!(offset, 0);
                assert_eq!(len, expected_len);
                arch.call_method0(py, "close")?;
            }

            // Fail-closed v1 open() option validation.
            for (k1, v1, k2, v2) in [
                (
                    "read_only",
                    true.into_pyobject(py)?.to_owned().into_any(),
                    "recreate",
                    "if_invalid".into_pyobject(py)?.into_any(),
                ),
                (
                    "read_only",
                    true.into_pyobject(py)?.to_owned().into_any(),
                    "recreate",
                    "always".into_pyobject(py)?.into_any(),
                ),
                (
                    "recreate",
                    "never".into_pyobject(py)?.into_any(),
                    "index",
                    "temp".into_pyobject(py)?.into_any(),
                ),
                (
                    "read_only",
                    true.into_pyobject(py)?.to_owned().into_any(),
                    "index",
                    "temp".into_pyobject(py)?.into_any(),
                ),
            ] {
                let kw = PyDict::new(py);
                kw.set_item(k1, v1)?;
                kw.set_item(k2, v2)?;
                let err = open_fn
                    .call(py, (tar.to_str().unwrap(),), Some(&kw))
                    .unwrap_err();
                assert!(err.is_instance_of::<PyValueError>(py), "{k1}/{k2}: {err}");
            }
            let kw_empty = PyDict::new(py);
            kw_empty.set_item("index", "")?;
            let err_empty = open_fn
                .call(py, (tar.to_str().unwrap(),), Some(&kw_empty))
                .unwrap_err();
            assert!(err_empty.is_instance_of::<PyValueError>(py));

            // Replaced/mismatched sidecar in recreate="never" fails closed with RatarmountError.
            let other_tar = dir.path().join("other.tar");
            let mut f2 = std::fs::File::create(&other_tar).unwrap();
            write_ustar_members(
                &mut f2,
                &[UstarMember {
                    xattrs: &[],
                    path: "other.txt",
                    payload: UstarPayload::File {
                        bytes: b"different-archive-payload",
                    },
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                }],
            )
            .unwrap();
            write_tar_eof(&mut f2).unwrap();
            drop(f2);
            let kw_sidecar = PyDict::new(py);
            kw_sidecar.set_item("index", "sidecar")?;
            let other_arch = open_fn.call(py, (other_tar.to_str().unwrap(),), Some(&kw_sidecar))?;
            other_arch.call_method0(py, "close")?;
            let other_idx = dir.path().join("other.tar.index.sqlite");
            ratarmount_index::SqliteIndex::finalize_prepared(&other_idx).unwrap();
            let kw_mismatch = PyDict::new(py);
            kw_mismatch.set_item("index", other_idx.to_str().unwrap())?;
            kw_mismatch.set_item("recreate", "never")?;
            let mismatch_err = open_fn
                .call(py, (tar.to_str().unwrap(),), Some(&kw_mismatch))
                .unwrap_err();
            assert!(mismatch_err.is_instance_of::<RatarmountError>(py));
            assert!(
                mismatch_err.to_string().contains("corrupt or mismatched"),
                "{mismatch_err}"
            );

            Ok(())
        })
        .unwrap();
    }
}
