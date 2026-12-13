//! Seekable bzip2 via a true bit-block map (indexed_bzip2 class).
//!
//! At open we:
//! 1. Walk independent streams (`BZh[1-9]` members) and bit-scan block ranges
//! 2. Decode each block once (optionally in parallel) to learn uncompressed sizes
//! 3. Retain `{start_bit, end_bit, uncompressed_offset, uncompressed_size}` per block
//!
//! Readers seek by locating the covering block and re-decoding only that block
//! (last-block cache for sequential reads). When the bit scan fails (single
//! block, corrupt, empty), we fall back to a one-shot [`DecodedBody`] (still
//! multi-stream / multi-block parallel when `threads > 1` and the compressed
//! payload is in memory).
//!
//! # Python `bzip2blocks` parity
//!
//! SQLite / `indexed_bzip2.IndexedBzip2File.block_offsets()` pairs are
//! `(blockoffset, dataoffset) = (compressed_bit_offset, uncompressed_byte_offset)`.
//! The last entry is always an EOS sentinel; intermediate EOS markers (zero
//! decoded size) separate concatenated streams. Import via
//! [`open_seekable_bzip2_with_bzip2_blocks`] / [`SeekableBzip2::open_with_bzip2_blocks`]
//! skips the bit-scan + size-discovery pass when a valid map is supplied.
//! Export via [`export_bzip2_blocks`] / [`SeekableBzip2::bzip2_blocks`].
//!
//! **Density:** the live map is a sealed `Arc<Vec<BlockInfo>>` (SoA-like rows:
//! bit range + uncompressed offset/size). `Vec<(u64, u64)>` is the
//! Python/SQLite `bzip2blocks` import/export convenience type only — not the
//! per-block hot-path store.
//!
//! # Opening from paths and readers
//!
//! * **Path open**: compressed size ≤ [`IN_MEMORY_COMPRESSED_CAP`] (256 MiB)
//!   loads into `Arc<Vec<u8>>`; larger files keep an open [`File`] behind a
//!   mutex and never hold the full compressed blob in a `Vec`.
//! * **Reader open** (`Read + Seek`): same in-memory threshold; over-cap inputs
//!   are spooled to a tempfile so the map path can seek compressed ranges
//!   without an `Arc<Vec<u8>>` of multi‑GB data. Remote/HTTP range sources work
//!   the same (spool once at open).
//!
//! # Size policy
//!
//! * **In-memory store + slice bit-scan**: capped at [`IN_MEMORY_COMPRESSED_CAP`]
//!   / [`BIT_BLOCK_SCAN_MAX_BYTES`] (256 MiB).
//! * **File-backed store**: buffered sliding-window bit scan over the compressed
//!   stream with **no 256 MiB wall** — only residual limits are open-time CPU
//!   (one full pass + one decode per block for sizes) and on-demand per-block
//!   re-decode RAM. No mmap dependency.
//! * **Fallback**: scan/map failure → full decode via [`DecodedBody`] (memory
//!   or temp for uncompressed). Large file-backed fallback streams with
//!   [`bzip2::read::MultiBzDecoder`] (no parallel block path).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use bzip2::read::{BzDecoder, MultiBzDecoder};
use ratarmount_core::ParallelizationSpec;
use tempfile::NamedTempFile;

use crate::seekable_body::{DecodedBody, SeekRead, SeekableBody, DEFAULT_MEMORY_CAP};
use crate::{CompressError, Result};

/// Prefer an in-memory compressed store at or below this size (256 MiB).
///
/// Above this, path opens keep a shared [`File`]; generic readers spool to a
/// tempfile. Aligns with [`DEFAULT_MEMORY_CAP`].
const IN_MEMORY_COMPRESSED_CAP: u64 = DEFAULT_MEMORY_CAP;

/// Maximum compressed size for **in-memory** (`&[u8]`) bit-block scanning.
///
/// File-backed scans are not subject to this cap. Kept for slice helpers used
/// by the memory map path and parallel full-decode fallback.
const BIT_BLOCK_SCAN_MAX_BYTES: usize = IN_MEMORY_COMPRESSED_CAP as usize;

/// Read buffer size for file-backed sliding-window bit scans.
const BIT_SCAN_READ_BUF: usize = 256 * 1024;

/// Open bzip2 as a seekable body (bit-block map when possible, else full decode).
pub fn open_seekable_bzip2(path: impl AsRef<Path>) -> Result<Arc<dyn SeekableBody>> {
    open_seekable_bzip2_with_threads(path, 1)
}

/// Open bzip2 using up to `threads` workers for block size discovery / fallback decode.
///
/// `threads == 0` means “use CPU count” (Python `-P 0` semantics).
pub fn open_seekable_bzip2_with_threads(
    path: impl AsRef<Path>,
    threads: u32,
) -> Result<Arc<dyn SeekableBody>> {
    let path = path.as_ref();
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0203-M01","item":"ratarmount_compress::bzip2_seek::open_seekable_bzip2_with_threads","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    open_seekable_bzip2_with_file(file, len, threads, path, IN_MEMORY_COMPRESSED_CAP)
}

/// Open bzip2 from a seekable compressed reader (bit-block map when possible).
///
/// `archive_label` is stored for diagnostics ([`SeekableBody::path`] — URL or virtual name).
/// Compressed payloads ≤ [`IN_MEMORY_COMPRESSED_CAP`] are loaded into memory;
/// larger inputs are spooled to a tempfile for the file-backed map path.
pub fn open_seekable_bzip2_from_reader<R>(
    reader: R,
    archive_label: impl AsRef<Path>,
) -> Result<Arc<dyn SeekableBody>>
where
    R: Read + Seek,
{
    open_seekable_bzip2_with_threads_from_reader(reader, 1, archive_label)
}

/// Open bzip2 from a seekable compressed reader with a thread hint.
///
/// See [`open_seekable_bzip2_from_reader`]. `threads == 0` means “use CPU count”.
pub fn open_seekable_bzip2_with_threads_from_reader<R>(
    reader: R,
    threads: u32,
    archive_label: impl AsRef<Path>,
) -> Result<Arc<dyn SeekableBody>>
where
    R: Read + Seek,
{
    open_seekable_bzip2_from_reader_with_cap(
        reader,
        threads,
        archive_label.as_ref(),
        IN_MEMORY_COMPRESSED_CAP,
    )
}

/// Open seekable bzip2 using a Python-compatible `bzip2blocks` offset map.
///
/// `blocks` are `(blockoffset, dataoffset)` =
/// `(compressed_bit_offset, uncompressed_byte_offset)` pairs. The last entry is
/// the EOS sentinel (totals). Intermediate EOS markers (same `dataoffset` as the
/// next entry) separate multi-stream members. Skips bit-scan + size discovery.
pub fn open_seekable_bzip2_with_bzip2_blocks(
    path: impl AsRef<Path>,
    threads: u32,
    blocks: &[(u64, u64)],
) -> Result<Arc<dyn SeekableBody>> {
    let body = SeekableBzip2::open_with_bzip2_blocks(path, threads, blocks)?;
    Ok(body as Arc<dyn SeekableBody>)
}

/// Open seekable bzip2 from a reader using a Python-compatible `bzip2blocks` map.
///
/// See [`SeekableBzip2::open_with_bzip2_blocks_from_reader`].
pub fn open_seekable_bzip2_with_bzip2_blocks_from_reader<R>(
    reader: R,
    threads: u32,
    archive_label: impl AsRef<Path>,
    blocks: &[(u64, u64)],
) -> Result<Arc<dyn SeekableBody>>
where
    R: Read + Seek,
{
    let body =
        SeekableBzip2::open_with_bzip2_blocks_from_reader(reader, threads, archive_label, blocks)?;
    Ok(body as Arc<dyn SeekableBody>)
}

/// Scan a multi-block bzip2 file and export Python `bzip2blocks` pairs.
///
/// See [`export_bzip2_blocks_from_reader`].
pub fn export_bzip2_blocks(path: impl AsRef<Path>) -> Result<Vec<(u64, u64)>> {
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0204-M01","item":"ratarmount_compress::bzip2_seek::export_bzip2_blocks","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let mut file = File::open(path)?;
    export_bzip2_blocks_from_reader(&mut file)
}

/// Build Python `bzip2blocks` pairs from a seekable compressed stream.
///
/// Pairs are `(compressed_bit_offset, uncompressed_byte_offset)`. The last entry
/// is the EOS sentinel; multi-stream inputs include intermediate EOS markers.
/// Requires a multi-block map (≥2 real blocks), matching the seekable path.
pub fn export_bzip2_blocks_from_reader<R: Read + Seek>(reader: &mut R) -> Result<Vec<(u64, u64)>> {
    let len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    validate_bzip2_header_reader(reader, len)?;
    let store = if len <= IN_MEMORY_COMPRESSED_CAP {
        let mut compressed = Vec::with_capacity(len as usize);
        reader.read_to_end(&mut compressed)?;
        CompressedStore::Memory(Arc::new(compressed))
    } else {
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0205-M01","item":"ratarmount_compress::bzip2_seek::export_bzip2_blocks_from_reader","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
        )]
        let mut tmp = NamedTempFile::new()?;
        io::copy(reader, tmp.as_file_mut())?;
        tmp.as_file_mut().flush()?;
        let spool_len = tmp.as_file().metadata()?.len();
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0206-M01","item":"ratarmount_compress::bzip2_seek::export_bzip2_blocks_from_reader","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let reopened = tmp.reopen()?;
        CompressedStore::shared_file(reopened, spool_len, Some(tmp))
    };
    let blocks = try_build_bit_block_map_store(&store, 1)?;
    let uncompressed_size = blocks
        .last()
        .map(|b| b.uncompressed_offset + b.uncompressed_size)
        .unwrap_or(0);
    Ok(bzip2_blocks_from_block_infos(&blocks, uncompressed_size))
}

/// Path open with an explicit in-memory size threshold (used by tests to force
/// the file-backed store on small fixtures).
fn open_seekable_bzip2_with_file(
    mut file: File,
    len: u64,
    threads: u32,
    path: &Path,
    memory_cap: u64,
) -> Result<Arc<dyn SeekableBody>> {
    let threads = ParallelizationSpec::resolve_zero(threads).max(1);
    validate_bzip2_header_reader(&mut file, len)?;
    let store = if len <= memory_cap {
        let mut compressed = Vec::with_capacity(len as usize);
        file.read_to_end(&mut compressed)?;
        if compressed.len() as u64 != len && len > 0 {
            // Metadata size can race; trust what we read.
        }
        CompressedStore::Memory(Arc::new(compressed))
    } else {
        CompressedStore::shared_file(file, len, None)
    };
    finish_open(path, store, threads)
}

fn open_seekable_bzip2_from_reader_with_cap<R>(
    mut reader: R,
    threads: u32,
    path: &Path,
    memory_cap: u64,
) -> Result<Arc<dyn SeekableBody>>
where
    R: Read + Seek,
{
    let threads = ParallelizationSpec::resolve_zero(threads).max(1);
    let len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    validate_bzip2_header_reader(&mut reader, len)?;

    let store = if len <= memory_cap {
        let mut compressed = Vec::with_capacity(len as usize);
        reader.read_to_end(&mut compressed)?;
        CompressedStore::Memory(Arc::new(compressed))
    } else {
        // Spool once so we retain seekable compressed storage without Arc<Vec>.
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0207-M01","item":"ratarmount_compress::bzip2_seek::open_seekable_bzip2_from_reader_with_cap","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
        )]
        let mut tmp = NamedTempFile::new()?;
        io::copy(&mut reader, tmp.as_file_mut())?;
        tmp.as_file_mut().flush()?;
        let spool_len = tmp.as_file().metadata()?.len();
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0208-M01","item":"ratarmount_compress::bzip2_seek::open_seekable_bzip2_from_reader_with_cap","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let reopened = tmp.reopen()?;
        CompressedStore::shared_file(reopened, spool_len, Some(tmp))
    };
    finish_open(path, store, threads)
}

fn validate_bzip2_header_reader<R: Read + Seek>(reader: &mut R, len: u64) -> Result<()> {
    if len < 4 {
        return Err(CompressError::Msg("not a bzip2 stream".into()));
    }
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    reader.seek(SeekFrom::Start(0))?;
    if !is_bzh_header(&header) {
        return Err(CompressError::Msg("not a bzip2 stream".into()));
    }
    Ok(())
}

fn finish_open(path: &Path, store: CompressedStore, threads: u32) -> Result<Arc<dyn SeekableBody>> {
    match try_build_bit_block_map_store(&store, threads) {
        Ok(blocks) if blocks.len() >= 2 => {
            let uncompressed_size = blocks
                .last()
                .map(|b| b.uncompressed_offset + b.uncompressed_size)
                .unwrap_or(0);
            return Ok(Arc::new(SeekableBzip2 {
                path: path.to_path_buf(),
                store,
                blocks: Arc::new(blocks),
                uncompressed_size,
                from_bzip2_blocks: false,
            }));
        }
        Ok(_) | Err(_) => {
            // Single block, corrupt scan, etc. → full decode.
        }
    }

    full_decode_from_store(path, store, threads)
}

fn full_decode_body(path: &Path, compressed: &[u8], threads: u32) -> Result<Arc<dyn SeekableBody>> {
    let decoded = if threads > 1 {
        match try_parallel_decode(compressed, threads) {
            Ok(data) => data,
            Err(_) => decode_sequential(compressed)?,
        }
    } else {
        decode_sequential(compressed)?
    };

    if decoded.len() as u64 <= DEFAULT_MEMORY_CAP {
        Ok(DecodedBody::from_bytes(path, "bzip2", decoded)?)
    } else {
        let cursor = std::io::Cursor::new(decoded);
        let body = DecodedBody::from_decoder(path, "bzip2", cursor, DEFAULT_MEMORY_CAP)?;
        Ok(body)
    }
}

fn full_decode_from_store(
    path: &Path,
    store: CompressedStore,
    threads: u32,
) -> Result<Arc<dyn SeekableBody>> {
    match store {
        CompressedStore::Memory(v) => full_decode_body(path, &v, threads),
        CompressedStore::Shared(shared) => {
            // Stream multi-member bzip2 without loading the compressed blob.
            let mut guard = shared
                .inner
                .lock()
                .map_err(|_| CompressError::Msg("bzip2 compressed store lock poisoned".into()))?;
            guard.seek(SeekFrom::Start(0))?;
            let dec = MultiBzDecoder::new(&mut **guard);
            let body = DecodedBody::from_decoder(path, "bzip2", dec, DEFAULT_MEMORY_CAP)?;
            Ok(body as Arc<dyn SeekableBody>)
        }
    }
}

/// Per-block restart record (absolute bit offsets into the full compressed blob).
#[derive(Clone, Debug)]
struct BlockInfo {
    /// Stream header `BZh[1-9]` for reconstructing a single-block stream.
    header: [u8; 4],
    start_bit: u64,
    end_bit: u64,
    uncompressed_offset: u64,
    uncompressed_size: u64,
}

/// Retained compressed payload for the bit-block map path.
#[derive(Clone)]
enum CompressedStore {
    Memory(Arc<Vec<u8>>),
    Shared(Arc<SharedCompressed>),
}

/// Shared seekable compressed source (path [`File`] or tempfile spool).
struct SharedCompressed {
    inner: Mutex<Box<dyn SeekRead>>,
    len: u64,
    /// True only when `inner` is an open local [`File`] or private [`NamedTempFile`]
    /// snapshot (never an arbitrary/remote `Read + Seek` stream).
    fd_pinned: bool,
    /// Keeps a spool tempfile alive for the lifetime of the store.
    _keep: Option<NamedTempFile>,
}

impl CompressedStore {
    fn shared_file(file: File, len: u64, keep: Option<NamedTempFile>) -> Self {
        CompressedStore::Shared(Arc::new(SharedCompressed {
            inner: Mutex::new(Box::new(file)),
            len,
            fd_pinned: true,
            _keep: keep,
        }))
    }

    fn is_immutable(&self) -> bool {
        match self {
            CompressedStore::Memory(_) => true,
            CompressedStore::Shared(s) => s.fd_pinned,
        }
    }

    fn len(&self) -> u64 {
        match self {
            CompressedStore::Memory(v) => v.len() as u64,
            CompressedStore::Shared(s) => s.len,
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read range overflow"))?;
        if end > self.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past end of compressed store",
            ));
        }
        match self {
            CompressedStore::Memory(v) => {
                let start = offset as usize;
                buf.copy_from_slice(&v[start..start + buf.len()]);
                Ok(())
            }
            CompressedStore::Shared(s) => {
                let mut guard = s
                    .inner
                    .lock()
                    .map_err(|_| io::Error::other("bzip2 compressed store lock poisoned"))?;
                guard.seek(SeekFrom::Start(offset))?;
                guard.read_exact(buf)
            }
        }
    }

    fn read_range(&self, start: u64, end: u64) -> io::Result<Vec<u8>> {
        if end < start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid compressed range",
            ));
        }
        let mut buf = vec![0u8; (end - start) as usize];
        self.read_exact_at(start, &mut buf)?;
        Ok(buf)
    }
}

/// Seekable bzip2 body backed by a retained bit-block map.
pub struct SeekableBzip2 {
    path: PathBuf,
    store: CompressedStore,
    blocks: Arc<Vec<BlockInfo>>,
    uncompressed_size: u64,
    /// True when the map was imported from Python `bzip2blocks` pairs.
    from_bzip2_blocks: bool,
}

impl SeekableBzip2 {
    /// Open using a Python-compatible `bzip2blocks` map (no bit-scan / size rescan).
    ///
    /// `blocks` are `(blockoffset, dataoffset)` =
    /// `(compressed_bit_offset, uncompressed_byte_offset)` pairs; the last entry
    /// is the EOS sentinel. See module docs.
    /// `threads` is accepted for API parity (`0` → CPU count); random access
    /// re-decodes individual blocks on demand.
    pub fn open_with_bzip2_blocks(
        path: impl AsRef<Path>,
        threads: u32,
        blocks: &[(u64, u64)],
    ) -> Result<Arc<Self>> {
        let path = path.as_ref();
        let _threads = ParallelizationSpec::resolve_zero(threads).max(1);
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0209-M01","item":"<ratarmount_compress::bzip2_seek::SeekableBzip2>::open_with_bzip2_blocks","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut file = file;
        validate_bzip2_header_reader(&mut file, len)?;
        let store = if len <= IN_MEMORY_COMPRESSED_CAP {
            let mut compressed = Vec::with_capacity(len as usize);
            file.read_to_end(&mut compressed)?;
            CompressedStore::Memory(Arc::new(compressed))
        } else {
            CompressedStore::shared_file(file, len, None)
        };
        Self::from_store_and_bzip2_blocks(path, store, blocks)
    }

    /// Open from a seekable stream using a Python-compatible `bzip2blocks` map.
    ///
    /// See [`Self::open_with_bzip2_blocks`].
    pub fn open_with_bzip2_blocks_from_reader<R>(
        mut reader: R,
        threads: u32,
        archive_label: impl AsRef<Path>,
        blocks: &[(u64, u64)],
    ) -> Result<Arc<Self>>
    where
        R: Read + Seek,
    {
        let path = archive_label.as_ref();
        let _threads = ParallelizationSpec::resolve_zero(threads).max(1);
        let len = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;
        validate_bzip2_header_reader(&mut reader, len)?;
        let store = if len <= IN_MEMORY_COMPRESSED_CAP {
            let mut compressed = Vec::with_capacity(len as usize);
            reader.read_to_end(&mut compressed)?;
            CompressedStore::Memory(Arc::new(compressed))
        } else {
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0210-M01","item":"<ratarmount_compress::bzip2_seek::SeekableBzip2>::open_with_bzip2_blocks_from_reader","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
            )]
            let mut tmp = NamedTempFile::new()?;
            io::copy(&mut reader, tmp.as_file_mut())?;
            tmp.as_file_mut().flush()?;
            let spool_len = tmp.as_file().metadata()?.len();
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0211-M01","item":"<ratarmount_compress::bzip2_seek::SeekableBzip2>::open_with_bzip2_blocks_from_reader","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
            )]
            let reopened = tmp.reopen()?;
            CompressedStore::shared_file(reopened, spool_len, Some(tmp))
        };
        Self::from_store_and_bzip2_blocks(path, store, blocks)
    }

    fn from_store_and_bzip2_blocks(
        path: &Path,
        store: CompressedStore,
        blocks: &[(u64, u64)],
    ) -> Result<Arc<Self>> {
        let (block_infos, uncompressed_size) = blocks_from_bzip2_blocks(blocks, &store)?;
        // Best-effort bounds check: last real block end must fit in the store.
        if let Some(last) = block_infos.last() {
            let end_byte = last.end_bit.div_ceil(8);
            if end_byte > store.len() {
                return Err(CompressError::Msg(format!(
                    "bzip2blocks compressed end bit {} exceeds file size {} bytes",
                    last.end_bit,
                    store.len()
                )));
            }
        }
        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            store,
            blocks: Arc::new(block_infos),
            uncompressed_size,
            from_bzip2_blocks: true,
        }))
    }

    /// Diagnostic: whether the block map was imported from `bzip2blocks` pairs.
    pub fn used_bzip2_blocks(&self) -> bool {
        self.from_bzip2_blocks
    }

    /// Export Python-compatible `bzip2blocks` pairs including the EOS sentinel.
    pub fn bzip2_blocks(&self) -> Vec<(u64, u64)> {
        bzip2_blocks_from_block_infos(&self.blocks, self.uncompressed_size)
    }
}

impl SeekableBody for SeekableBzip2 {
    fn path(&self) -> &Path {
        &self.path
    }

    fn size(&self) -> u64 {
        self.uncompressed_size
    }

    fn open_reader(&self) -> io::Result<Box<dyn SeekRead>> {
        Ok(Box::new(Bzip2BlockReader {
            store: self.store.clone(),
            blocks: Arc::clone(&self.blocks),
            size: self.uncompressed_size,
            pos: 0,
            cache_idx: None,
            cache_data: Vec::new(),
        }))
    }

    fn kind(&self) -> &'static str {
        "bzip2-blocks"
    }

    fn checkpoint_count(&self) -> usize {
        self.blocks.len().max(1)
    }

    fn is_immutable(&self) -> bool {
        self.store.is_immutable()
    }
}

struct Bzip2BlockReader {
    store: CompressedStore,
    blocks: Arc<Vec<BlockInfo>>,
    size: u64,
    pos: u64,
    cache_idx: Option<usize>,
    cache_data: Vec<u8>,
}

impl Bzip2BlockReader {
    fn find_block(&self, pos: u64) -> (usize, u64) {
        if self.blocks.is_empty() {
            return (0, 0);
        }
        if pos >= self.size {
            let last = self.blocks.len() - 1;
            return (last, self.blocks[last].uncompressed_size);
        }
        // First block whose end is strictly past `pos`.
        let idx = self
            .blocks
            .partition_point(|b| b.uncompressed_offset + b.uncompressed_size <= pos);
        let idx = idx.min(self.blocks.len() - 1);
        let within = pos.saturating_sub(self.blocks[idx].uncompressed_offset);
        (idx, within)
    }

    fn ensure_block(&mut self, idx: usize) -> io::Result<()> {
        if self.cache_idx == Some(idx) {
            return Ok(());
        }
        let b = &self.blocks[idx];
        let plain = decode_one_block_store(&self.store, b.header, b.start_bit, b.end_bit)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.cache_idx = Some(idx);
        self.cache_data = plain;
        Ok(())
    }
}

impl Read for Bzip2BlockReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        let (idx, within) = self.find_block(self.pos);
        self.ensure_block(idx)?;
        let into = within as usize;
        if into >= self.cache_data.len() {
            return Ok(0);
        }
        let n = (self.cache_data.len() - into).min(buf.len());
        buf[..n].copy_from_slice(&self.cache_data[into..into + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Bzip2BlockReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(o) => o as i64,
            SeekFrom::End(o) => self.size as i64 + o,
            SeekFrom::Current(o) => self.pos as i64 + o,
        };
        if new < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// Convert an internal block map to Python `bzip2blocks` pairs (with EOS sentinels).
///
/// Pair *i* is `(start_bit, uncompressed_offset)` for real block *i*. After the
/// last block of each stream an EOS entry `(eos_bit, data_end)` is emitted
/// (same `dataoffset` as the next stream's first block when multi-stream). The
/// final pair is always the last stream's EOS sentinel.
fn bzip2_blocks_from_block_infos(blocks: &[BlockInfo], uncompressed_size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(blocks.len() + 2);
    if blocks.is_empty() {
        out.push((0, uncompressed_size));
        return out;
    }
    for (i, b) in blocks.iter().enumerate() {
        out.push((b.start_bit, b.uncompressed_offset));
        let data_end = b.uncompressed_offset + b.uncompressed_size;
        let is_last = i + 1 == blocks.len();
        // Within a stream, end_bit of block i equals start_bit of block i+1.
        // At stream boundaries (and EOF) end_bit is the EOS magic start.
        let stream_break = is_last || blocks[i + 1].start_bit != b.end_bit;
        if stream_break {
            out.push((b.end_bit, data_end));
        }
    }
    // Ensure totals match even if the last real block was empty.
    if let Some(last) = out.last_mut() {
        last.1 = last.1.max(uncompressed_size);
    }
    out
}

/// Convert Python `bzip2blocks` pairs into an internal block map.
///
/// Each pair is `(blockoffset, dataoffset)` =
/// `(compressed_bit_offset, uncompressed_byte_offset)`. Pairs must be sorted
/// with bit offsets strictly increasing and data offsets non-decreasing.
/// Intermediate EOS markers have the same `dataoffset` as the following entry;
/// the last entry is always the EOS sentinel.
///
/// Stream headers (`BZh[1-9]`) are read from `store` at stream starts so
/// multi-stream maps re-decode correctly without a full bit scan.
///
/// Returns `(blocks, total_uncompressed_size)`.
fn blocks_from_bzip2_blocks(
    pairs: &[(u64, u64)],
    store: &CompressedStore,
) -> Result<(Vec<BlockInfo>, u64)> {
    if pairs.len() < 2 {
        return Err(CompressError::Msg(
            "bzip2blocks map needs at least one block start and an EOS sentinel".into(),
        ));
    }
    if pairs[0].1 != 0 {
        return Err(CompressError::Msg(
            "bzip2blocks requires an initial block at data offset 0".into(),
        ));
    }
    for window in pairs.windows(2) {
        let (c0, d0) = window[0];
        let (c1, d1) = window[1];
        if c1 <= c0 {
            return Err(CompressError::Msg(format!(
                "bzip2blocks bit offsets not strictly increasing: {c0} -> {c1}"
            )));
        }
        if d1 < d0 {
            return Err(CompressError::Msg(format!(
                "bzip2blocks data offsets not monotonic: {d0} -> {d1}"
            )));
        }
    }

    validate_bzip2_blocks_terminal(store, pairs[pairs.len() - 1].0)?;
    let mut header = read_bzh_header_at(store, 0)?;
    let mut blocks = Vec::with_capacity(pairs.len().saturating_sub(1));
    // Last pair is always EOS; only consider starts among pairs[0..len-1].
    for i in 0..pairs.len() - 1 {
        let (c0, d0) = pairs[i];
        let (c1, d1) = pairs[i + 1];
        if d1 == d0 {
            // Intermediate EOS marker — next real block may start a new stream.
            if let Ok(h) = read_header_after_eos(store, c0) {
                header = h;
            }
            continue;
        }
        let u_size = d1 - d0;
        if c1 <= c0 + 48 {
            return Err(CompressError::Msg(format!(
                "bzip2blocks degenerate block at bit {c0} (end {c1})"
            )));
        }
        blocks.push(BlockInfo {
            header,
            start_bit: c0,
            end_bit: c1,
            uncompressed_offset: d0,
            uncompressed_size: u_size,
        });
    }
    if blocks.is_empty() {
        return Err(CompressError::Msg(
            "bzip2blocks map produced no real blocks".into(),
        ));
    }
    let total_uncomp = pairs[pairs.len() - 1].1;
    Ok((blocks, total_uncomp))
}

/// Check the exact terminal bit alignment without scanning or decoding blocks.
fn validate_bzip2_blocks_terminal(store: &CompressedStore, eos_bit: u64) -> Result<()> {
    let end = eos_bit
        .checked_add(80)
        .filter(|n| n.div_ceil(8) <= store.len())
        .ok_or_else(|| {
            CompressError::Msg("bzip2blocks terminal EOS/CRC is truncated or out of bounds".into())
        })?;
    let first_byte = eos_bit / 8;
    let count = (end.div_ceil(8) - first_byte) as usize;
    let mut bytes = [0; 11];
    store.read_exact_at(first_byte, &mut bytes[..count])?;
    if read_bits_msb(&bytes[..count], eos_bit % 8, 48) != Some(EOS_MAGIC) {
        return Err(CompressError::Msg(
            "bzip2blocks terminal sentinel is not a genuine EOS marker".into(),
        ));
    }
    if read_header_after_eos(store, eos_bit).is_ok() {
        return Err(CompressError::Msg(
            "bzip2blocks terminal sentinel omits a following BZh stream".into(),
        ));
    }
    Ok(())
}

/// Read a 4-byte `BZh[1-9]` header at absolute byte `offset`.
fn read_bzh_header_at(store: &CompressedStore, byte_offset: u64) -> Result<[u8; 4]> {
    let mut header = [0u8; 4];
    store
        .read_exact_at(byte_offset, &mut header)
        .map_err(|e| CompressError::Msg(format!("bzip2 header read at {byte_offset}: {e}")))?;
    if !is_bzh_header(&header) {
        return Err(CompressError::Msg(format!(
            "bzip2blocks expected BZh header at byte {byte_offset}"
        )));
    }
    Ok(header)
}

/// Locate the next stream header after an EOS magic at `eos_bit`.
///
/// EOS (48) + CRC (32), pad to next byte, skip zero padding, then `BZh[1-9]`.
fn read_header_after_eos(store: &CompressedStore, eos_bit: u64) -> Result<[u8; 4]> {
    let after_bits = eos_bit.saturating_add(48 + 32);
    let mut byte_pos = after_bits.div_ceil(8);
    let len = store.len();
    while byte_pos < len {
        let mut b = [0u8; 1];
        store
            .read_exact_at(byte_pos, &mut b)
            .map_err(|e| CompressError::Msg(format!("bzip2 pad read: {e}")))?;
        if b[0] != 0 {
            break;
        }
        byte_pos += 1;
    }
    if byte_pos + 4 > len {
        return Err(CompressError::Msg(
            "bzip2blocks EOS has no following stream header".into(),
        ));
    }
    read_bzh_header_at(store, byte_pos)
}

/// True when `compressed_len` is within the **in-memory** bit-block scan budget.
#[inline]
fn bit_scan_size_ok(compressed_len: usize) -> bool {
    compressed_len <= BIT_BLOCK_SCAN_MAX_BYTES
}

fn reject_if_too_large_for_bit_scan(compressed_len: usize) -> Result<()> {
    if bit_scan_size_ok(compressed_len) {
        return Ok(());
    }
    Err(CompressError::Msg(format!(
        "bzip2 block scan skipped (in-memory file large: {compressed_len} bytes > {BIT_BLOCK_SCAN_MAX_BYTES} byte cap)"
    )))
}

/// Build a global block map from the retained compressed store.
fn try_build_bit_block_map_store(store: &CompressedStore, threads: u32) -> Result<Vec<BlockInfo>> {
    match store {
        CompressedStore::Memory(v) => try_build_bit_block_map(v, threads),
        CompressedStore::Shared(_) => try_build_bit_block_map_file(store, threads),
    }
}

/// Build a global block map across one or more concatenated bzip2 streams (memory).
///
/// Fails (caller falls back to full decode) when:
/// * the in-memory buffer is larger than [`BIT_BLOCK_SCAN_MAX_BYTES`]
/// * fewer than 2 blocks are found overall
/// * magic scan / block decode fails
fn try_build_bit_block_map(compressed: &[u8], threads: u32) -> Result<Vec<BlockInfo>> {
    reject_if_too_large_for_bit_scan(compressed.len())?;

    let mut all_blocks: Vec<BlockInfo> = Vec::new();
    let mut u_off = 0u64;
    let mut byte_pos = 0usize;

    while byte_pos + 4 <= compressed.len() && is_bzh_header(&compressed[byte_pos..]) {
        let header: [u8; 4] = compressed[byte_pos..byte_pos + 4].try_into().unwrap();
        let stream = &compressed[byte_pos..];
        let ranges = scan_block_bit_ranges(stream)?;
        if ranges.is_empty() {
            return Err(CompressError::Msg("no bzip2 blocks in stream".into()));
        }

        let sizes = decode_block_sizes(header, stream, &ranges, threads)?;
        if sizes.len() != ranges.len() {
            return Err(CompressError::Msg("bzip2 block size count mismatch".into()));
        }

        let bit_base = (byte_pos as u64) * 8;
        for (i, &(start_bit, end_bit)) in ranges.iter().enumerate() {
            let usize_ = sizes[i];
            all_blocks.push(BlockInfo {
                header,
                start_bit: bit_base + start_bit,
                end_bit: bit_base + end_bit,
                uncompressed_offset: u_off,
                uncompressed_size: usize_,
            });
            u_off += usize_;
        }

        // Last range end is the bit offset of EOS magic within this stream.
        let eos_bit = ranges.last().unwrap().1;
        // EOS (48) + CRC (32); then pad to next byte for the next stream member.
        let after_stream_bits = eos_bit + 48 + 32;
        let stream_bytes = after_stream_bits.div_ceil(8) as usize;
        if stream_bytes == 0 {
            return Err(CompressError::Msg("degenerate bzip2 stream length".into()));
        }
        byte_pos += stream_bytes;

        // Skip any zero padding between members (defensive).
        while byte_pos < compressed.len() && compressed[byte_pos] == 0 {
            byte_pos += 1;
        }
    }

    if all_blocks.is_empty() {
        return Err(CompressError::Msg("no bzip2 blocks indexed".into()));
    }
    // Require multi-block map; single-block falls back to DecodedBody.
    if all_blocks.len() < 2 {
        return Err(CompressError::Msg(
            "single bzip2 block; full-decode path".into(),
        ));
    }
    Ok(all_blocks)
}

/// File-backed multi-stream bit-block map (no compressed-size RAM cap).
fn try_build_bit_block_map_file(store: &CompressedStore, threads: u32) -> Result<Vec<BlockInfo>> {
    let len = store.len();
    let mut all_blocks: Vec<BlockInfo> = Vec::new();
    let mut u_off = 0u64;
    let mut byte_pos = 0u64;

    while byte_pos + 4 <= len {
        let mut header = [0u8; 4];
        store
            .read_exact_at(byte_pos, &mut header)
            .map_err(|e| CompressError::Msg(format!("bzip2 header read: {e}")))?;
        if !is_bzh_header(&header) {
            break;
        }

        let remaining = len - byte_pos;
        let ranges = scan_block_bit_ranges_at(store, byte_pos, remaining)?;
        if ranges.is_empty() {
            return Err(CompressError::Msg("no bzip2 blocks in stream".into()));
        }

        // Absolute bit offsets into the full compressed blob.
        let bit_base = byte_pos * 8;
        let abs_ranges: Vec<(u64, u64)> = ranges
            .iter()
            .map(|&(s, e)| (bit_base + s, bit_base + e))
            .collect();

        let sizes = decode_block_sizes_store(header, store, &abs_ranges, threads)?;
        if sizes.len() != abs_ranges.len() {
            return Err(CompressError::Msg("bzip2 block size count mismatch".into()));
        }

        for (i, &(start_bit, end_bit)) in abs_ranges.iter().enumerate() {
            let usize_ = sizes[i];
            all_blocks.push(BlockInfo {
                header,
                start_bit,
                end_bit,
                uncompressed_offset: u_off,
                uncompressed_size: usize_,
            });
            u_off += usize_;
        }

        let eos_bit = ranges.last().unwrap().1;
        let after_stream_bits = eos_bit + 48 + 32;
        let stream_bytes = after_stream_bits.div_ceil(8);
        if stream_bytes == 0 {
            return Err(CompressError::Msg("degenerate bzip2 stream length".into()));
        }
        byte_pos += stream_bytes;

        while byte_pos < len {
            let mut b = [0u8; 1];
            store
                .read_exact_at(byte_pos, &mut b)
                .map_err(|e| CompressError::Msg(format!("bzip2 pad read: {e}")))?;
            if b[0] != 0 {
                break;
            }
            byte_pos += 1;
        }
    }

    if all_blocks.is_empty() {
        return Err(CompressError::Msg("no bzip2 blocks indexed".into()));
    }
    if all_blocks.len() < 2 {
        return Err(CompressError::Msg(
            "single bzip2 block; full-decode path".into(),
        ));
    }
    Ok(all_blocks)
}

/// Decode each block (optionally in parallel) and return uncompressed sizes.
fn decode_block_sizes(
    header: [u8; 4],
    stream: &[u8],
    ranges: &[(u64, u64)],
    threads: u32,
) -> Result<Vec<u64>> {
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    if threads <= 1 || ranges.len() == 1 {
        let mut sizes = Vec::with_capacity(ranges.len());
        for &(start_bit, end_bit) in ranges {
            let plain = decode_one_block(header, stream, start_bit, end_bit)?;
            sizes.push(plain.len() as u64);
        }
        return Ok(sizes);
    }

    let n_workers = (threads as usize).min(ranges.len()).max(1);
    let mut results: Vec<Option<Result<u64>>> = (0..ranges.len()).map(|_| None).collect();

    thread::scope(|scope| {
        let chunk = ranges.len().div_ceil(n_workers).max(1);
        let mut handles = Vec::new();
        for (worker_id, range_chunk) in ranges.chunks(chunk).enumerate() {
            let base = worker_id * chunk;
            let owned: Vec<(u64, u64)> = range_chunk.to_vec();
            handles.push(scope.spawn(move || {
                let mut outs = Vec::with_capacity(owned.len());
                for &(start_bit, end_bit) in &owned {
                    outs.push(
                        decode_one_block(header, stream, start_bit, end_bit)
                            .map(|p| p.len() as u64),
                    );
                }
                (base, outs)
            }));
        }
        for h in handles {
            if let Ok((base, outs)) = h.join() {
                for (i, r) in outs.into_iter().enumerate() {
                    results[base + i] = Some(r);
                }
            }
        }
    });

    let mut sizes = Vec::with_capacity(results.len());
    for r in results {
        sizes.push(r.ok_or_else(|| CompressError::Msg("bzip2 size worker missing".into()))??);
    }
    Ok(sizes)
}

/// Decode block sizes from absolute bit ranges against a compressed store.
fn decode_block_sizes_store(
    header: [u8; 4],
    store: &CompressedStore,
    ranges: &[(u64, u64)],
    threads: u32,
) -> Result<Vec<u64>> {
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    if threads <= 1 || ranges.len() == 1 {
        let mut sizes = Vec::with_capacity(ranges.len());
        for &(start_bit, end_bit) in ranges {
            let plain = decode_one_block_store(store, header, start_bit, end_bit)?;
            sizes.push(plain.len() as u64);
        }
        return Ok(sizes);
    }

    // Parallel size discovery: each worker loads its own compressed range.
    let n_workers = (threads as usize).min(ranges.len()).max(1);
    let mut results: Vec<Option<Result<u64>>> = (0..ranges.len()).map(|_| None).collect();
    let store_ref = store;

    thread::scope(|scope| {
        let chunk = ranges.len().div_ceil(n_workers).max(1);
        let mut handles = Vec::new();
        for (worker_id, range_chunk) in ranges.chunks(chunk).enumerate() {
            let base = worker_id * chunk;
            let owned: Vec<(u64, u64)> = range_chunk.to_vec();
            handles.push(scope.spawn(move || {
                let mut outs = Vec::with_capacity(owned.len());
                for &(start_bit, end_bit) in &owned {
                    outs.push(
                        decode_one_block_store(store_ref, header, start_bit, end_bit)
                            .map(|p| p.len() as u64),
                    );
                }
                (base, outs)
            }));
        }
        for h in handles {
            if let Ok((base, outs)) = h.join() {
                for (i, r) in outs.into_iter().enumerate() {
                    results[base + i] = Some(r);
                }
            }
        }
    });

    let mut sizes = Vec::with_capacity(results.len());
    for r in results {
        sizes.push(r.ok_or_else(|| CompressError::Msg("bzip2 size worker missing".into()))??);
    }
    Ok(sizes)
}

/// Decode one or more concatenated bzip2 streams (libbz2 stops at the first
/// stream end; we restart for subsequent `BZh` members).
fn decode_sequential(compressed: &[u8]) -> Result<Vec<u8>> {
    if let Some(parts) = split_bzip2_streams_at_markers(compressed) {
        let mut out = Vec::new();
        for part in parts {
            out.extend(decode_one_stream(part)?);
        }
        return Ok(out);
    }
    decode_one_stream(compressed)
}

fn decode_one_stream(compressed: &[u8]) -> Result<Vec<u8>> {
    let mut dec = BzDecoder::new(compressed);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| CompressError::Msg(format!("bzip2 decode: {e}")))?;
    Ok(out)
}

/// Parallel decode entry: prefer independent concatenated streams; fall back to bit-level
/// multi-block when a cheap scan finds ≥2 blocks.
fn try_parallel_decode(compressed: &[u8], threads: u32) -> Result<Vec<u8>> {
    if let Some(parts) = split_bzip2_streams_at_markers(compressed) {
        if parts.len() >= 2 {
            return parallel_map_decode_slices(&parts, threads);
        }
    }
    // Multi-block within one stream (best-effort; may fail and fall back).
    try_parallel_block_decode(compressed, threads)
}

/// Find concatenated independent bzip2 streams by locating `BZh[1-9]` markers and
/// verifying each segment decodes on its own (no full pre-pass of the joined stream).
fn split_bzip2_streams_at_markers(compressed: &[u8]) -> Option<Vec<&[u8]>> {
    if !is_bzh_header(compressed) {
        return None;
    }
    let mut markers = vec![0usize];
    for i in 4..compressed.len().saturating_sub(3) {
        if is_bzh_header(&compressed[i..]) {
            markers.push(i);
        }
    }
    if markers.len() < 2 {
        return None;
    }
    markers.push(compressed.len());
    let mut parts = Vec::with_capacity(markers.len() - 1);
    for w in markers.windows(2) {
        let slice = &compressed[w[0]..w[1]];
        // Reject empty / tiny segments and false-positive mid-stream BZh.
        if slice.len() < 14 {
            return None;
        }
        if decode_one_stream(slice).is_err() {
            return None;
        }
        parts.push(slice);
    }
    Some(parts)
}

fn parallel_map_decode_slices(parts: &[&[u8]], threads: u32) -> Result<Vec<u8>> {
    let owned: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    parallel_map_decode(&owned, threads)
}

fn is_bzh_header(data: &[u8]) -> bool {
    data.len() >= 4
        && data[0] == b'B'
        && data[1] == b'Z'
        && data[2] == b'h'
        && (b'1'..=b'9').contains(&data[3])
}

fn parallel_map_decode(parts: &[Vec<u8>], threads: u32) -> Result<Vec<u8>> {
    let n_workers = (threads as usize).min(parts.len()).max(1);
    let mut results: Vec<Option<Result<Vec<u8>>>> = (0..parts.len()).map(|_| None).collect();

    thread::scope(|scope| {
        let chunk = parts.len().div_ceil(n_workers).max(1);
        let mut handles = Vec::new();
        for (worker_id, part_chunk) in parts.chunks(chunk).enumerate() {
            let base = worker_id * chunk;
            let owned: Vec<Vec<u8>> = part_chunk.to_vec();
            handles.push(scope.spawn(move || {
                let mut outs = Vec::with_capacity(owned.len());
                for p in &owned {
                    // Each part is already a single independent stream.
                    outs.push(decode_one_stream(p));
                }
                (base, outs)
            }));
        }
        for h in handles {
            if let Ok((base, outs)) = h.join() {
                for (i, r) in outs.into_iter().enumerate() {
                    results[base + i] = Some(r);
                }
            }
        }
    });

    let mut out = Vec::new();
    for r in results {
        out.extend(r.ok_or_else(|| CompressError::Msg("bzip2 parallel worker missing".into()))??);
    }
    Ok(out)
}

/// 48-bit bzip2 block magic (π).
const BLOCK_MAGIC: u64 = 0x0000_3141_5926_5359;
/// 48-bit end-of-stream magic (√π).
const EOS_MAGIC: u64 = 0x0000_1772_4538_5090;

/// Best-effort multi-block parallel full decode via bit-aligned magic scan (fallback path).
fn try_parallel_block_decode(compressed: &[u8], threads: u32) -> Result<Vec<u8>> {
    if compressed.len() < 10 || !is_bzh_header(compressed) {
        return Err(CompressError::Msg("bzip2 too short for block scan".into()));
    }
    let header: [u8; 4] = compressed[..4].try_into().unwrap();
    let blocks = scan_block_bit_ranges(compressed)?;
    if blocks.len() < 2 {
        return Err(CompressError::Msg(
            "single bzip2 block; sequential path".into(),
        ));
    }

    let n_workers = (threads as usize).min(blocks.len()).max(1);
    let mut parts: Vec<Option<Result<Vec<u8>>>> = (0..blocks.len()).map(|_| None).collect();

    thread::scope(|scope| {
        let chunk = blocks.len().div_ceil(n_workers).max(1);
        let mut handles = Vec::new();
        for (worker_id, block_chunk) in blocks.chunks(chunk).enumerate() {
            let base = worker_id * chunk;
            let owned: Vec<(u64, u64)> = block_chunk.to_vec();
            handles.push(scope.spawn(move || {
                let mut outs = Vec::with_capacity(owned.len());
                for &(start_bit, end_bit) in &owned {
                    outs.push(decode_one_block(header, compressed, start_bit, end_bit));
                }
                (base, outs)
            }));
        }
        for h in handles {
            if let Ok((base, outs)) = h.join() {
                for (i, r) in outs.into_iter().enumerate() {
                    parts[base + i] = Some(r);
                }
            }
        }
    });

    let mut out = Vec::new();
    for p in parts {
        out.extend(p.ok_or_else(|| CompressError::Msg("bzip2 block worker missing".into()))??);
    }
    Ok(out)
}

/// Returns (start_bit, end_bit) for each block (bits from start of `compressed`, MSB-first).
///
/// Uses a sliding 48-bit window so each input bit is examined once (O(n) with
/// small constants). Subject to [`BIT_BLOCK_SCAN_MAX_BYTES`] (in-memory only).
fn scan_block_bit_ranges(compressed: &[u8]) -> Result<Vec<(u64, u64)>> {
    reject_if_too_large_for_bit_scan(compressed.len())?;
    scan_block_bit_ranges_bytes(compressed)
}

/// Slice bit-scan without the size gate (caller enforces policy).
fn scan_block_bit_ranges_bytes(compressed: &[u8]) -> Result<Vec<(u64, u64)>> {
    let total_bits = compressed.len() as u64 * 8;
    if total_bits < 32 + 48 {
        return Err(CompressError::Msg("bzip2 too short for block scan".into()));
    }

    // Sliding 48-bit window (MSB-first). After processing bit index `bit`
    // (0-based), `window` holds bits `[bit-47 ..= bit]` when `bit >= 47`.
    let mut window = 0u64;
    let mut starts = Vec::new();
    let mut eos_bit: Option<u64> = None;
    // First candidate magic may start at bit 32 (after `BZh[1-9]`).
    const MAGIC_BITS: u64 = 48;
    const HEADER_BITS: u64 = 32;
    let mask48 = (1u64 << MAGIC_BITS) - 1;
    // After a block magic match, skip candidate starts inside that magic
    // (matches the previous bit-step scanner's `bit += 48` after a hit).
    let mut next_allowed_start = HEADER_BITS;

    for bit in 0..total_bits {
        let byte = compressed[(bit / 8) as usize];
        let off = 7 - (bit % 8) as u8;
        let b = u64::from((byte >> off) & 1);
        window = ((window << 1) | b) & mask48;

        if bit + 1 < HEADER_BITS + MAGIC_BITS {
            continue;
        }
        // Window now equals bits starting at `start`.
        let start = bit + 1 - MAGIC_BITS;
        if start < next_allowed_start {
            continue;
        }
        if window == BLOCK_MAGIC {
            starts.push(start);
            next_allowed_start = start + MAGIC_BITS;
            continue;
        }
        if window == EOS_MAGIC {
            eos_bit = Some(start);
            break;
        }
    }

    let Some(eos) = eos_bit else {
        return Err(CompressError::Msg("bzip2 EOS magic not found".into()));
    };
    if starts.is_empty() {
        return Err(CompressError::Msg("no bzip2 blocks found".into()));
    }
    let mut ranges = Vec::with_capacity(starts.len());
    for i in 0..starts.len() {
        let start = starts[i];
        let end = if i + 1 < starts.len() {
            starts[i + 1]
        } else {
            eos
        };
        if end <= start + MAGIC_BITS {
            return Err(CompressError::Msg("degenerate bzip2 block range".into()));
        }
        ranges.push((start, end));
    }
    Ok(ranges)
}

/// Buffered bit-scan of a compressed stream region starting at `byte_offset`.
///
/// Reads via the store with a sliding window — does **not** load the whole
/// region into a `Vec`. Bit offsets in the result are relative to `byte_offset`.
fn scan_block_bit_ranges_at(
    store: &CompressedStore,
    byte_offset: u64,
    stream_len: u64,
) -> Result<Vec<(u64, u64)>> {
    if stream_len < 10 {
        return Err(CompressError::Msg("bzip2 too short for block scan".into()));
    }

    match store {
        CompressedStore::Memory(v) => {
            let start = byte_offset as usize;
            let end = (byte_offset + stream_len).min(v.len() as u64) as usize;
            // Memory store is already size-gated at open; scan the stream slice.
            scan_block_bit_ranges_bytes(&v[start..end])
        }
        CompressedStore::Shared(shared) => {
            let mut guard = shared
                .inner
                .lock()
                .map_err(|_| CompressError::Msg("bzip2 compressed store lock poisoned".into()))?;
            guard
                .seek(SeekFrom::Start(byte_offset))
                .map_err(|e| CompressError::Msg(format!("bzip2 scan seek: {e}")))?;
            let take = (&mut **guard).take(stream_len);
            scan_block_bit_ranges_reader(take, stream_len)
        }
    }
}

/// Sliding-window bit scan over a sequential reader (file-backed path).
///
/// `stream_len` is the maximum number of compressed bytes to examine.
/// No compressed-size RAM cap — only a fixed read buffer is held.
fn scan_block_bit_ranges_reader<R: Read>(
    mut reader: R,
    stream_len: u64,
) -> Result<Vec<(u64, u64)>> {
    let total_bits = stream_len.saturating_mul(8);
    if total_bits < 32 + 48 {
        return Err(CompressError::Msg("bzip2 too short for block scan".into()));
    }

    const MAGIC_BITS: u64 = 48;
    const HEADER_BITS: u64 = 32;
    let mask48 = (1u64 << MAGIC_BITS) - 1;

    let mut window = 0u64;
    let mut starts = Vec::new();
    let mut eos_bit: Option<u64> = None;
    let mut next_allowed_start = HEADER_BITS;
    let mut bit: u64 = 0;
    let mut bytes_seen: u64 = 0;
    let mut buf = vec![0u8; BIT_SCAN_READ_BUF];

    'read: while bytes_seen < stream_len {
        let want = ((stream_len - bytes_seen) as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| CompressError::Msg(format!("bzip2 bit scan read: {e}")))?;
        if n == 0 {
            break;
        }
        for &byte in &buf[..n] {
            for off in (0..8).rev() {
                if bit >= total_bits {
                    break 'read;
                }
                let b = u64::from((byte >> off) & 1);
                window = ((window << 1) | b) & mask48;

                if bit + 1 >= HEADER_BITS + MAGIC_BITS {
                    let start = bit + 1 - MAGIC_BITS;
                    if start >= next_allowed_start {
                        if window == BLOCK_MAGIC {
                            starts.push(start);
                            next_allowed_start = start + MAGIC_BITS;
                        } else if window == EOS_MAGIC {
                            eos_bit = Some(start);
                            break 'read;
                        }
                    }
                }
                bit += 1;
            }
            bytes_seen += 1;
            if bytes_seen >= stream_len {
                break 'read;
            }
        }
    }

    let Some(eos) = eos_bit else {
        return Err(CompressError::Msg("bzip2 EOS magic not found".into()));
    };
    if starts.is_empty() {
        return Err(CompressError::Msg("no bzip2 blocks found".into()));
    }
    let mut ranges = Vec::with_capacity(starts.len());
    for i in 0..starts.len() {
        let start = starts[i];
        let end = if i + 1 < starts.len() {
            starts[i + 1]
        } else {
            eos
        };
        if end <= start + MAGIC_BITS {
            return Err(CompressError::Msg("degenerate bzip2 block range".into()));
        }
        ranges.push((start, end));
    }
    Ok(ranges)
}

fn read_bits_msb(data: &[u8], start_bit: u64, n: u32) -> Option<u64> {
    if n == 0 {
        return Some(0);
    }
    if start_bit + u64::from(n) > data.len() as u64 * 8 {
        return None;
    }
    let mut v = 0u64;
    for i in 0..n {
        let bi = start_bit + u64::from(i);
        let byte = data[(bi / 8) as usize];
        let off = 7 - (bi % 8) as u8;
        let bit = (byte >> off) & 1;
        v = (v << 1) | u64::from(bit);
    }
    Some(v)
}

fn decode_one_block(
    header: [u8; 4],
    compressed: &[u8],
    start_bit: u64,
    end_bit: u64,
) -> Result<Vec<u8>> {
    let block_crc = read_bits_msb(compressed, start_bit + 48, 32)
        .ok_or_else(|| CompressError::Msg("bzip2 block CRC bits".into()))?;

    let mut stream = BitWriter::new();
    stream.write_bytes(&header);
    stream.write_bit_range(compressed, start_bit, end_bit);
    stream.write_bits(EOS_MAGIC, 48);
    stream.write_bits(block_crc, 32);
    let blob = stream.finish();

    let mut dec = BzDecoder::new(&blob[..]);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| CompressError::Msg(format!("bzip2 block decode: {e}")))?;
    Ok(out)
}

/// Decode one block using absolute bit offsets into a compressed store.
///
/// Memory store: zero-copy into the existing `Vec`. File store: seek+read only
/// the covering compressed byte range into a mini buffer.
fn decode_one_block_store(
    store: &CompressedStore,
    header: [u8; 4],
    start_bit: u64,
    end_bit: u64,
) -> Result<Vec<u8>> {
    match store {
        CompressedStore::Memory(v) => decode_one_block(header, v, start_bit, end_bit),
        CompressedStore::Shared(_) => {
            if end_bit < start_bit {
                return Err(CompressError::Msg("degenerate bzip2 block range".into()));
            }
            // Cover [start_bit, end_bit) and the 32-bit block CRC at start+48.
            let crc_end_bit = start_bit.saturating_add(48 + 32);
            let need_end_bit = end_bit.max(crc_end_bit);
            let byte_start = start_bit / 8;
            let byte_end = need_end_bit.div_ceil(8).min(store.len());
            let data = store
                .read_range(byte_start, byte_end)
                .map_err(|e| CompressError::Msg(format!("bzip2 block range read: {e}")))?;
            let adj_start = start_bit - byte_start * 8;
            let adj_end = end_bit - byte_start * 8;
            decode_one_block(header, &data, adj_start, adj_end)
        }
    }
}

struct BitWriter {
    buf: Vec<u8>,
    acc: u8,
    acc_bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            acc: 0,
            acc_bits: 0,
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if self.acc_bits == 0 {
            self.buf.extend_from_slice(bytes);
            return;
        }
        for &b in bytes {
            self.write_bits(u64::from(b), 8);
        }
    }

    fn write_bits(&mut self, value: u64, n: u32) {
        for i in (0..n).rev() {
            let bit = ((value >> i) & 1) as u8;
            self.acc = (self.acc << 1) | bit;
            self.acc_bits += 1;
            if self.acc_bits == 8 {
                self.buf.push(self.acc);
                self.acc = 0;
                self.acc_bits = 0;
            }
        }
    }

    fn write_bit_range(&mut self, data: &[u8], start_bit: u64, end_bit: u64) {
        let mut bit = start_bit;
        if bit.is_multiple_of(8) && self.acc_bits == 0 && end_bit >= bit + 8 {
            let idx = (bit / 8) as usize;
            let end_idx = (end_bit / 8) as usize;
            if end_idx > idx {
                self.buf.extend_from_slice(&data[idx..end_idx]);
                bit = end_idx as u64 * 8;
            }
        }
        while bit < end_bit {
            let take = (end_bit - bit).min(8) as u32;
            if let Some(b) = read_bits_msb(data, bit, take) {
                self.write_bits(b, take);
            }
            bit += u64::from(take);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.acc_bits > 0 {
            self.acc <<= 8 - self.acc_bits;
            self.buf.push(self.acc);
        }
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;

    use bzip2::write::BzEncoder;
    use bzip2::Compression;

    fn py_test(name: &str) -> PathBuf {
        let root = std::env::var("RATARMOUNT_PY_ROOT")
            .unwrap_or_else(|_| "/home/mbrewer/projects/ratarmount".into());
        PathBuf::from(root).join("tests").join(name)
    }

    fn encode_bz2(data: &[u8]) -> Vec<u8> {
        let mut enc = BzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn encode_bz2_level(data: &[u8], level: u32) -> Vec<u8> {
        let mut enc = BzEncoder::new(Vec::new(), Compression::new(level));
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// Build compressible multi-block payload (block size 100 KiB at level 1).
    fn multi_block_payload() -> Vec<u8> {
        let mut data = Vec::with_capacity(350_000);
        for i in 0..350_000u32 {
            // Repeating pattern keeps compressed size modest while spanning >1 block.
            data.push(((i / 17) % 251) as u8);
        }
        data
    }

    #[test]
    fn simple_bz2() {
        let path = py_test("simple.bz2");
        if !path.exists() {
            return;
        }
        let body = open_seekable_bzip2(&path).unwrap();
        assert_eq!(body.size(), 12);
        let mut r = body.open_reader().unwrap();
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        assert_eq!(s, "foo fighter\n");
    }

    #[test]
    fn parallel_concatenated_streams() {
        // Two independent bzip2 streams concatenated (valid multi-stream .bz2).
        let a = b"stream-A-payload-aaaa";
        let b = b"stream-B-payload-bbbb-EXTRA";
        let mut compressed = encode_bz2(a);
        compressed.extend_from_slice(&encode_bz2(b));

        let streams = split_bzip2_streams_at_markers(&compressed).expect("split streams");
        assert!(
            streams.len() >= 2,
            "expected ≥2 streams, got {}",
            streams.len()
        );

        let seq = decode_sequential(&compressed).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(a);
        expected.extend_from_slice(b);
        assert_eq!(seq, expected);

        let par = try_parallel_decode(&compressed, 4).unwrap();
        assert_eq!(par, seq);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multi-stream.bz2");
        std::fs::write(&path, &compressed).unwrap();
        let body = open_seekable_bzip2_with_threads(&path, 4).unwrap();
        assert!(
            body.checkpoint_count() >= 2,
            "multi-stream should expose ≥2 checkpoints, got {}",
            body.checkpoint_count()
        );
        let mut r = body.open_reader().unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn multi_block_random_seeks_match_sequential() {
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        let ranges = scan_block_bit_ranges(&compressed).expect("block scan");
        assert!(
            ranges.len() >= 2,
            "expected multi-block bz2, got {} blocks (compressed {} bytes)",
            ranges.len(),
            compressed.len()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multi-block.bz2");
        std::fs::write(&path, &compressed).unwrap();

        let body = open_seekable_bzip2(&path).unwrap();
        assert_eq!(body.kind(), "bzip2-blocks");
        assert_eq!(body.checkpoint_count(), ranges.len());
        assert_eq!(body.size(), data.len() as u64);

        // Full sequential read via block map.
        let mut r = body.open_reader().unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, data);

        // Random seeks: sample offsets across the body.
        let mut r = body.open_reader().unwrap();
        let samples: Vec<u64> = {
            let n = data.len() as u64;
            let mut v = vec![0, 1, n / 4, n / 2, (3 * n) / 4, n.saturating_sub(1)];
            // Near block boundaries if we know sizes from a second open path.
            if let Ok(blocks) = try_build_bit_block_map(&compressed, 1) {
                for b in &blocks {
                    if b.uncompressed_offset > 0 {
                        v.push(b.uncompressed_offset);
                        v.push(b.uncompressed_offset.saturating_sub(1));
                    }
                    v.push(b.uncompressed_offset + b.uncompressed_size / 2);
                }
            }
            v.into_iter().filter(|&o| o < n).collect()
        };
        for &off in &samples {
            r.seek(SeekFrom::Start(off)).unwrap();
            let mut buf = [0u8; 64];
            let n = r.read(&mut buf).unwrap();
            assert!(n > 0, "expected data at offset {off}");
            assert_eq!(&buf[..n], &data[off as usize..off as usize + n]);
        }

        // Seek to EOF then backward.
        assert_eq!(r.seek(SeekFrom::End(0)).unwrap(), data.len() as u64);
        r.seek(SeekFrom::Start(100)).unwrap();
        let mut one = [0u8; 1];
        r.read_exact(&mut one).unwrap();
        assert_eq!(one[0], data[100]);
    }

    #[test]
    fn with_threads_equals_single_thread() {
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("threads.bz2");
        std::fs::write(&path, &compressed).unwrap();

        let body1 = open_seekable_bzip2_with_threads(&path, 1).unwrap();
        let body4 = open_seekable_bzip2_with_threads(&path, 4).unwrap();
        assert_eq!(body1.size(), body4.size());
        assert_eq!(body1.checkpoint_count(), body4.checkpoint_count());

        let mut a = Vec::new();
        let mut b = Vec::new();
        body1.open_reader().unwrap().read_to_end(&mut a).unwrap();
        body4.open_reader().unwrap().read_to_end(&mut b).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, data);

        // Multi-stream: threads vs single-thread.
        let mut multi = encode_bz2(b"aaa-stream");
        multi.extend_from_slice(&encode_bz2(b"bbb-stream-extra"));
        let path2 = dir.path().join("multi-threads.bz2");
        std::fs::write(&path2, &multi).unwrap();
        let s1 = open_seekable_bzip2_with_threads(&path2, 1).unwrap();
        let s4 = open_seekable_bzip2_with_threads(&path2, 4).unwrap();
        let mut x = Vec::new();
        let mut y = Vec::new();
        s1.open_reader().unwrap().read_to_end(&mut x).unwrap();
        s4.open_reader().unwrap().read_to_end(&mut y).unwrap();
        assert_eq!(x, y);
    }

    #[test]
    fn single_block_falls_back_to_decoded_body() {
        let data = b"tiny single block payload";
        let compressed = encode_bz2(data);
        let ranges = scan_block_bit_ranges(&compressed).unwrap();
        assert_eq!(ranges.len(), 1, "fixture must be single-block");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("single.bz2");
        std::fs::write(&path, &compressed).unwrap();
        let body = open_seekable_bzip2(&path).unwrap();
        // DecodedBody uses kind "bzip2"; block map uses "bzip2-blocks".
        assert_eq!(body.kind(), "bzip2");
        assert_eq!(body.checkpoint_count(), 1);
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn large_file_scan_policy() {
        // Medium buffers may enter the in-memory scanner (content failures only).
        assert!(bit_scan_size_ok(8 * 1024 * 1024 + 16));
        assert!(bit_scan_size_ok(BIT_BLOCK_SCAN_MAX_BYTES));
        assert!(!bit_scan_size_ok(BIT_BLOCK_SCAN_MAX_BYTES + 1));

        let mut medium = vec![0u8; 8 * 1024 * 1024 + 16];
        medium[..4].copy_from_slice(b"BZh9");
        let err = scan_block_bit_ranges(&medium).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("large"),
            "8 MiB+ must no longer be skipped as large, got: {msg}"
        );
        assert!(
            msg.contains("EOS") || msg.contains("block"),
            "expected content-level scan failure, got: {msg}"
        );

        // In-memory slice scan still refuses multi-GB without allocating.
        let err = reject_if_too_large_for_bit_scan(BIT_BLOCK_SCAN_MAX_BYTES + 1).unwrap_err();
        assert!(
            err.to_string().contains("large"),
            "expected large-file skip, got {}",
            err
        );
        assert!(reject_if_too_large_for_bit_scan(BIT_BLOCK_SCAN_MAX_BYTES).is_ok());
        assert!(reject_if_too_large_for_bit_scan(0).is_ok());
    }

    #[test]
    fn file_backed_reader_scan_matches_slice() {
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        let slice_ranges = scan_block_bit_ranges(&compressed).expect("slice scan");
        assert!(slice_ranges.len() >= 2);

        let reader_ranges = scan_block_bit_ranges_reader(
            std::io::Cursor::new(&compressed),
            compressed.len() as u64,
        )
        .expect("reader scan");
        assert_eq!(reader_ranges, slice_ranges);
    }

    #[test]
    fn file_backed_map_forced_by_zero_memory_cap() {
        // Documents the large-file path: memory_cap 0 forces tempfile/file store
        // + buffered scan + on-demand block reads (no Arc of full compressed Vec
        // retained on the map body). Synthetic multi-block stays small for CI.
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        // Ensure >8 KiB uncompressed still maps (goal: no 8 MiB wall regression).
        assert!(data.len() > 8 * 1024);
        let slice_ranges = scan_block_bit_ranges(&compressed).expect("multi-block");
        assert!(slice_ranges.len() >= 2);

        let body = open_seekable_bzip2_from_reader_with_cap(
            std::io::Cursor::new(compressed.clone()),
            2,
            Path::new("forced-file-backed.bz2"),
            0, // force Shared store
        )
        .unwrap();
        assert_eq!(body.kind(), "bzip2-blocks");
        assert_eq!(body.checkpoint_count(), slice_ranges.len());
        assert_eq!(body.size(), data.len() as u64);

        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, data);

        // Random seeks still work via seek+read block ranges.
        let mut r = body.open_reader().unwrap();
        let n = data.len() as u64;
        for &off in &[0u64, n / 3, n / 2, n.saturating_sub(10)] {
            r.seek(SeekFrom::Start(off)).unwrap();
            let mut buf = [0u8; 32];
            let rn = r.read(&mut buf).unwrap();
            assert!(rn > 0, "offset {off}");
            assert_eq!(&buf[..rn], &data[off as usize..off as usize + rn]);
        }

        // Path open with cap 0 likewise uses the file-backed store.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("path-file-backed.bz2");
        std::fs::write(&path, &compressed).unwrap();
        let file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        let path_body = open_seekable_bzip2_with_file(file, len, 1, &path, 0).unwrap();
        assert_eq!(path_body.kind(), "bzip2-blocks");
        assert_eq!(path_body.size(), data.len() as u64);
        let mut path_got = Vec::new();
        path_body
            .open_reader()
            .unwrap()
            .read_to_end(&mut path_got)
            .unwrap();
        assert_eq!(path_got, data);
    }

    #[test]
    fn multi_stream_random_seeks() {
        let a: Vec<u8> = (0..50_000u32).map(|i| (i % 200) as u8).collect();
        let b: Vec<u8> = (0..80_000u32).map(|i| ((i * 3) % 200) as u8).collect();
        let mut compressed = encode_bz2_level(&a, 1);
        compressed.extend_from_slice(&encode_bz2_level(&b, 1));
        let mut expected = a.clone();
        expected.extend_from_slice(&b);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ms-seek.bz2");
        std::fs::write(&path, &compressed).unwrap();
        let body = open_seekable_bzip2_with_threads(&path, 2).unwrap();
        assert!(body.checkpoint_count() >= 2);
        assert_eq!(body.size(), expected.len() as u64);

        let mut r = body.open_reader().unwrap();
        // Seek into second stream region.
        let mid = a.len() as u64 + 100;
        r.seek(SeekFrom::Start(mid)).unwrap();
        let mut buf = [0u8; 32];
        let n = r.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &expected[mid as usize..mid as usize + n]);

        r.seek(SeekFrom::Start(0)).unwrap();
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all, expected);
    }

    #[test]
    fn threads_zero_means_cpu_count() {
        let path = py_test("simple.bz2");
        if !path.exists() {
            return;
        }
        let body = open_seekable_bzip2_with_threads(&path, 0).unwrap();
        assert_eq!(body.size(), 12);
    }

    #[test]
    fn parallelization_spec_bzip2_backend() {
        let spec = ParallelizationSpec::parse("bzip2:2,:1").unwrap();
        assert_eq!(spec.threads_for("bzip2"), 2);
        assert_eq!(spec.threads_for("gzip"), 1);
    }

    #[test]
    fn sequential_still_works_with_threads() {
        let data = b"hello bzip2 parallelization";
        let compressed = encode_bz2(data);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one.bz2");
        std::fs::write(&path, &compressed).unwrap();
        let body = open_seekable_bzip2_with_threads(&path, 8).unwrap();
        let mut r = body.open_reader().unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn from_reader_multi_block_equals_path() {
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        let ranges = scan_block_bit_ranges(&compressed).expect("block scan");
        assert!(ranges.len() >= 2, "fixture must be multi-block");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("from-reader-mb.bz2");
        std::fs::write(&path, &compressed).unwrap();

        let path_body = open_seekable_bzip2(&path).unwrap();
        let reader_body = open_seekable_bzip2_from_reader(
            std::io::Cursor::new(compressed.clone()),
            Path::new("memory://multi-block.bz2"),
        )
        .unwrap();

        assert_eq!(path_body.kind(), "bzip2-blocks");
        assert_eq!(reader_body.kind(), "bzip2-blocks");
        assert_eq!(path_body.size(), reader_body.size());
        assert_eq!(path_body.checkpoint_count(), reader_body.checkpoint_count());
        assert_eq!(reader_body.path(), Path::new("memory://multi-block.bz2"));
        assert_eq!(path_body.path(), path.as_path());

        let mut path_all = Vec::new();
        let mut mem_all = Vec::new();
        path_body
            .open_reader()
            .unwrap()
            .read_to_end(&mut path_all)
            .unwrap();
        reader_body
            .open_reader()
            .unwrap()
            .read_to_end(&mut mem_all)
            .unwrap();
        assert_eq!(path_all, data);
        assert_eq!(mem_all, data);

        // Random seeks match between path and Cursor opens.
        let mut path_r = path_body.open_reader().unwrap();
        let mut mem_r = reader_body.open_reader().unwrap();
        let n = data.len() as u64;
        for &off in &[0u64, 1, n / 4, n / 2, (3 * n) / 4, n.saturating_sub(1)] {
            path_r.seek(SeekFrom::Start(off)).unwrap();
            mem_r.seek(SeekFrom::Start(off)).unwrap();
            let mut pb = [0u8; 48];
            let mut mb = [0u8; 48];
            let pn = path_r.read(&mut pb).unwrap();
            let mn = mem_r.read(&mut mb).unwrap();
            assert_eq!(pn, mn, "offset {off}");
            assert_eq!(&pb[..pn], &mb[..mn], "offset {off}");
        }

        // Threaded free-function reader path.
        let body4 = open_seekable_bzip2_with_threads_from_reader(
            std::io::Cursor::new(compressed),
            4,
            "label.bz2",
        )
        .unwrap();
        assert_eq!(body4.size(), data.len() as u64);
        assert_eq!(body4.checkpoint_count(), path_body.checkpoint_count());
        let mut got = Vec::new();
        body4.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn from_reader_multi_stream_equals_path() {
        let a: Vec<u8> = (0..40_000u32).map(|i| (i % 200) as u8).collect();
        let b: Vec<u8> = (0..60_000u32).map(|i| ((i * 3) % 200) as u8).collect();
        let mut compressed = encode_bz2_level(&a, 1);
        compressed.extend_from_slice(&encode_bz2_level(&b, 1));
        let mut expected = a.clone();
        expected.extend_from_slice(&b);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("from-reader-ms.bz2");
        std::fs::write(&path, &compressed).unwrap();

        let path_body = open_seekable_bzip2_with_threads(&path, 2).unwrap();
        let reader_body = open_seekable_bzip2_with_threads_from_reader(
            std::io::Cursor::new(compressed.clone()),
            2,
            Path::new("memory://multi-stream.bz2"),
        )
        .unwrap();

        assert!(path_body.checkpoint_count() >= 2);
        assert_eq!(path_body.size(), reader_body.size());
        assert_eq!(path_body.checkpoint_count(), reader_body.checkpoint_count());
        assert_eq!(reader_body.path(), Path::new("memory://multi-stream.bz2"));

        let mut path_all = Vec::new();
        let mut mem_all = Vec::new();
        path_body
            .open_reader()
            .unwrap()
            .read_to_end(&mut path_all)
            .unwrap();
        reader_body
            .open_reader()
            .unwrap()
            .read_to_end(&mut mem_all)
            .unwrap();
        assert_eq!(path_all, expected);
        assert_eq!(mem_all, expected);

        // Seek into second stream region.
        let mid = a.len() as u64 + 100;
        let mut path_r = path_body.open_reader().unwrap();
        let mut mem_r = reader_body.open_reader().unwrap();
        path_r.seek(SeekFrom::Start(mid)).unwrap();
        mem_r.seek(SeekFrom::Start(mid)).unwrap();
        let mut pb = [0u8; 32];
        let mut mb = [0u8; 32];
        let pn = path_r.read(&mut pb).unwrap();
        let mn = mem_r.read(&mut mb).unwrap();
        assert_eq!(pn, mn);
        assert_eq!(&pb[..pn], &mb[..mn]);
    }

    #[test]
    fn from_reader_threads_zero_ok() {
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        let body = open_seekable_bzip2_with_threads_from_reader(
            std::io::Cursor::new(compressed),
            0,
            "threads-zero.bz2",
        )
        .unwrap();
        assert_eq!(body.size(), data.len() as u64);
        assert!(body.checkpoint_count() >= 2);
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn from_reader_single_block_fallback() {
        let data = b"tiny single block from reader";
        let compressed = encode_bz2(data);
        let body = open_seekable_bzip2_from_reader(
            std::io::Cursor::new(compressed),
            Path::new("virt-single.bz2"),
        )
        .unwrap();
        assert_eq!(body.kind(), "bzip2");
        assert_eq!(body.path(), Path::new("virt-single.bz2"));
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn file_backed_multi_stream_and_single_fallback() {
        // Multi-stream over file-backed store.
        let a: Vec<u8> = (0..40_000u32).map(|i| (i % 200) as u8).collect();
        let b: Vec<u8> = (0..60_000u32).map(|i| ((i * 3) % 200) as u8).collect();
        let mut compressed = encode_bz2_level(&a, 1);
        compressed.extend_from_slice(&encode_bz2_level(&b, 1));
        let mut expected = a.clone();
        expected.extend_from_slice(&b);

        let body = open_seekable_bzip2_from_reader_with_cap(
            std::io::Cursor::new(compressed),
            2,
            Path::new("fb-multi.bz2"),
            0,
        )
        .unwrap();
        assert!(body.checkpoint_count() >= 2);
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, expected);

        // Single-block still falls back when forced file-backed.
        let tiny = b"tiny fb single";
        let c = encode_bz2(tiny);
        let body = open_seekable_bzip2_from_reader_with_cap(
            std::io::Cursor::new(c),
            1,
            Path::new("fb-single.bz2"),
            0,
        )
        .unwrap();
        assert_eq!(body.kind(), "bzip2");
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, tiny);
    }

    #[test]
    fn bzip2_blocks_export_import_round_trip() {
        // Synthetic multi-block: export → import equals random access.
        let data = multi_block_payload();
        let compressed = encode_bz2_level(&data, 1);
        let ranges = scan_block_bit_ranges(&compressed).expect("multi-block");
        assert!(
            ranges.len() >= 2,
            "expected multi-block bz2, got {}",
            ranges.len()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blocks.bz2");
        std::fs::write(&path, &compressed).unwrap();

        let blocks = export_bzip2_blocks(&path).unwrap();
        assert!(
            blocks.len() >= 3,
            "expected ≥2 block starts + EOS, got {}",
            blocks.len()
        );
        // First real block starts after the 32-bit BZh header.
        assert_eq!(blocks[0].1, 0);
        assert_eq!(blocks.last().unwrap().1, data.len() as u64);
        // Bit offsets strictly increasing.
        for w in blocks.windows(2) {
            assert!(w[1].0 > w[0].0);
            assert!(w[1].1 >= w[0].1);
        }

        // Round-trip through conversion helpers.
        let store = CompressedStore::Memory(Arc::new(compressed.clone()));
        let (infos, total) = blocks_from_bzip2_blocks(&blocks, &store).unwrap();
        assert_eq!(infos.len(), ranges.len());
        assert_eq!(total, data.len() as u64);
        assert_eq!(bzip2_blocks_from_block_infos(&infos, total), blocks);

        // Scanned open vs imported open.
        let scanned = open_seekable_bzip2(&path).unwrap();
        let imported = SeekableBzip2::open_with_bzip2_blocks(&path, 1, &blocks).unwrap();
        assert!(imported.used_bzip2_blocks());
        assert_eq!(imported.kind(), "bzip2-blocks");
        assert_eq!(imported.size(), scanned.size());
        assert_eq!(imported.checkpoint_count(), scanned.checkpoint_count());
        assert_eq!(imported.bzip2_blocks(), blocks);

        let mut s_all = Vec::new();
        scanned
            .open_reader()
            .unwrap()
            .read_to_end(&mut s_all)
            .unwrap();
        let mut i_all = Vec::new();
        imported
            .open_reader()
            .unwrap()
            .read_to_end(&mut i_all)
            .unwrap();
        assert_eq!(s_all, data);
        assert_eq!(i_all, data);

        // Random access equality.
        let mut s_r = scanned.open_reader().unwrap();
        let mut i_r = imported.open_reader().unwrap();
        let n = data.len() as u64;
        let mut samples = vec![0u64, 1, n / 4, n / 2, (3 * n) / 4, n.saturating_sub(1)];
        if let Ok(map) = try_build_bit_block_map(&compressed, 1) {
            for b in &map {
                if b.uncompressed_offset > 0 {
                    samples.push(b.uncompressed_offset);
                    samples.push(b.uncompressed_offset.saturating_sub(1));
                }
                samples.push(b.uncompressed_offset + b.uncompressed_size / 2);
            }
        }
        for &off in &samples {
            if off >= n {
                continue;
            }
            s_r.seek(SeekFrom::Start(off)).unwrap();
            i_r.seek(SeekFrom::Start(off)).unwrap();
            let mut sb = [0u8; 64];
            let mut ib = [0u8; 64];
            let sn = s_r.read(&mut sb).unwrap();
            let inn = i_r.read(&mut ib).unwrap();
            assert_eq!(sn, inn, "offset {off}");
            assert_eq!(&sb[..sn], &ib[..inn], "offset {off}");
            assert_eq!(&sb[..sn], &data[off as usize..off as usize + sn]);
        }

        // Free-function openers.
        let free = open_seekable_bzip2_with_bzip2_blocks(&path, 2, &blocks).unwrap();
        assert_eq!(free.kind(), "bzip2-blocks");
        assert_eq!(free.size(), data.len() as u64);
        let mut r = free.open_reader().unwrap();
        r.seek(SeekFrom::Start(n / 3)).unwrap();
        let mut mid = [0u8; 16];
        r.read_exact(&mut mid).unwrap();
        assert_eq!(&mid, &data[(n / 3) as usize..(n / 3) as usize + 16]);

        // Reader-based import + export_from_reader.
        let mem = open_seekable_bzip2_with_bzip2_blocks_from_reader(
            std::io::Cursor::new(compressed.clone()),
            1,
            Path::new("memory://blocks.bz2"),
            &blocks,
        )
        .unwrap();
        assert_eq!(mem.kind(), "bzip2-blocks");
        assert_eq!(mem.path(), Path::new("memory://blocks.bz2"));
        let mut mem_all = Vec::new();
        mem.open_reader()
            .unwrap()
            .read_to_end(&mut mem_all)
            .unwrap();
        assert_eq!(mem_all, data);

        let mut cur = std::io::Cursor::new(compressed);
        let blocks2 = export_bzip2_blocks_from_reader(&mut cur).unwrap();
        assert_eq!(blocks2, blocks);
    }

    #[test]
    fn bzip2_blocks_multi_stream_export_import() {
        let a: Vec<u8> = (0..50_000u32).map(|i| (i % 200) as u8).collect();
        let b: Vec<u8> = (0..80_000u32).map(|i| ((i * 3) % 200) as u8).collect();
        let mut compressed = encode_bz2_level(&a, 1);
        compressed.extend_from_slice(&encode_bz2_level(&b, 1));
        let mut expected = a.clone();
        expected.extend_from_slice(&b);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ms-blocks.bz2");
        std::fs::write(&path, &compressed).unwrap();

        let blocks = export_bzip2_blocks(&path).unwrap();
        // Multi-stream: intermediate EOS (same dataoffset as next block start).
        let mut saw_intermediate_eos = false;
        for w in blocks.windows(2) {
            if w[0].1 == w[1].1 {
                saw_intermediate_eos = true;
                break;
            }
        }
        assert!(
            saw_intermediate_eos || blocks.len() >= 3,
            "multi-stream export should include EOS markers: {blocks:?}"
        );
        assert_eq!(blocks.last().unwrap().1, expected.len() as u64);

        let imported = SeekableBzip2::open_with_bzip2_blocks(&path, 2, &blocks).unwrap();
        assert!(imported.used_bzip2_blocks());
        assert_eq!(imported.size(), expected.len() as u64);
        assert_eq!(imported.bzip2_blocks(), blocks);

        let mut all = Vec::new();
        imported
            .open_reader()
            .unwrap()
            .read_to_end(&mut all)
            .unwrap();
        assert_eq!(all, expected);

        // Seek into second stream.
        let mid = a.len() as u64 + 100;
        let mut r = imported.open_reader().unwrap();
        r.seek(SeekFrom::Start(mid)).unwrap();
        let mut buf = [0u8; 32];
        let n = r.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &expected[mid as usize..mid as usize + n]);
    }

    #[test]
    fn bzip2_blocks_rejects_empty_and_non_monotonic() {
        let store = CompressedStore::Memory(Arc::new(b"BZh91AY&SY".to_vec()));
        assert!(blocks_from_bzip2_blocks(&[], &store).is_err());
        assert!(blocks_from_bzip2_blocks(&[(32, 0)], &store).is_err());
        assert!(blocks_from_bzip2_blocks(&[(100, 0), (50, 10)], &store).is_err());
        assert!(blocks_from_bzip2_blocks(&[(32, 10), (100, 5)], &store).is_err());
        // Only EOS-like pairs with no real data growth.
        assert!(blocks_from_bzip2_blocks(&[(32, 0), (100, 0)], &store).is_err());
    }

    fn prepared_bzip2_fixture() -> (Vec<u8>, Vec<(u64, u64)>, Vec<u8>) {
        let data = multi_block_payload();
        let bytes = encode_bz2_level(&data, 1);
        let pairs =
            export_bzip2_blocks_from_reader(&mut std::io::Cursor::new(bytes.clone())).unwrap();
        assert!(pairs.len() >= 3);
        (bytes, pairs, data)
    }

    fn prepared_bzip2_refuses_both(bytes: &[u8], pairs: &[(u64, u64)], symptom: &str) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prepared.bz2");
        std::fs::write(&path, bytes).unwrap();
        let a = SeekableBzip2::open_with_bzip2_blocks(&path, 1, pairs)
            .err()
            .expect("path must refuse");
        let b = SeekableBzip2::open_with_bzip2_blocks_from_reader(
            std::io::Cursor::new(bytes.to_vec()),
            1,
            &path,
            pairs,
        )
        .err()
        .expect("reader must refuse");
        for e in [a, b] {
            assert!(e.to_string().contains(symptom), "{e}");
        }
    }

    /// Regression: bzip2 suffix maps expose later data as offset zero.
    #[test]
    fn regression_prepared_index_bzip2_usable_state_requires_initial_block() {
        let (bytes, pairs, _) = prepared_bzip2_fixture();
        assert_eq!(pairs[0].0, 32);
        prepared_bzip2_refuses_both(&bytes, &pairs[1..], "initial block");
        prepared_bzip2_refuses_both(&bytes, &[], "EOS sentinel");
        let mut unordered = pairs.clone();
        unordered.swap(1, 2);
        prepared_bzip2_refuses_both(&bytes, &unordered, "increasing");
    }

    /// Regression: only a real final EOS with all CRC bits can terminate a bzip2 map.
    #[test]
    fn regression_prepared_index_bzip2_requires_genuine_terminal_sentinel() {
        let (bytes, pairs, _) = prepared_bzip2_fixture();
        prepared_bzip2_refuses_both(&bytes, &pairs[..pairs.len() - 1], "terminal sentinel");
        let mut outside = pairs.clone();
        outside.last_mut().unwrap().0 = u64::MAX;
        prepared_bzip2_refuses_both(&bytes, &outside, "terminal EOS/CRC");
        prepared_bzip2_refuses_both(&bytes[..bytes.len() - 3], &pairs, "terminal EOS/CRC");
        let mut joined = bytes.clone();
        joined.extend(encode_bz2(b"omitted later stream"));
        prepared_bzip2_refuses_both(&joined, &pairs, "following BZh stream");
    }

    /// Regression: valid bit-32 starts and padded concatenated streams retain final bytes.
    #[test]
    fn regression_prepared_index_bzip2_terminal_preserves_multistream_tails() {
        let (base, _, mut data) = prepared_bzip2_fixture();
        data.extend(b"final member");
        for tail in [&b""[..], &b"trailing non-BZh bytes"[..]] {
            let mut bytes = base.clone();
            bytes.extend([0; 3]);
            bytes.extend(encode_bz2(b"final member"));
            bytes.extend([0; 2]);
            bytes.extend(tail);
            let pairs =
                export_bzip2_blocks_from_reader(&mut std::io::Cursor::new(bytes.clone())).unwrap();
            assert_eq!(pairs[0].0, 32);
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("tails.bz2");
            std::fs::write(&path, &bytes).unwrap();
            let a = SeekableBzip2::open_with_bzip2_blocks(&path, 1, &pairs).unwrap();
            let b = SeekableBzip2::open_with_bzip2_blocks_from_reader(
                std::io::Cursor::new(bytes),
                1,
                &path,
                &pairs,
            )
            .unwrap();
            for body in [a, b] {
                assert_eq!(body.size(), data.len() as u64);
                let mut got = Vec::new();
                body.open_reader().unwrap().read_to_end(&mut got).unwrap();
                assert_eq!(got, data);
                let mut r = body.open_reader().unwrap();
                r.seek(SeekFrom::End(-5)).unwrap();
                let mut last = [0; 5];
                r.read_exact(&mut last).unwrap();
                assert_eq!(&last, &data[data.len() - 5..]);
            }
        }
    }
}
