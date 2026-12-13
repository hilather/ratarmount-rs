//! Shared seekable uncompressed body for codecs without mid-stream state clones.
//!
//! Strategy:
//! * Prefer **true restart points** (zstd frames, xz blocks) when available.
//! * Otherwise **one full decode** into RAM (under a size cap) or a temp file —
//!   still avoids leaving a permanent sidecar and unifies the TAR open path.
//! * Rebuild-on-load is fine (Python may rebuild compression tables too).

use std::fs::File;
use std::io::{self, copy, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::NamedTempFile;

use crate::{CompressError, Result};

/// Default max uncompressed size kept fully in RAM before spilling to a temp file.
pub const DEFAULT_MEMORY_CAP: u64 = 256 * 1024 * 1024;

/// Read + Seek + Send (trait object friendly).
pub trait SeekRead: Read + Seek + Send {}
impl<T: Read + Seek + Send> SeekRead for T {}

/// Opaque seekable uncompressed stream (independent readers).
pub trait SeekableBody: Send + Sync {
    fn path(&self) -> &Path;
    fn size(&self) -> u64;
    fn open_reader(&self) -> io::Result<Box<dyn SeekRead>>;
    fn kind(&self) -> &'static str;
    /// Number of restart checkpoints / frames / blocks (diagnostics).
    fn checkpoint_count(&self) -> usize {
        1
    }
    /// Whether this body is pinned to an immutable in-memory buffer or an open
    /// local file descriptor / private `NamedTempFile` (never reopening a host
    /// path on demand or reading a remote/generic shared stream).
    ///
    /// Defaults to `false` (fail-closed) so backends that reopen paths on reads
    /// or stream from remote range readers do not opt into long FUSE kernel TTLs
    /// or `FUSE_NO_OPEN_SUPPORT`.
    fn is_immutable(&self) -> bool {
        false
    }
}

/// Fully decoded body in RAM or a temp file.
pub struct DecodedBody {
    path: PathBuf,
    size: u64,
    kind: &'static str,
    inner: DecodedInner,
}

enum DecodedInner {
    Memory(Arc<MemoryBody>),
    Temp(Arc<NamedTempFile>),
}

struct MemoryBody {
    data: Vec<u8>,
    _reservation: ratarmount_core::budget::Reservation,
}

impl std::ops::Deref for MemoryBody {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DecodedBody {
    /// Private spool pathname, if this body spilled to a file.
    pub fn temp_path(&self) -> Option<&Path> {
        match &self.inner {
            DecodedInner::Temp(tmp) => Some(tmp.path()),
            DecodedInner::Memory(_) => None,
        }
    }

    /// Decode `reader` fully into memory (if ≤ `memory_cap`) or a temp file.
    ///
    /// Reads into an in-memory `Vec<u8>` up to the effective memory limit first,
    /// avoiding a temp-file write + read-back round-trip whenever the decoded
    /// stream fits in memory. Only creates a `NamedTempFile` and spills the
    /// buffered prefix plus remaining bytes if output exceeds the limit or a
    /// budget reservation is refused.
    pub fn from_decoder(
        path: &Path,
        kind: &'static str,
        mut decoder: impl Read,
        memory_cap: u64,
    ) -> Result<Arc<Self>> {
        let pool = ratarmount_core::budget::MemoryPool::global(
            "seekable-body",
            DEFAULT_MEMORY_CAP,
            ratarmount_core::budget::Priority::Cache,
        );
        let max_in_memory = if pool.enabled() {
            memory_cap.min(pool.cap())
        } else {
            memory_cap
        };

        let mut data = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut overflow_len: Option<usize> = None;
        loop {
            let n = match decoder.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if (data.len() as u64).saturating_add(n as u64) > max_in_memory {
                overflow_len = Some(n);
                break;
            }
            data.extend_from_slice(&chunk[..n]);
        }

        if overflow_len.is_none() {
            let size = data.len() as u64;
            if size <= memory_cap {
                data.shrink_to_fit();
                if let Some(reservation) = pool.reserve(data.capacity() as u64) {
                    return Ok(Arc::new(Self {
                        path: path.to_path_buf(),
                        size,
                        kind,
                        inner: DecodedInner::Memory(Arc::new(MemoryBody {
                            data,
                            _reservation: reservation,
                        })),
                    }));
                }
            }
        }

        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0260-M01","item":"<ratarmount_compress::seekable_body::DecodedBody>::from_decoder","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
        )]
        let mut tmp = NamedTempFile::new()?;
        let mut size = data.len() as u64;
        if !data.is_empty() {
            tmp.write_all(&data)?;
            drop(data);
        }
        if let Some(n) = overflow_len {
            tmp.write_all(&chunk[..n])?;
            size += n as u64;
            size += copy(&mut decoder, &mut tmp)?;
        }
        tmp.flush()?;
        tmp.as_file().seek(SeekFrom::Start(0))?;
        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            size,
            kind,
            inner: DecodedInner::Temp(Arc::new(tmp)),
        }))
    }

    pub fn from_bytes(path: &Path, kind: &'static str, data: Vec<u8>) -> Result<Arc<Self>> {
        let size = data.len() as u64;
        let pool = ratarmount_core::budget::MemoryPool::global(
            "seekable-body",
            DEFAULT_MEMORY_CAP,
            ratarmount_core::budget::Priority::Cache,
        );
        if let Some(reservation) = pool.reserve(data.capacity() as u64) {
            Ok(Arc::new(Self {
                path: path.to_path_buf(),
                size,
                kind,
                inner: DecodedInner::Memory(Arc::new(MemoryBody {
                    data,
                    _reservation: reservation,
                })),
            }))
        } else {
            Self::from_decoder(path, kind, Cursor::new(data), 0)
        }
    }
}

impl SeekableBody for DecodedBody {
    fn path(&self) -> &Path {
        &self.path
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn open_reader(&self) -> io::Result<Box<dyn SeekRead>> {
        match &self.inner {
            DecodedInner::Memory(data) => Ok(Box::new(ArcBytesReader {
                data: Arc::clone(data),
                pos: 0,
            })),
            DecodedInner::Temp(tmp) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-B0261-M01","item":"<ratarmount_compress::seekable_body::DecodedBody as ratarmount_compress::seekable_body::SeekableBody<ratarmount_compress::seekable_body::DecodedBody>>::open_reader","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
                )]
                let f = File::open(tmp.path())?;
                Ok(Box::new(f))
            }
        }
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn is_immutable(&self) -> bool {
        // Always backed by an immutable in-memory Vec or a private NamedTempFile snapshot.
        true
    }
}

struct ArcBytesReader {
    data: Arc<MemoryBody>,
    pos: u64,
}

impl Read for ArcBytesReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.pos as usize;
        if start >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for ArcBytesReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let len = self.data.len() as i64;
        let new = match pos {
            SeekFrom::Start(o) => o as i64,
            SeekFrom::End(o) => len + o,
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

/// Peek whether uncompressed body looks like TAR (ustar at offset 257).
pub fn body_looks_like_tar(body: &Arc<dyn SeekableBody>) -> Result<bool> {
    let mut r = body.open_reader().map_err(CompressError::from)?;
    if r.seek(SeekFrom::Start(257)).is_err() {
        return Ok(false);
    }
    let mut magic = [0u8; 5];
    let n = r.read(&mut magic)?;
    Ok(n == 5 && (&magic == b"ustar" || &magic == b"GNU  " || magic.starts_with(b"ustar")))
}

/// Cursor over owned bytes (local helper for tests).
#[allow(dead_code)]
pub fn cursor(data: Vec<u8>) -> Cursor<Vec<u8>> {
    Cursor::new(data)
}

#[cfg(test)]
mod memory_budget_tests {
    use super::*;

    /// Regression: a tiny memory budget must degrade without corrupting reads.
    #[test]
    fn regression_memory_budget_seekable_spills_and_keeps_bytes() {
        let name = std::thread::current().name().unwrap().to_string();
        if std::env::var("RATARMOUNT_BUDGET_TEST").ok().as_deref() != Some(&name) {
            assert!(std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env("RATARMOUNT_BUDGET_TEST", &name)
                .status()
                .unwrap()
                .success());
            return;
        }
        ratarmount_core::budget::MemoryBudget::install(64).unwrap();

        let bytes = vec![42; 8192];
        let body = DecodedBody::from_decoder(
            Path::new("test"),
            "test",
            bytes.as_slice(),
            DEFAULT_MEMORY_CAP,
        )
        .unwrap();
        assert!(matches!(body.inner, DecodedInner::Temp(_)));
        let mut reader = body.open_reader().unwrap();
        drop(body);
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, bytes);
        let body = DecodedBody::from_bytes(Path::new("test"), "test", bytes).unwrap();
        assert!(matches!(body.inner, DecodedInner::Temp(_)));
        assert_eq!(
            ratarmount_core::budget::MemoryBudget::global()
                .snapshot()
                .reserved,
            0
        );
        let body = DecodedBody::from_bytes(Path::new("small"), "test", vec![9; 4]).unwrap();
        let reader = body.open_reader().unwrap();
        drop(body);
        assert_eq!(
            ratarmount_core::budget::MemoryBudget::global()
                .snapshot()
                .reserved,
            4
        );
        drop(reader);
        assert_eq!(
            ratarmount_core::budget::MemoryBudget::global()
                .snapshot()
                .reserved,
            0
        );
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk: usize,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(self.chunk).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    /// Regression: `DecodedBody::from_decoder` must stay in memory without
    /// creating a temp file when output is at or below `memory_cap`, and spill
    /// cleanly (preserving buffered prefix + tail) when output exceeds `memory_cap`.
    #[test]
    fn regression_decoded_body_memory_fast_path_and_clean_spill() {
        // Strictly below cap: stays in memory, no temp file created.
        let small: Vec<u8> = (0..1024u32).map(|i| (i * 17 % 251) as u8).collect();
        let body =
            DecodedBody::from_decoder(Path::new("small.bin"), "test", small.as_slice(), 4096)
                .unwrap();
        assert!(body.temp_path().is_none());
        assert!(matches!(body.inner, DecodedInner::Memory(_)));
        assert_eq!(body.size(), small.len() as u64);
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, small);

        // Exact boundary (size == memory_cap): stays in memory.
        let exact: Vec<u8> = (0..2048u32).map(|i| (i * 29 % 253) as u8).collect();
        let body = DecodedBody::from_decoder(
            Path::new("exact.bin"),
            "test",
            ChunkedReader {
                data: &exact,
                pos: 0,
                chunk: 300,
            },
            exact.len() as u64,
        )
        .unwrap();
        assert!(body.temp_path().is_none());
        assert!(matches!(body.inner, DecodedInner::Memory(_)));
        got.clear();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, exact);

        // Exact + 1 boundary (size == memory_cap + 1): must spill to temp file.
        let plus_one: Vec<u8> = (0..2049u32).map(|i| (i * 31 % 251) as u8).collect();
        let body = DecodedBody::from_decoder(
            Path::new("plus_one.bin"),
            "test",
            ChunkedReader {
                data: &plus_one,
                pos: 0,
                chunk: 300,
            },
            2048,
        )
        .unwrap();
        assert!(body.temp_path().is_some());
        assert!(matches!(body.inner, DecodedInner::Temp(_)));
        assert_eq!(body.size(), plus_one.len() as u64);
        got.clear();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, plus_one);

        // Above cap after several chunks: spills buffered prefix + overflow chunk + tail.
        let large: Vec<u8> = (0..50_000u32).map(|i| ((i * 13 + 7) % 251) as u8).collect();
        let body = DecodedBody::from_decoder(
            Path::new("large.bin"),
            "test",
            ChunkedReader {
                data: &large,
                pos: 0,
                chunk: 1024,
            },
            4096,
        )
        .unwrap();
        assert!(body.temp_path().is_some());
        assert!(matches!(body.inner, DecodedInner::Temp(_)));
        assert_eq!(body.size(), large.len() as u64);
        let mut r = body.open_reader().unwrap();
        got.clear();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, large);
        r.seek(SeekFrom::Start(4090)).unwrap();
        let mut window = [0u8; 32];
        r.read_exact(&mut window).unwrap();
        assert_eq!(&window, &large[4090..4122]);

        // Zero cap with non-empty data forces temp spool; empty data stays in memory.
        let spooled =
            DecodedBody::from_decoder(Path::new("spool.bin"), "spool", small.as_slice(), 0)
                .unwrap();
        assert!(spooled.temp_path().is_some());
        got.clear();
        spooled
            .open_reader()
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, small);

        let empty = DecodedBody::from_decoder(Path::new("empty.bin"), "spool", &[][..], 0).unwrap();
        assert!(empty.temp_path().is_none());
        assert_eq!(empty.size(), 0);
    }

    /// Regression: when a stream fits `max_in_memory` (`<= pool.cap()`) but the
    /// global `MemoryBudget` is exhausted by other pools, `from_decoder` must
    /// spill cleanly to a temp file without losing bytes or leaking reservations.
    #[test]
    fn regression_decoded_body_budget_refused_spills_cleanly() {
        let name = std::thread::current().name().unwrap().to_string();
        if std::env::var("RATARMOUNT_BUDGET_TEST").ok().as_deref() != Some(&name) {
            assert!(std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env("RATARMOUNT_BUDGET_TEST", &name)
                .status()
                .unwrap()
                .success());
            return;
        }
        // Budget = 512 bytes -> default pool cap = 64 bytes.
        ratarmount_core::budget::MemoryBudget::install(512).unwrap();
        // Fill global budget with an unrelated pool so `seekable-body` has cap=64
        // (allowing our 32-byte payload to finish in-memory buffering), yet
        // `pool.reserve(32)` is refused due to global exhaustion.
        let other = ratarmount_core::budget::MemoryBudget::global().register(
            "holder",
            512,
            512,
            ratarmount_core::budget::Priority::Sqlite,
        );
        let held = other.reserve(500).unwrap();

        let payload: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(7)).collect();
        let body = DecodedBody::from_decoder(
            Path::new("refused.bin"),
            "test",
            payload.as_slice(),
            DEFAULT_MEMORY_CAP,
        )
        .unwrap();
        assert!(body.temp_path().is_some());
        assert!(matches!(body.inner, DecodedInner::Temp(_)));
        assert_eq!(body.size(), 32);
        let mut got = Vec::new();
        body.open_reader().unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, payload);
        drop(body);
        drop(held);
        assert_eq!(
            ratarmount_core::budget::MemoryBudget::global()
                .snapshot()
                .reserved,
            0
        );
    }

    /// Regression (Keystone follow-up + #381 synergy): `SeekableBody::is_immutable`
    /// is a fail-closed allowlist — `DecodedBody`, in-memory/fd-pinned `SeekableBzip2`,
    /// and fd-pinned local `SeekableZstd` (`ZstdBackend::File`) report `true` (and
    /// local `.zst` survives on-disk `rename` replacement via its pinned fd);
    /// path-reopening or shared-stream gzip, xz, and reader-backed zstd report `false`.
    #[test]
    fn regression_seekable_body_is_immutable_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"0123456789abcdef".repeat(256);

        // DecodedBody (both Memory and Temp) -> true.
        let mem_body = DecodedBody::from_bytes(Path::new("mem"), "mem", payload.clone()).unwrap();
        assert!(mem_body.is_immutable());
        let tmp_body =
            DecodedBody::from_decoder(Path::new("tmp"), "tmp", payload.as_slice(), 0).unwrap();
        assert!(tmp_body.is_immutable());

        // Multi-stream SeekableBzip2 (in-memory) -> true.
        let mut bz2_bytes = Vec::new();
        for chunk in payload.chunks(payload.len() / 2) {
            let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
            enc.write_all(chunk).unwrap();
            bz2_bytes.extend_from_slice(&enc.finish().unwrap());
        }
        let bz2_path = dir.path().join("sample.bz2");
        std::fs::write(&bz2_path, &bz2_bytes).unwrap();
        let bz2_body = crate::open_seekable_bzip2(&bz2_path).unwrap();
        assert_eq!(bz2_body.kind(), "bzip2-blocks");
        assert!(bz2_body.is_immutable());

        // Gzip (both path and shared reader) -> false.
        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz_enc.write_all(&payload).unwrap();
        let gz_bytes = gz_enc.finish().unwrap();
        let gz_path = dir.path().join("sample.gz");
        std::fs::write(&gz_path, &gz_bytes).unwrap();
        let gz_local = crate::SharedSeekableGzip::open_with_threads(&gz_path, 4096, 1).unwrap();
        assert!(!gz_local.is_immutable());
        let gz_shared = crate::SharedSeekableGzip::open_with_threads_from_reader(
            Cursor::new(gz_bytes),
            4096,
            1,
            "https://example.invalid/sample.gz",
        )
        .unwrap();
        assert!(!gz_shared.is_immutable());

        // XZ (both path and shared reader) -> false.
        let mut xz_enc = xz2::write::XzEncoder::new(Vec::new(), 1);
        xz_enc.write_all(&payload).unwrap();
        let xz_bytes = xz_enc.finish().unwrap();
        let xz_path = dir.path().join("sample.xz");
        std::fs::write(&xz_path, &xz_bytes).unwrap();
        let xz_local = crate::open_seekable_xz(&xz_path).unwrap();
        assert_eq!(xz_local.kind(), "xz-blocks");
        assert!(!xz_local.is_immutable());
        let xz_shared = crate::open_seekable_xz_from_reader(
            Cursor::new(xz_bytes),
            "https://example.invalid/sample.xz",
        )
        .unwrap();
        assert!(!xz_shared.is_immutable());

        // Multi-frame Zstd: local `ZstdBackend::File` is fd-pinned -> true (and
        // survives on-disk `rename` replacement); shared reader -> false.
        let encode_multiframe_zst = |data: &[u8]| {
            let mut out = Vec::new();
            for chunk in data.chunks(data.len() / 2) {
                let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
                enc.write_all(chunk).unwrap();
                out.extend_from_slice(&enc.finish().unwrap());
            }
            out
        };
        let zst_bytes = encode_multiframe_zst(&payload);
        let zst_path = dir.path().join("sample.zst");
        std::fs::write(&zst_path, &zst_bytes).unwrap();
        let zst_local = crate::open_seekable_zstd(&zst_path).unwrap();
        assert_eq!(zst_local.kind(), "zstd-frames");
        assert!(zst_local.is_immutable());

        // Replace `.zst` on disk via rename before reading frame 2 (uncached):
        // pinned `Arc<File>` still serves the original bytes cleanly.
        let replaced_payload = b"ZZZZZZZZZZZZZZZZ".repeat(256);
        let zst_next = dir.path().join("sample.zst.next");
        std::fs::write(&zst_next, encode_multiframe_zst(&replaced_payload)).unwrap();
        std::fs::rename(&zst_next, &zst_path).unwrap();
        let mut got = Vec::new();
        zst_local
            .open_reader()
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, payload);

        let zst_shared = crate::open_seekable_zstd_from_reader(
            Cursor::new(zst_bytes),
            "https://example.invalid/sample.zst",
        )
        .unwrap();
        assert_eq!(zst_shared.kind(), "zstd-frames");
        assert!(!zst_shared.is_immutable());
    }
}
