//! Open archives / folders into `Arc<dyn MountSource>`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ratarmount_compositing::{
    parse_recursive_extensions, AutoMountLayer, AutoMountOptions, FileVersionLayer,
    FolderMountSource, IndexProvenance, NestedOpenContext, OpenNestedFn, OpenNestedReaderFn,
    PrefixMountSource, RecursiveExtSet, ServedKind, ServedLocation, SourceBind,
    TransformMountSource, UnionMountOptions, UnionMountSource,
};
use ratarmount_compress::{
    body_looks_like_tar, check_for_split_file_in_folder, detect_compression, export_bzip2_blocks,
    export_bzip2_blocks_from_reader, export_zstd_blocks, export_zstd_blocks_from_reader,
    joined_base_name, looks_like_tar, materialize, materialize_joined_parts,
    name_suggests_compressed_tar, open_seekable_bzip2_with_bzip2_blocks,
    open_seekable_bzip2_with_bzip2_blocks_from_reader, open_seekable_bzip2_with_threads,
    open_seekable_bzip2_with_threads_from_reader, open_seekable_compress_z_with_threads,
    open_seekable_lz4_with_threads, open_seekable_lzip_with_threads,
    open_seekable_lzma_with_threads, open_seekable_lzo_with_threads, open_seekable_xz_with_threads,
    open_seekable_xz_with_threads_from_reader, open_seekable_zlib_with_threads,
    open_seekable_zstd_with_threads_from_reader, open_seekable_zstd_with_zstd_blocks_from_reader,
    strip_compression_suffix, CompressionFormat, SeekableBody, SharedSeekableGzip,
    GZIP_SEEK_INDEX_MAGIC, INDEXED_GZIP_INDEX_MAGIC,
};
use ratarmount_core::{MountSource, OpenOptions};
// WHY: G5.3 — cfg-gate unused L2 so `--no-default-features` is TAR/ZIP/7z only
// (no libarchive/git). Probe order of enabled backends is unchanged.
#[cfg(feature = "ar")]
use ratarmount_formats_ar::{looks_like_ar, ArMountSource};
#[cfg(feature = "asar")]
use ratarmount_formats_asar::{looks_like_asar, AsarMountSource};
#[cfg(feature = "block")]
use ratarmount_formats_block::{looks_like_block, looks_like_block_reader, BlockMountSource};
#[cfg(feature = "cab")]
use ratarmount_formats_cab::{looks_like_cab, CabError, CabMountSource};
#[cfg(feature = "cpio")]
use ratarmount_formats_cpio::{looks_like_cpio, CpioMountSource};
#[cfg(feature = "dmg")]
use ratarmount_formats_dmg::{looks_like_dmg, looks_like_dmg_reader, DmgMountSource};
#[cfg(feature = "exfat")]
use ratarmount_formats_exfat::{looks_like_exfat, looks_like_exfat_reader, ExfatMountSource};
#[cfg(feature = "ext4")]
use ratarmount_formats_ext4::{looks_like_ext4, looks_like_ext4_reader, Ext4MountSource};
#[cfg(feature = "fat")]
use ratarmount_formats_fat::{looks_like_fat, looks_like_fat_reader, FatMountSource};
#[cfg(feature = "git")]
use ratarmount_formats_git::{looks_like_git, GitMountSource};
#[cfg(feature = "html")]
use ratarmount_formats_html::{looks_like_html, HtmlMountSource};
#[cfg(feature = "iso9660")]
use ratarmount_formats_iso9660::{looks_like_iso, Iso9660MountSource};
#[cfg(feature = "libarchive")]
use ratarmount_formats_libarchive::{
    looks_like_libarchive, try_open_lrzip_via_libarchive, LibarchiveMountSource,
};
#[cfg(feature = "ntfs")]
use ratarmount_formats_ntfs::{looks_like_ntfs, looks_like_ntfs_reader, NtfsMountSource};
#[cfg(feature = "ogg")]
use ratarmount_formats_ogg::{looks_like_ogg, OggMountSource};
#[cfg(feature = "pdf")]
use ratarmount_formats_pdf::{looks_like_pdf, PdfMountSource};
#[cfg(feature = "qcow2")]
use ratarmount_formats_qcow2::{looks_like_qcow2, looks_like_qcow2_reader, Qcow2MountSource};
use ratarmount_formats_sevenzip::{looks_like_7z, SevenZipMountSource};
#[cfg(feature = "sqlar")]
use ratarmount_formats_sqlar::SqlarMountSource;
#[cfg(feature = "squashfs")]
use ratarmount_formats_squashfs::{
    looks_like_squashfs, looks_like_squashfs_reader, SquashFsMountSource,
};
use ratarmount_formats_tar::{SingleFileMountSource, SqliteIndexedTar};
#[cfg(feature = "tensors")]
use ratarmount_formats_tensors::{
    looks_like_gguf, looks_like_safetensors, looks_like_safetensors_reader, TensorsMountSource,
};
#[cfg(feature = "udf")]
use ratarmount_formats_udf::{looks_like_udf, looks_like_udf_reader, UdfMountSource};
#[cfg(feature = "vhd")]
use ratarmount_formats_vhd::{
    looks_like_vhd, looks_like_vhd_or_vhdx_reader, looks_like_vhdx, VhdMountSource,
};
#[cfg(feature = "vmdk")]
use ratarmount_formats_vmdk::{looks_like_vmdk, looks_like_vmdk_reader, VmdkMountSource};
#[cfg(feature = "warc")]
use ratarmount_formats_warc::{looks_like_warc, WarcMountSource};
#[cfg(feature = "wim")]
use ratarmount_formats_wim::{looks_like_wim, looks_like_wim_reader, WimMountSource};
#[cfg(feature = "xar")]
use ratarmount_formats_xar::{looks_like_xar, XarMountSource};
use ratarmount_formats_zip::{looks_like_zip, ZipMountSource};
#[cfg(feature = "ar")]
use ratarmount_index::NESTED_FORMAT_AR;
#[cfg(feature = "cpio")]
use ratarmount_index::NESTED_FORMAT_CPIO;
use ratarmount_index::{
    discard_index_file_if_below_minimum, DurableNestedBlob, IndexLocation, NestedBodyFingerprint,
    NestedMemberKey, SqliteIndex, NESTED_FORMAT_SEVENZIP, NESTED_FORMAT_TAR, NESTED_FORMAT_ZIP,
};

#[path = "remote_open.rs"]
mod remote_open;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Archive format backends probed for uncompressed inputs.
///
/// Order of [`DEFAULT_FORMAT_PROBE_ORDER`] matches the historical fixed chain
/// (7z → zip → … → tar). [`ordered_format_backends`] prepends names from
/// [`OpenOptions::use_backends`] (Python `prioritizedBackends`: last flag wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FormatBackend {
    SevenZip,
    Zip,
    #[cfg(feature = "asar")]
    Asar,
    #[cfg(feature = "ar")]
    Ar,
    #[cfg(feature = "cpio")]
    Cpio,
    // UDF-primary mixed discs: NSR02/NSR03 must win over ISO CD001.
    #[cfg(feature = "udf")]
    Udf,
    #[cfg(feature = "iso9660")]
    Iso,
    #[cfg(feature = "warc")]
    Warc,
    #[cfg(feature = "xar")]
    Xar,
    #[cfg(feature = "cab")]
    Cab,
    #[cfg(feature = "sqlar")]
    Sqlar,
    #[cfg(feature = "squashfs")]
    SquashFs,
    #[cfg(feature = "ext4")]
    Ext4,
    #[cfg(feature = "fat")]
    Fat,
    #[cfg(feature = "exfat")]
    Exfat,
    #[cfg(feature = "ntfs")]
    Ntfs,
    #[cfg(feature = "dmg")]
    Dmg,
    #[cfg(feature = "wim")]
    Wim,
    // After superfloppy FS magics so FAT/exFAT/NTFS at offset 0 still win.
    #[cfg(feature = "block")]
    Block,
    #[cfg(feature = "qcow2")]
    Qcow2,
    #[cfg(feature = "vhd")]
    Vhd,
    #[cfg(feature = "vmdk")]
    Vmdk,
    #[cfg(feature = "ogg")]
    Ogg,
    #[cfg(feature = "pdf")]
    Pdf,
    #[cfg(feature = "html")]
    Html,
    #[cfg(feature = "tensors")]
    Tensors,
    #[cfg(feature = "libarchive")]
    Libarchive,
    Tar,
}

/// Default probe order when `--use-backend` is empty (historical fixed chain).
///
/// WHY: G5.3 omits disabled L2 via `#[cfg]`; remaining entries stay in this
/// order (do not reorder enabled backends).
const DEFAULT_FORMAT_PROBE_ORDER: &[FormatBackend] = &[
    FormatBackend::SevenZip,
    FormatBackend::Zip,
    #[cfg(feature = "asar")]
    FormatBackend::Asar,
    #[cfg(feature = "ar")]
    FormatBackend::Ar,
    #[cfg(feature = "cpio")]
    FormatBackend::Cpio,
    #[cfg(feature = "udf")]
    FormatBackend::Udf,
    #[cfg(feature = "iso9660")]
    FormatBackend::Iso,
    #[cfg(feature = "warc")]
    FormatBackend::Warc,
    #[cfg(feature = "xar")]
    FormatBackend::Xar,
    #[cfg(feature = "cab")]
    FormatBackend::Cab,
    #[cfg(feature = "sqlar")]
    FormatBackend::Sqlar,
    #[cfg(feature = "squashfs")]
    FormatBackend::SquashFs,
    #[cfg(feature = "ext4")]
    FormatBackend::Ext4,
    #[cfg(feature = "fat")]
    FormatBackend::Fat,
    #[cfg(feature = "exfat")]
    FormatBackend::Exfat,
    #[cfg(feature = "ntfs")]
    FormatBackend::Ntfs,
    #[cfg(feature = "dmg")]
    FormatBackend::Dmg,
    #[cfg(feature = "wim")]
    FormatBackend::Wim,
    #[cfg(feature = "block")]
    FormatBackend::Block,
    #[cfg(feature = "qcow2")]
    FormatBackend::Qcow2,
    #[cfg(feature = "vhd")]
    FormatBackend::Vhd,
    #[cfg(feature = "vmdk")]
    FormatBackend::Vmdk,
    #[cfg(feature = "ogg")]
    FormatBackend::Ogg,
    #[cfg(feature = "pdf")]
    FormatBackend::Pdf,
    #[cfg(feature = "html")]
    FormatBackend::Html,
    #[cfg(feature = "tensors")]
    FormatBackend::Tensors,
    #[cfg(feature = "libarchive")]
    FormatBackend::Libarchive,
    FormatBackend::Tar,
];

/// Map a user/Python backend name to a format backend.
///
/// Unknown names return `None` (skipped with no error, like Python's warning path).
/// Compression-only names (`rapidgzip`, `indexed_bzip2`, …) map to `Tar`, matching
/// Python `mapToArchiveBackend` → `tarfile`.
fn parse_format_backend(name: &str) -> Option<FormatBackend> {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return None;
    }
    Some(match n.as_str() {
        "tar" | "tarfile" | "sqliteindexedtar" => FormatBackend::Tar,
        // Compression backends that Python delegates to tarfile.
        "rapidgzip" | "indexed_gzip" | "indexed_bzip2" | "xz" | "lzma" | "zstd" | "lz4"
        | "lzip" | "lzo" | "lzop" | "zlib" | "deflate" | "compress" | "compress-z" | "gzip"
        | "bzip2" => FormatBackend::Tar,
        "zip" | "zipfile" => FormatBackend::Zip,
        "7z" | "sevenzip" | "py7zr" => FormatBackend::SevenZip,
        #[cfg(feature = "libarchive")]
        "libarchive" => FormatBackend::Libarchive,
        #[cfg(feature = "squashfs")]
        "squashfs" | "pysquashfsimage" => FormatBackend::SquashFs,
        #[cfg(feature = "ext4")]
        "ext4" | "ext" => FormatBackend::Ext4,
        #[cfg(feature = "fat")]
        "fat" | "fatfs" | "vfat" => FormatBackend::Fat,
        #[cfg(feature = "exfat")]
        "exfat" => FormatBackend::Exfat,
        #[cfg(feature = "ntfs")]
        "ntfs" => FormatBackend::Ntfs,
        #[cfg(feature = "dmg")]
        "dmg" => FormatBackend::Dmg,
        #[cfg(feature = "wim")]
        "wim" => FormatBackend::Wim,
        #[cfg(feature = "block")]
        "block" | "gpt" | "mbr" => FormatBackend::Block,
        #[cfg(feature = "qcow2")]
        "qcow2" => FormatBackend::Qcow2,
        #[cfg(feature = "vhd")]
        "vhd" | "vhdx" => FormatBackend::Vhd,
        #[cfg(feature = "vmdk")]
        "vmdk" => FormatBackend::Vmdk,
        #[cfg(feature = "ar")]
        "ar" => FormatBackend::Ar,
        #[cfg(feature = "cpio")]
        "cpio" => FormatBackend::Cpio,
        #[cfg(feature = "udf")]
        "udf" => FormatBackend::Udf,
        #[cfg(feature = "iso9660")]
        "iso" | "iso9660" => FormatBackend::Iso,
        #[cfg(feature = "warc")]
        "warc" => FormatBackend::Warc,
        #[cfg(feature = "xar")]
        "xar" => FormatBackend::Xar,
        #[cfg(feature = "cab")]
        "cab" => FormatBackend::Cab,
        #[cfg(feature = "asar")]
        "asar" => FormatBackend::Asar,
        #[cfg(feature = "sqlar")]
        "sqlar" => FormatBackend::Sqlar,
        #[cfg(feature = "ogg")]
        "ogg" | "ogv" | "oga" => FormatBackend::Ogg,
        #[cfg(feature = "pdf")]
        "pdf" => FormatBackend::Pdf,
        #[cfg(feature = "html")]
        "html" | "htm" => FormatBackend::Html,
        #[cfg(feature = "tensors")]
        "tensors" | "safetensors" | "gguf" | "tensorsmountsource" => FormatBackend::Tensors,
        // RAR/RPM have no dedicated Rust backend; prefer libarchive when requested.
        #[cfg(feature = "libarchive")]
        "rar" | "rarfile" | "rpm" => FormatBackend::Libarchive,
        _ => return None,
    })
}

/// Build format probe order from `--use-backend` / `OpenOptions.use_backends`.
///
/// Matches Python `CLIHelpers`: flatten comma-separated values, then reverse so
/// the **last** name has highest priority (tried first). Unknown names are
/// ignored. Remaining defaults follow without duplicates.
fn ordered_format_backends(use_backends: &[String]) -> Vec<FormatBackend> {
    let mut ordered = Vec::with_capacity(DEFAULT_FORMAT_PROBE_ORDER.len() + use_backends.len());
    let mut seen = std::collections::HashSet::new();

    // Python: [b for s in use_backend for b in s.split(',')][::-1]
    let flattened: Vec<&str> = use_backends
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for name in flattened.into_iter().rev() {
        if let Some(backend) = parse_format_backend(name) {
            if seen.insert(backend) {
                ordered.push(backend);
            }
        }
    }
    for &backend in DEFAULT_FORMAT_PROBE_ORDER {
        if seen.insert(backend) {
            ordered.push(backend);
        }
    }
    ordered
}

/// Try one format backend; `Ok(None)` means magic/extension check failed (try next).
///
/// #196: `FormatBackend::Sqlar`'s `looks_like_sqlar` and `SqlarMountSource::open`
/// read through the managed byte reader. Every earlier backend's `looks_like_*`
/// of the same `.sqlar` is a residual `File::open` — one open and close per
/// backend, before the SQLAR backend runs. Protecting SQLAR's own probes does
/// not protect those earlier probes of the chain.
fn try_open_format_backend(
    path: &Path,
    backend: FormatBackend,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Option<Arc<dyn MountSource>>, String> {
    match backend {
        FormatBackend::SevenZip => {
            if !looks_like_7z(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                SevenZipMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        FormatBackend::Zip => {
            if !looks_like_zip(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                ZipMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "asar")]
        FormatBackend::Asar => {
            if !looks_like_asar(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                AsarMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "ar")]
        FormatBackend::Ar => {
            if !looks_like_ar(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                ArMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "cpio")]
        FormatBackend::Cpio => {
            if !looks_like_cpio(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                CpioMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "udf")]
        FormatBackend::Udf => {
            if !looks_like_udf(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                UdfMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "iso9660")]
        FormatBackend::Iso => {
            if !looks_like_iso(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                Iso9660MountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "warc")]
        FormatBackend::Warc => {
            if !looks_like_warc(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                WarcMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "xar")]
        FormatBackend::Xar => {
            if !looks_like_xar(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                XarMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "cab")]
        FormatBackend::Cab => {
            if !looks_like_cab(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            match CabMountSource::open(path, index_path, options, VERSION, recreate) {
                Ok(s) => Ok(Some(Arc::new(s))),
                #[cfg(feature = "libarchive")]
                Err(CabError::UnsupportedCompression(_)) => Ok(Some(Arc::new(
                    LibarchiveMountSource::open(path, index_path, options, VERSION, recreate)
                        .map_err(|e| e.to_string())?,
                ))),
                Err(e) => Err(e.to_string()),
            }
        }
        #[cfg(feature = "sqlar")]
        FormatBackend::Sqlar => {
            if !ratarmount_formats_sqlar::looks_like_sqlar_for_open(path, options)
                .map_err(|e| e.to_string())?
            {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                SqlarMountSource::open(path, options).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "squashfs")]
        FormatBackend::SquashFs => {
            if !looks_like_squashfs(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                SquashFsMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "ext4")]
        FormatBackend::Ext4 => {
            if !looks_like_ext4(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                Ext4MountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "fat")]
        FormatBackend::Fat => {
            if !looks_like_fat(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                FatMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "exfat")]
        FormatBackend::Exfat => {
            if !looks_like_exfat(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                ExfatMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "ntfs")]
        FormatBackend::Ntfs => {
            if !looks_like_ntfs(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                NtfsMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "dmg")]
        FormatBackend::Dmg => {
            if !looks_like_dmg(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                DmgMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "wim")]
        FormatBackend::Wim => {
            if !looks_like_wim(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                WimMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "block")]
        FormatBackend::Block => {
            if !looks_like_block(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                BlockMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "qcow2")]
        FormatBackend::Qcow2 => {
            if !looks_like_qcow2(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                Qcow2MountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "vhd")]
        FormatBackend::Vhd => {
            if !looks_like_vhd(path) && !looks_like_vhdx(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                VhdMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "vmdk")]
        FormatBackend::Vmdk => {
            if !looks_like_vmdk(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                VmdkMountSource::open(path).map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "ogg")]
        FormatBackend::Ogg => {
            if !looks_like_ogg(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                OggMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "pdf")]
        FormatBackend::Pdf => {
            if !looks_like_pdf(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                PdfMountSource::open(path, None, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "html")]
        FormatBackend::Html => {
            if !looks_like_html(path) {
                return Ok(None);
            }
            Ok(Some(Arc::new(
                HtmlMountSource::open(path, None, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "tensors")]
        FormatBackend::Tensors => {
            if !looks_like_safetensors(path) && !looks_like_gguf(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                TensorsMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        #[cfg(feature = "libarchive")]
        FormatBackend::Libarchive => {
            if !looks_like_libarchive(path) {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            Ok(Some(Arc::new(
                LibarchiveMountSource::open(path, index_path, options, VERSION, recreate)
                    .map_err(|e| e.to_string())?,
            )))
        }
        FormatBackend::Tar => {
            let by_ext = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("tar"));
            if !looks_like_tar(path).unwrap_or(false) && !by_ext {
                return Ok(None);
            }
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            let mut mat = None;
            Ok(Some(Arc::new(open_tar(
                path, path, index_path, options, recreate, &mut mat,
            )?)))
        }
    }
}

/// Open an uncompressed path by probing formats in [`ordered_format_backends`] order.
fn open_uncompressed_path(
    path: &Path,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
    plain_tar: &mut bool,
    local_extent: &mut Option<LocalExtentKind>,
) -> Result<Arc<dyn MountSource>, String> {
    for backend in ordered_format_backends(&options.use_backends) {
        if let Some(src) = try_open_format_backend(path, backend, resolve_index, options, recreate)?
        {
            *plain_tar = backend == FormatBackend::Tar;
            let is_indexed_extent = match backend {
                FormatBackend::Tar => true,
                #[cfg(feature = "tensors")]
                FormatBackend::Tensors => true,
                _ => false,
            };
            if is_indexed_extent {
                *local_extent = Some(LocalExtentKind::IndexedFile);
            }
            return Ok(src);
        }
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    *local_extent = Some(LocalExtentKind::SingleFile);
    Ok(Arc::new(
        SingleFileMountSource::new(name, path.to_path_buf(), size, None)
            .map_err(|e| e.to_string())?,
    ))
}

#[cfg(test)]
mod split_open_tests {
    use super::*;
    use std::io::Read;
    use std::sync::Arc;

    #[test]
    fn ordered_format_backends_default_matches_historical() {
        let order = ordered_format_backends(&[]);
        assert_eq!(order, DEFAULT_FORMAT_PROBE_ORDER.to_vec());
        assert_eq!(order.first(), Some(&FormatBackend::SevenZip));
        assert_eq!(order.last(), Some(&FormatBackend::Tar));
    }

    #[test]
    fn ordered_format_backends_last_flag_highest_priority() {
        // Python: use_backend flatten then [::-1] → last wins.
        let order = ordered_format_backends(&["zip".into(), "tar".into()]);
        assert_eq!(order[0], FormatBackend::Tar);
        assert_eq!(order[1], FormatBackend::Zip);
        // No duplicates; defaults fill the rest.
        assert_eq!(
            order.iter().filter(|&&b| b == FormatBackend::Zip).count(),
            1
        );
        assert_eq!(
            order.iter().filter(|&&b| b == FormatBackend::Tar).count(),
            1
        );
        assert_eq!(order.len(), DEFAULT_FORMAT_PROBE_ORDER.len());
    }

    #[test]
    fn ordered_format_backends_comma_and_aliases() {
        let order = ordered_format_backends(&["zipfile,sevenzip".into()]);
        // Flatten then reverse: sevenzip first, then zipfile.
        assert_eq!(order[0], FormatBackend::SevenZip);
        assert_eq!(order[1], FormatBackend::Zip);
        // Python aliases
        assert_eq!(parse_format_backend("py7zr"), Some(FormatBackend::SevenZip));
        #[cfg(feature = "iso9660")]
        assert_eq!(parse_format_backend("iso9660"), Some(FormatBackend::Iso));
        #[cfg(not(feature = "iso9660"))]
        assert_eq!(parse_format_backend("iso9660"), None);
        assert_eq!(parse_format_backend("rapidgzip"), Some(FormatBackend::Tar));
        #[cfg(feature = "squashfs")]
        assert_eq!(
            parse_format_backend("PySquashfsImage"),
            Some(FormatBackend::SquashFs)
        );
        #[cfg(not(feature = "squashfs"))]
        assert_eq!(parse_format_backend("PySquashfsImage"), None);
        assert_eq!(parse_format_backend("unknown-backend-xyz"), None);
    }

    #[test]
    fn ordered_format_backends_unknown_skipped() {
        let order = ordered_format_backends(&["nope".into(), "libarchive".into()]);
        #[cfg(feature = "libarchive")]
        assert_eq!(order[0], FormatBackend::Libarchive);
        #[cfg(not(feature = "libarchive"))]
        assert_eq!(order[0], FormatBackend::SevenZip);
        assert!(!order.is_empty());
    }

    #[test]
    fn ordered_format_backends_keeps_historical_enabled_sequence() {
        // G5.3: disabled L2 is omitted; remaining backends stay in
        // DEFAULT_FORMAT_PROBE_ORDER (7z → zip → … → tar).
        let order = ordered_format_backends(&[]);
        assert_eq!(order, DEFAULT_FORMAT_PROBE_ORDER.to_vec());
        assert_eq!(order.first(), Some(&FormatBackend::SevenZip));
        assert_eq!(order.last(), Some(&FormatBackend::Tar));
        let zip = order.iter().position(|&b| b == FormatBackend::Zip).unwrap();
        let tar = order.iter().position(|&b| b == FormatBackend::Tar).unwrap();
        assert!(
            zip < tar,
            "zip must stay before tar in the historical chain"
        );
    }

    /// K7b locked sequence: Udf immediately before Iso; after Fat: Exfat, Ntfs,
    /// Dmg, Wim, Block, Qcow2, Vhd, Vmdk; Ogg, Pdf, Html, Tensors, Libarchive, Tar last.
    #[test]
    fn probe_order_f8() {
        #[cfg(all(
            feature = "asar",
            feature = "ar",
            feature = "cpio",
            feature = "udf",
            feature = "iso9660",
            feature = "warc",
            feature = "xar",
            feature = "cab",
            feature = "sqlar",
            feature = "squashfs",
            feature = "ext4",
            feature = "fat",
            feature = "exfat",
            feature = "ntfs",
            feature = "dmg",
            feature = "wim",
            feature = "block",
            feature = "qcow2",
            feature = "vhd",
            feature = "vmdk",
            feature = "ogg",
            feature = "pdf",
            feature = "html",
            feature = "libarchive"
        ))]
        {
            let names: Vec<String> = DEFAULT_FORMAT_PROBE_ORDER
                .iter()
                .map(|b| format!("{b:?}"))
                .collect();
            // Keep stripping attributes outside macro payloads for the syntax audit.
            let mut expected = vec![
                "SevenZip", "Zip", "Asar", "Ar", "Cpio", "Udf", "Iso", "Warc", "Xar", "Cab",
                "Sqlar", "SquashFs", "Ext4", "Fat", "Exfat", "Ntfs", "Dmg", "Wim", "Block",
                "Qcow2", "Vhd", "Vmdk", "Ogg", "Pdf", "Html",
            ];
            #[cfg(feature = "tensors")]
            expected.push("Tensors");
            expected.extend(["Libarchive", "Tar"]);
            assert_eq!(names, expected);
        }

        #[cfg(feature = "udf")]
        assert_eq!(parse_format_backend("udf"), Some(FormatBackend::Udf));
        #[cfg(feature = "exfat")]
        assert_eq!(parse_format_backend("exfat"), Some(FormatBackend::Exfat));
        #[cfg(feature = "ntfs")]
        assert_eq!(parse_format_backend("ntfs"), Some(FormatBackend::Ntfs));
        #[cfg(feature = "dmg")]
        assert_eq!(parse_format_backend("dmg"), Some(FormatBackend::Dmg));
        #[cfg(feature = "wim")]
        assert_eq!(parse_format_backend("wim"), Some(FormatBackend::Wim));
        #[cfg(feature = "block")]
        {
            assert_eq!(parse_format_backend("block"), Some(FormatBackend::Block));
            assert_eq!(parse_format_backend("gpt"), Some(FormatBackend::Block));
            assert_eq!(parse_format_backend("mbr"), Some(FormatBackend::Block));
        }
        #[cfg(feature = "qcow2")]
        assert_eq!(parse_format_backend("qcow2"), Some(FormatBackend::Qcow2));
        #[cfg(feature = "vhd")]
        {
            assert_eq!(parse_format_backend("vhd"), Some(FormatBackend::Vhd));
            assert_eq!(parse_format_backend("vhdx"), Some(FormatBackend::Vhd));
        }
        #[cfg(feature = "vmdk")]
        assert_eq!(parse_format_backend("vmdk"), Some(FormatBackend::Vmdk));
    }

    #[test]
    fn open_joined_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.001"), b"foo").unwrap();
        std::fs::write(dir.path().join("foo.002"), b"bar").unwrap();
        let opts = OpenOptions {
            index_in_memory: true,
            ..OpenOptions::default()
        };
        let m = open_path(&dir.path().join("foo.001"), &opts, true).unwrap();
        let fi = m.lookup("/foo", 0).expect("joined name foo");
        let mut r = m.open(&fi, 0).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"foobar");
        // Opening .002 also joins the set
        let m2 = open_path(&dir.path().join("foo.002"), &opts, true).unwrap();
        let fi2 = m2.lookup("/foo", 0).expect("joined name");
        let mut r2 = m2.open(&fi2, 0).unwrap();
        buf.clear();
        r2.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"foobar");
    }

    #[test]
    fn open_python_fixture_single_file_split_tar() {
        let py = std::env::var("RATARMOUNT_PY_ROOT")
            .unwrap_or_else(|_| "/home/mbrewer/projects/ratarmount".into());
        let p001 = PathBuf::from(&py).join("tests/single-file-split.tar.001");
        if !p001.exists() {
            eprintln!("skip: missing fixture {p001:?}");
            return;
        }
        let opts = OpenOptions {
            index_in_memory: true,
            ..OpenOptions::default()
        };
        let m = open_path(&p001, &opts, true).unwrap();
        let fi = m.lookup("/bar", 0).expect("bar in joined tar");
        let mut r = m.open(&fi, 0).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert!(!buf.is_empty());
        let _ = Arc::strong_count(&m);
    }
}

pub fn open_nested_fn(options: OpenOptions) -> OpenNestedFn {
    Arc::new(move |path: &Path| {
        // Nested archives must not share the parent's index path.
        let mut opts = options.clone();
        opts.index_file_path = None;
        opts.index_folders.clear();
        opts.index_in_memory = true;
        opts.index_compact_only = true;
        opts.write_index = false;
        opts.read_only_index = false;
        opts.clear_index_cache = true;
        opts.index_build.cancel = None;
        open_path(path, &opts, true).map_err(std::io::Error::other)
    })
}

/// Nested open from a seekable parent-member stream (no temp spool).
///
/// Supports:
/// - **7z**, **ZIP**, uncompressed **TAR**
/// - **safetensors** and **GGUF** tensor containers
/// - **gzip / zstd / bzip2 / xz** when the body is a compressed TAR (e.g. `.tar.gz`
///   embedded in a store 7z) — seekable decompress + in-memory TAR index
/// - **CPIO**, **AR**, **UDF** (before ISO on mixed NSR02/NSR03 discs), **ISO 9660**,
///   **WARC**, **ASAR**, **XAR**, **CAB** (store/MSZIP), **SQLAR** (unencrypted, full
///   image in RAM), **FAT** / **exFAT** / **NTFS** images
/// - **UDIF DMG**, **WIM** (uncompressed/XPRESS), **GPT/MBR**, **QCOW2**, **VHD/VHDX**,
///   **VMDK** (KDMV sparse)
/// - **SquashFS** (none/gzip/zstd/lz4/lzo/xz via in-process backhand); classic **LZMA**
///   images fail here so AutoMount can temp-spool + path/`unsquashfs`
/// - **EXT2/3/4** via pure ext4-view on a shared stream; pure fail → temp spool + path open
///   (may use debugfs)
///
/// When [`NestedOpenContext`] carries a writable outer on-disk index, nested **ZIP**
/// and uncompressed **TAR** load/store durable compact file tables in the outer
/// `nestedindexes` side table (warm remount without cold nested rebuild).
///
/// Other formats fail so AutoMount can fall back to materializing a temp file
/// and [`open_nested_fn`].
pub fn open_nested_reader_fn(options: OpenOptions) -> OpenNestedReaderFn {
    Arc::new(move |reader, label, ctx| {
        // Arbitrary parent-member / remote readers are not guaranteed to be
        // fd-pinned local files; cap immutability fail-closed at the choke point.
        open_nested_reader_inner(reader, label, &options, &ctx)
            .map(|src| constrain_immutability(src, false))
    })
}

fn open_nested_reader_inner(
    mut reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    options: &OpenOptions,
    ctx: &NestedOpenContext,
) -> std::io::Result<Arc<dyn MountSource>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut opts = options.clone();
    // Nested indexes cannot live next to a virtual label. Use compact-only
    // file table (string pool + SoA) — no SQLite `files` store for nested.
    opts.index_file_path = None;
    opts.index_folders.clear();
    opts.write_index = false;
    opts.index_in_memory = false;
    opts.index_compact_only = true;
    opts.clear_index_cache = true;
    opts.index_build.cancel = None;

    let mut magic = [0u8; 512];
    let n = reader.read(&mut magic).map_err(std::io::Error::other)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(std::io::Error::other)?;
    let head = &magic[..n];
    log::debug!(
        "nested reader open: label={} magic_len={n} passwords={}",
        label.display(),
        opts.passwords.len()
    );

    // 7z magic (not covered by probe_archive_magic)
    if head.len() >= 6 && &head[..6] == b"7z\xBC\xAF'\x1C" {
        log::debug!(
            "nested reader open: {} detected as 7z (passwords={})",
            label.display(),
            opts.passwords.len()
        );
        return open_nested_7z_with_durable(reader, label, &opts, ctx);
    }

    // Unix ar
    #[cfg(feature = "ar")]
    if head.len() >= 8 && &head[..8] == b"!<arch>\n" {
        return open_nested_ar_with_durable(reader, label, &opts, ctx);
    }

    // XAR
    #[cfg(feature = "xar")]
    if head.len() >= 4 && &head[..4] == b"xar!" {
        return map_nested_open("XAR", label, || {
            XarMountSource::open_from_reader(reader, label, None, &opts, VERSION)
        });
    }

    // CAB (MSCF); LZX returns UnsupportedCompression → AutoMount temp spool → libarchive
    #[cfg(feature = "cab")]
    if head.len() >= 4 && &head[..4] == b"MSCF" {
        return map_nested_open("CAB", label, || {
            CabMountSource::open_from_reader(reader, label, None, &opts, VERSION, true)
        });
    }

    // Unencrypted SQLAR / SQLite header
    #[cfg(feature = "sqlar")]
    if head.len() >= 16 && &head[..16] == b"SQLite format 3\0" {
        return map_nested_open("SQLAR", label, || {
            SqlarMountSource::open_from_reader(reader, label, &opts)
        });
    }

    // CPIO newc/crc/odc (ASCII) or binary magic
    #[cfg(feature = "cpio")]
    if head_looks_like_cpio(head) {
        return open_nested_cpio_with_durable(reader, label, &opts, ctx);
    }

    // WARC
    #[cfg(feature = "warc")]
    if head.len() >= 5 && &head[..5] == b"WARC/" {
        return map_nested_open("WARC", label, || {
            WarcMountSource::open_from_reader(reader, label, None, &opts, VERSION)
        });
    }

    match probe_archive_magic(head) {
        "gzip" => return open_nested_gzip_tar(reader, label, &opts),
        "zstd" => {
            return open_nested_seekable_tar(
                reader,
                label,
                &opts,
                "zstd",
                opts.threads_for("zstd"),
                |r, thr, lab| {
                    open_seekable_zstd_with_threads_from_reader(r, thr, lab)
                        .map_err(|e| std::io::Error::other(e.to_string()))
                },
            )
        }
        "bzip2" => {
            return open_nested_seekable_tar(
                reader,
                label,
                &opts,
                "bzip2",
                opts.threads_for("bzip2"),
                |r, thr, lab| {
                    open_seekable_bzip2_with_threads_from_reader(r, thr, lab)
                        .map_err(|e| std::io::Error::other(e.to_string()))
                },
            )
        }
        "xz" => {
            return open_nested_seekable_tar(
                reader,
                label,
                &opts,
                "xz",
                opts.threads_for("xz"),
                |r, thr, lab| {
                    open_seekable_xz_with_threads_from_reader(r, thr, lab)
                        .map_err(|e| std::io::Error::other(e.to_string()))
                },
            )
        }
        "zip" => {
            return open_nested_zip_with_durable(reader, label, &opts, ctx);
        }
        "tar" => {
            return open_nested_tar_with_durable(reader, label, &opts, ctx);
        }
        _ => {}
    }

    // Uncompressed TAR by name (no ustar magic in first 512 — rare)
    if name_suggests_plain_tar(label) {
        return open_nested_tar_with_durable(reader, label, &opts, ctx);
    }

    // UDF VRS (NSR02/NSR03) before ISO CD001 so mixed discs stay UDF-primary.
    #[cfg(feature = "udf")]
    {
        let looks_udf = name_suggests_ext(label, &["udf"]) || looks_like_udf_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_udf {
            return map_nested_open("UDF", label, || {
                UdfMountSource::open_from_reader(reader, label)
            });
        }
    }

    // ISO 9660: PVD at sector 16 (beyond first 512 bytes) — probe stream or name
    #[cfg(feature = "iso9660")]
    {
        let looks_iso = name_suggests_iso(label)
            || ratarmount_formats_iso9660::looks_like_iso9660_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_iso {
            return map_nested_open("ISO9660", label, || {
                Iso9660MountSource::open_from_reader(reader, label, None, &opts, VERSION)
            });
        }
    }

    // ASAR: extension (header sniff needs full parse; name is the nested-open trigger)
    #[cfg(feature = "asar")]
    if name_suggests_asar(label) {
        return map_nested_open("ASAR", label, || {
            AsarMountSource::open_from_reader(reader, label, None, &opts, VERSION, true)
        });
    }

    // WARC / CPIO by extension when magic was missed
    #[cfg(feature = "warc")]
    if name_suggests_ext(label, &["warc"]) {
        return map_nested_open("WARC", label, || {
            WarcMountSource::open_from_reader(reader, label, None, &opts, VERSION)
        });
    }
    #[cfg(feature = "cpio")]
    if name_suggests_ext(label, &["cpio"]) {
        return map_nested_open("CPIO", label, || {
            CpioMountSource::open_from_reader(reader, label, None, &opts, VERSION)
        });
    }
    #[cfg(feature = "ar")]
    if name_suggests_ext(label, &["ar", "a"]) {
        return map_nested_open("AR", label, || {
            ArMountSource::open_from_reader(reader, label, None, &opts, VERSION)
        });
    }
    #[cfg(feature = "xar")]
    if name_suggests_ext(label, &["xar"]) {
        return map_nested_open("XAR", label, || {
            XarMountSource::open_from_reader(reader, label, None, &opts, VERSION)
        });
    }
    #[cfg(feature = "cab")]
    if name_suggests_ext(label, &["cab"]) {
        return map_nested_open("CAB", label, || {
            CabMountSource::open_from_reader(reader, label, None, &opts, VERSION, true)
        });
    }
    #[cfg(feature = "sqlar")]
    if name_suggests_ext(label, &["sqlar"]) {
        return map_nested_open("SQLAR", label, || {
            SqlarMountSource::open_from_reader(reader, label, &opts)
        });
    }

    // FAT image: boot-sector probe or name (`.img` only if probe matches — ISO checked above)
    #[cfg(feature = "fat")]
    {
        let looks_fat = name_suggests_ext(label, &["fat", "vfat", "fat12", "fat16", "fat32"])
            || looks_like_fat_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_fat {
            return map_nested_open("FAT", label, || {
                FatMountSource::open_from_reader(reader, label)
            });
        }
    }

    // Superfloppy FS magics at offset 0 immediately after FAT (K7b), before Block.
    #[cfg(feature = "exfat")]
    {
        let looks_exfat =
            name_suggests_ext(label, &["exfat"]) || looks_like_exfat_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_exfat {
            return map_nested_open("exFAT", label, || {
                ExfatMountSource::open_from_reader(reader, label)
            });
        }
    }
    #[cfg(feature = "ntfs")]
    {
        let looks_ntfs = name_suggests_ext(label, &["ntfs"]) || looks_like_ntfs_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_ntfs {
            return map_nested_open("NTFS", label, || {
                NtfsMountSource::open_from_reader(reader, label)
            });
        }
    }

    // SquashFS: magic at 0 (or AppImage-style scan); classic LZMA fails → temp spool
    #[cfg(feature = "squashfs")]
    {
        let looks_sqfs = name_suggests_ext(label, &["squashfs", "sqfs", "snap"])
            || looks_like_squashfs_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_sqfs {
            return map_nested_open("SquashFS", label, || {
                SquashFsMountSource::open_from_reader(reader, label)
            });
        }
    }

    // EXT2/3/4: superblock magic @ 1024+0x38; pure fail → temp spool / debugfs path
    #[cfg(feature = "ext4")]
    {
        let looks_ext4 = name_suggests_ext(label, &["ext2", "ext3", "ext4", "ext4img"])
            || looks_like_ext4_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_ext4 {
            return map_nested_open("EXT4", label, || {
                Ext4MountSource::open_from_reader(reader, label)
            });
        }
    }

    #[cfg(feature = "dmg")]
    {
        let looks_dmg = name_suggests_ext(label, &["dmg"]) || looks_like_dmg_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_dmg {
            return map_nested_open("DMG", label, || {
                DmgMountSource::open_from_reader(reader, label)
            });
        }
    }
    #[cfg(feature = "wim")]
    {
        let looks_wim = name_suggests_ext(label, &["wim"]) || looks_like_wim_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_wim {
            return map_nested_open("WIM", label, || {
                WimMountSource::open_from_reader(reader, label)
            });
        }
    }
    #[cfg(feature = "block")]
    {
        let looks_block =
            name_suggests_ext(label, &["gpt"]) || looks_like_block_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_block {
            return map_nested_open("GPT/MBR", label, || {
                BlockMountSource::open_from_reader(reader, label)
            });
        }
    }
    #[cfg(feature = "qcow2")]
    {
        let looks_qcow2 =
            name_suggests_ext(label, &["qcow2", "qcow"]) || looks_like_qcow2_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_qcow2 {
            return map_nested_open("QCOW2", label, || {
                Qcow2MountSource::open_from_reader(reader, label)
            });
        }
    }
    #[cfg(feature = "vhd")]
    {
        let looks_vhd = name_suggests_ext(label, &["vhd", "vhdx"])
            || looks_like_vhd_or_vhdx_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_vhd {
            return map_nested_open("VHD", label, || {
                VhdMountSource::open_from_reader(reader, label)
            });
        }
    }
    #[cfg(feature = "vmdk")]
    {
        let looks_vmdk = name_suggests_ext(label, &["vmdk"]) || looks_like_vmdk_reader(&mut reader);
        let _ = reader.seek(SeekFrom::Start(0));
        if looks_vmdk {
            return map_nested_open("VMDK", label, || {
                VmdkMountSource::open_from_reader(reader, label)
            });
        }
    }

    #[cfg(feature = "tensors")]
    {
        let looks_tensors = head.starts_with(b"GGUF")
            || head.starts_with(b"FUGG")
            || name_suggests_ext(label, &["safetensors", "gguf"])
            || looks_like_safetensors_reader(&mut reader);
        reader.seek(SeekFrom::Start(0))?;
        if looks_tensors {
            return map_nested_open("Tensors", label, || {
                TensorsMountSource::open_from_reader(reader, label, None, &opts, VERSION)
            });
        }
    }

    log::debug!(
        "nested reader open: {} unsupported format (magic={:02x?}); will try temp spool",
        label.display(),
        &head[..n.min(16)]
    );
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "nested reader open unsupported for {} (will try temp spool)",
            label.display()
        ),
    ))
}

/// Stable nested member path for `nestedindexes` keys.
fn nested_member_path_for_key(ctx: &NestedOpenContext, label: &Path) -> String {
    let raw = if !ctx.member_path.is_empty() {
        ctx.member_path.as_str()
    } else {
        label.to_str().unwrap_or("nested")
    };
    raw.trim_start_matches('/').to_string()
}

/// Fingerprint a nested body. Progressive/compressed members use head+size only
/// so mid/tail seeks cannot force a full decompress.
fn fingerprint_nested_body(
    reader: &mut dyn ratarmount_core::ArchiveRead,
    body_size: u64,
    seek_is_cheap: bool,
) -> std::io::Result<NestedBodyFingerprint> {
    if seek_is_cheap {
        NestedBodyFingerprint::from_seekable_body(reader, body_size)
    } else {
        NestedBodyFingerprint::from_head_only(reader, body_size)
    }
}

/// Resolve nested body size for fingerprinting (parent file table or stream length).
fn nested_body_size(
    reader: &mut dyn ratarmount_core::ArchiveRead,
    ctx: &NestedOpenContext,
) -> std::io::Result<u64> {
    use std::io::SeekFrom;
    if ctx.member_size > 0 {
        return Ok(ctx.member_size);
    }
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    Ok(end)
}

fn try_load_nested_durable(
    outer_index_path: Option<&Path>,
    key: &NestedMemberKey,
    fingerprint: &NestedBodyFingerprint,
    format: &str,
    options: &OpenOptions,
) -> std::io::Result<Option<DurableNestedBlob>> {
    let Some(path) = outer_index_path else {
        return Ok(None);
    };
    if !path.is_file() {
        if options.read_only_index {
            return Err(std::io::Error::other(format!(
                "prepared outer index {} is missing",
                path.display()
            )));
        }
        return Ok(None);
    }
    // A pure lookup: nothing is created beside the outer index.
    let idx = match SqliteIndex::open_lookup_for_open(path, options) {
        Ok(i) => i,
        Err(e) => {
            log::debug!(
                "nested durable: open outer index {} for load failed: {e}",
                path.display()
            );
            if options.read_only_index {
                return Err(std::io::Error::other(e));
            }
            return Ok(None);
        }
    };
    match idx.get_nested_index(key, fingerprint, format) {
        Ok(Some(blob)) => {
            eprintln!(
                "nested durable index: loaded {format} file table for {} from {}",
                key.member_path,
                path.display()
            );
            Ok(Some(blob))
        }
        Ok(None) => Ok(None),
        Err(e) => {
            log::debug!("nested durable: get_nested_index failed: {e}");
            if options.read_only_index {
                return Err(std::io::Error::other(e));
            }
            Ok(None)
        }
    }
}

fn try_store_nested_durable(
    ctx: &NestedOpenContext,
    key: &NestedMemberKey,
    fingerprint: &NestedBodyFingerprint,
    format: &str,
    blob: &[u8],
) {
    if !ctx.write_nested_index {
        return;
    }
    let Some(ip) = ctx.outer_index_path.as_deref() else {
        return;
    };
    match open_or_create_writable_index(ip) {
        Ok(mut idx) => {
            match idx.set_nested_index(key, fingerprint, format, blob) {
                Ok(()) => eprintln!(
                    "nested durable index: stored {format} file table for {} ({} bytes) in {}",
                    key.member_path,
                    blob.len(),
                    ip.display()
                ),
                Err(e) => eprintln!(
                    "info: could not store nested durable index for {}: {e}",
                    key.member_path
                ),
            }
            if let Err(e) = idx.publish_tmp() {
                eprintln!(
                    "info: could not publish nested durable index {}: {e}",
                    ip.display()
                );
            }
        }
        Err(e) => eprintln!(
            "info: could not open outer index {} to store nested durable: {e}",
            ip.display()
        ),
    }
}

/// Nested ZIP: load durable file table when fingerprint matches, else cold open + store.
fn open_nested_zip_with_durable(
    mut reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    opts: &OpenOptions,
    ctx: &NestedOpenContext,
) -> std::io::Result<Arc<dyn MountSource>> {
    let body_size = nested_body_size(reader.as_mut(), ctx).map_err(std::io::Error::other)?;
    let fingerprint = fingerprint_nested_body(reader.as_mut(), body_size, ctx.body_seek_is_cheap)
        .map_err(std::io::Error::other)?;
    let key = NestedMemberKey {
        member_path: nested_member_path_for_key(ctx, label),
        offsetheader: ctx.offsetheader,
        body_size,
    };

    if let Some(blob) = try_load_nested_durable(
        ctx.outer_index_path.as_deref(),
        &key,
        &fingerprint,
        NESTED_FORMAT_ZIP,
        opts,
    )? {
        match ZipMountSource::open_from_reader_with_durable(reader, label, &blob, opts) {
            Ok(s) => {
                log::debug!(
                    "nested reader open: ZIP {} mounted via durable index",
                    label.display()
                );
                return Ok(Arc::new(s) as Arc<dyn MountSource>);
            }
            Err(e) => {
                eprintln!(
                    "info: nested durable ZIP import failed for {} ({e}); cold rebuild",
                    label.display()
                );
                // Reader was consumed; cannot cold-rebuild without a new stream.
                return Err(std::io::Error::other(e.to_string()));
            }
        }
    }

    let src = ZipMountSource::open_from_reader(reader, label, None, opts, VERSION)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if ctx.write_nested_index {
        match src.export_nested_durable(fingerprint.clone()) {
            Ok(bytes) => {
                try_store_nested_durable(ctx, &key, &fingerprint, NESTED_FORMAT_ZIP, &bytes);
            }
            Err(e) => log::debug!("nested durable ZIP export skipped: {e}"),
        }
    }
    log::debug!(
        "nested reader open: ZIP {} mounted successfully (cold)",
        label.display()
    );
    Ok(Arc::new(src) as Arc<dyn MountSource>)
}

/// Nested TAR: load durable file table when fingerprint matches, else cold open + store.
fn open_nested_tar_with_durable(
    mut reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    opts: &OpenOptions,
    ctx: &NestedOpenContext,
) -> std::io::Result<Arc<dyn MountSource>> {
    let body_size = nested_body_size(reader.as_mut(), ctx).map_err(std::io::Error::other)?;
    let fingerprint = fingerprint_nested_body(reader.as_mut(), body_size, ctx.body_seek_is_cheap)
        .map_err(std::io::Error::other)?;
    let key = NestedMemberKey {
        member_path: nested_member_path_for_key(ctx, label),
        offsetheader: ctx.offsetheader,
        body_size,
    };

    if let Some(blob) = try_load_nested_durable(
        ctx.outer_index_path.as_deref(),
        &key,
        &fingerprint,
        NESTED_FORMAT_TAR,
        opts,
    )? {
        match SqliteIndexedTar::open_from_reader_with_durable(reader, label, &blob, opts.clone()) {
            Ok(s) => {
                log::debug!(
                    "nested reader open: TAR {} mounted via durable index",
                    label.display()
                );
                return Ok(Arc::new(s) as Arc<dyn MountSource>);
            }
            Err(e) => {
                eprintln!(
                    "info: nested durable TAR import failed for {} ({e}); cold rebuild",
                    label.display()
                );
                return Err(std::io::Error::other(e.to_string()));
            }
        }
    }

    let src = SqliteIndexedTar::open_from_reader(reader, label, None, opts, VERSION)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if ctx.write_nested_index {
        match src.export_nested_durable(fingerprint.clone()) {
            Ok(bytes) => {
                try_store_nested_durable(ctx, &key, &fingerprint, NESTED_FORMAT_TAR, &bytes);
            }
            Err(e) => log::debug!("nested durable TAR export skipped: {e}"),
        }
    }
    log::debug!(
        "nested reader open: TAR {} mounted successfully (cold)",
        label.display()
    );
    Ok(Arc::new(src) as Arc<dyn MountSource>)
}

/// Nested 7z: durable file table + structure load/store.
/// Progressive parent members fingerprint head+size only (no mid/tail seeks).
fn open_nested_7z_with_durable(
    mut reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    opts: &OpenOptions,
    ctx: &NestedOpenContext,
) -> std::io::Result<Arc<dyn MountSource>> {
    let body_size = nested_body_size(reader.as_mut(), ctx).map_err(std::io::Error::other)?;
    let fingerprint = fingerprint_nested_body(reader.as_mut(), body_size, ctx.body_seek_is_cheap)
        .map_err(std::io::Error::other)?;
    let key = NestedMemberKey {
        member_path: nested_member_path_for_key(ctx, label),
        offsetheader: ctx.offsetheader,
        body_size,
    };

    if let Some(blob) = try_load_nested_durable(
        ctx.outer_index_path.as_deref(),
        &key,
        &fingerprint,
        NESTED_FORMAT_SEVENZIP,
        opts,
    )? {
        match SevenZipMountSource::open_from_reader_with_durable(reader, label, &blob, opts) {
            Ok(s) => {
                log::debug!(
                    "nested reader open: 7z {} mounted via durable index",
                    label.display()
                );
                return Ok(Arc::new(s) as Arc<dyn MountSource>);
            }
            Err(e) => {
                eprintln!(
                    "info: nested durable 7z import failed for {} ({e}); cold rebuild",
                    label.display()
                );
                return Err(std::io::Error::other(e.to_string()));
            }
        }
    }

    let src = SevenZipMountSource::open_from_reader(reader, label, None, opts, VERSION, true)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if ctx.write_nested_index {
        match src.export_nested_durable(fingerprint.clone()) {
            Ok(bytes) => {
                try_store_nested_durable(ctx, &key, &fingerprint, NESTED_FORMAT_SEVENZIP, &bytes);
            }
            Err(e) => log::debug!("nested durable 7z export skipped: {e}"),
        }
    }
    log::debug!(
        "nested reader open: 7z {} mounted successfully (cold)",
        label.display()
    );
    Ok(Arc::new(src) as Arc<dyn MountSource>)
}

/// Nested CPIO: durable file table load/store.
#[cfg(feature = "cpio")]
fn open_nested_cpio_with_durable(
    mut reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    opts: &OpenOptions,
    ctx: &NestedOpenContext,
) -> std::io::Result<Arc<dyn MountSource>> {
    let body_size = nested_body_size(reader.as_mut(), ctx).map_err(std::io::Error::other)?;
    let fingerprint = fingerprint_nested_body(reader.as_mut(), body_size, ctx.body_seek_is_cheap)
        .map_err(std::io::Error::other)?;
    let key = NestedMemberKey {
        member_path: nested_member_path_for_key(ctx, label),
        offsetheader: ctx.offsetheader,
        body_size,
    };

    if let Some(blob) = try_load_nested_durable(
        ctx.outer_index_path.as_deref(),
        &key,
        &fingerprint,
        NESTED_FORMAT_CPIO,
        opts,
    )? {
        match CpioMountSource::open_from_reader_with_durable(reader, label, &blob, opts.clone()) {
            Ok(s) => {
                log::debug!(
                    "nested reader open: CPIO {} mounted via durable index",
                    label.display()
                );
                return Ok(Arc::new(s) as Arc<dyn MountSource>);
            }
            Err(e) => {
                eprintln!(
                    "info: nested durable CPIO import failed for {} ({e}); cold rebuild",
                    label.display()
                );
                return Err(std::io::Error::other(e.to_string()));
            }
        }
    }

    let src = CpioMountSource::open_from_reader(reader, label, None, opts, VERSION)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if ctx.write_nested_index {
        match src.export_nested_durable(fingerprint.clone()) {
            Ok(bytes) => {
                try_store_nested_durable(ctx, &key, &fingerprint, NESTED_FORMAT_CPIO, &bytes);
            }
            Err(e) => log::debug!("nested durable CPIO export skipped: {e}"),
        }
    }
    log::debug!(
        "nested reader open: CPIO {} mounted successfully (cold)",
        label.display()
    );
    Ok(Arc::new(src) as Arc<dyn MountSource>)
}

/// Nested AR: durable file table load/store.
#[cfg(feature = "ar")]
fn open_nested_ar_with_durable(
    mut reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    opts: &OpenOptions,
    ctx: &NestedOpenContext,
) -> std::io::Result<Arc<dyn MountSource>> {
    let body_size = nested_body_size(reader.as_mut(), ctx).map_err(std::io::Error::other)?;
    let fingerprint = fingerprint_nested_body(reader.as_mut(), body_size, ctx.body_seek_is_cheap)
        .map_err(std::io::Error::other)?;
    let key = NestedMemberKey {
        member_path: nested_member_path_for_key(ctx, label),
        offsetheader: ctx.offsetheader,
        body_size,
    };

    if let Some(blob) = try_load_nested_durable(
        ctx.outer_index_path.as_deref(),
        &key,
        &fingerprint,
        NESTED_FORMAT_AR,
        opts,
    )? {
        match ArMountSource::open_from_reader_with_durable(reader, label, &blob, opts.clone()) {
            Ok(s) => {
                log::debug!(
                    "nested reader open: AR {} mounted via durable index",
                    label.display()
                );
                return Ok(Arc::new(s) as Arc<dyn MountSource>);
            }
            Err(e) => {
                eprintln!(
                    "info: nested durable AR import failed for {} ({e}); cold rebuild",
                    label.display()
                );
                return Err(std::io::Error::other(e.to_string()));
            }
        }
    }

    let src = ArMountSource::open_from_reader(reader, label, None, opts, VERSION)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if ctx.write_nested_index {
        match src.export_nested_durable(fingerprint.clone()) {
            Ok(bytes) => {
                try_store_nested_durable(ctx, &key, &fingerprint, NESTED_FORMAT_AR, &bytes);
            }
            Err(e) => log::debug!("nested durable AR export skipped: {e}"),
        }
    }
    log::debug!(
        "nested reader open: AR {} mounted successfully (cold)",
        label.display()
    );
    Ok(Arc::new(src) as Arc<dyn MountSource>)
}

#[cfg(any(
    feature = "ar",
    feature = "asar",
    feature = "block",
    feature = "cab",
    feature = "cpio",
    feature = "dmg",
    feature = "exfat",
    feature = "ext4",
    feature = "fat",
    feature = "iso9660",
    feature = "ntfs",
    feature = "qcow2",
    feature = "sqlar",
    feature = "squashfs",
    feature = "tensors",
    feature = "udf",
    feature = "vhd",
    feature = "vmdk",
    feature = "warc",
    feature = "wim",
    feature = "xar"
))]
fn map_nested_open<S, E>(
    kind: &str,
    label: &Path,
    f: impl FnOnce() -> std::result::Result<S, E>,
) -> std::io::Result<Arc<dyn MountSource>>
where
    S: MountSource + 'static,
    E: std::fmt::Display,
{
    log::debug!("nested reader open: {} detected as {kind}", label.display());
    f().map(|s| {
        log::debug!(
            "nested reader open: {kind} {} mounted successfully",
            label.display()
        );
        Arc::new(s) as Arc<dyn MountSource>
    })
    .map_err(|e| {
        log::warn!("nested reader open: {kind} {} failed: {e}", label.display());
        std::io::Error::other(e.to_string())
    })
}

#[cfg_attr(not(feature = "cpio"), allow(dead_code))]
fn head_looks_like_cpio(head: &[u8]) -> bool {
    if head.len() >= 6 {
        let m6 = &head[..6];
        if m6 == b"070701" || m6 == b"070702" || m6 == b"070707" {
            return true;
        }
    }
    if head.len() >= 2 {
        let m2 = &head[..2];
        if m2 == b"\xc7\x71" || m2 == b"\x71\xc7" {
            return true;
        }
    }
    false
}

#[cfg_attr(not(feature = "iso9660"), allow(dead_code))]
fn name_suggests_iso(path: &Path) -> bool {
    // Do not treat bare `.img` as ISO — FAT images often use that suffix too.
    name_suggests_ext(path, &["iso", "iso9660", "cdr"])
}

#[cfg_attr(not(feature = "asar"), allow(dead_code))]
fn name_suggests_asar(path: &Path) -> bool {
    name_suggests_ext(path, &["asar"])
}

#[allow(dead_code)]
fn name_suggests_ext(path: &Path, exts: &[&str]) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    exts.iter().any(|e| name.ends_with(&format!(".{e}")))
}

/// Seek a nested gzip compressed stream to byte 0 before a G3 open attempt.
///
/// Used after a failed prefer-rapidgzip `from_reader` so
/// [`SharedSeekableGzip::open_with_threads_from_reader`] can re-scan from the start.
/// Always compiled so unit tests cover rewind without `gzip-rapidgzip`.
#[cfg_attr(not(feature = "gzip-rapidgzip"), allow(dead_code))]
fn rewind_nested_gzip_reader_for_g3(reader: &mut dyn std::io::Seek) -> std::io::Result<()> {
    std::io::Seek::seek(reader, std::io::SeekFrom::Start(0))?;
    Ok(())
}

/// Shared ownership of a nested compressed body so rapidgzip open failure can
/// recover the stream for G3 (rapidgzip takes `R` by value).
#[cfg(feature = "gzip-rapidgzip")]
type NestedGzipReaderHeld = Arc<std::sync::Mutex<Box<dyn ratarmount_core::ArchiveRead>>>;

/// `Read + Seek + Send` facade over [`NestedGzipReaderHeld`] for rapidgzip open.
#[cfg(feature = "gzip-rapidgzip")]
struct NestedRecoverableGzipReader {
    inner: NestedGzipReaderHeld,
}

#[cfg(feature = "gzip-rapidgzip")]
impl std::io::Read for NestedRecoverableGzipReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(
            &mut **self.inner.lock().unwrap_or_else(|e| e.into_inner()),
            buf,
        )
    }
}

#[cfg(feature = "gzip-rapidgzip")]
impl std::io::Seek for NestedRecoverableGzipReader {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        std::io::Seek::seek(
            &mut **self.inner.lock().unwrap_or_else(|e| e.into_inner()),
            pos,
        )
    }
}

/// Recover the nested stream after rapidgzip dropped its `R`, then rewind to 0.
///
/// Residual: `Arc` still shared (unexpected holder) or `seek(Start(0))` fails →
/// G3 fallback is impossible.
#[cfg(feature = "gzip-rapidgzip")]
fn take_and_rewind_nested_gzip_reader(
    held: NestedGzipReaderHeld,
) -> std::io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
    let mut reader = Arc::try_unwrap(held)
        .map_err(|_| {
            std::io::Error::other(
                "nested compressed reader still held after rapidgzip failure; cannot rewind for G3",
            )
        })?
        .into_inner()
        .unwrap_or_else(|e| e.into_inner());
    rewind_nested_gzip_reader_for_g3(reader.as_mut()).map_err(|e| {
        std::io::Error::other(format!(
            "rewind nested gzip reader for G3 fallback failed: {e}"
        ))
    })?;
    Ok(reader)
}

/// Nested gzip body: seekable checkpoints + TAR / format / single-file (no temp spool).
///
/// With `gzip-rapidgzip` + prefer backend, uses rapidgzip `from_reader` (kind
/// `gzip-rapidgzip`). On failure, if the held reader can be recovered and
/// [`rewind_nested_gzip_reader_for_g3`] succeeds, falls through to G3
/// [`SharedSeekableGzip::open_with_threads_from_reader`]. Residual: if recover
/// or rewind fails (or another holder still owns the stream), return the
/// rapidgzip error — there is no Range-style reopen for nested bodies.
/// Without prefer, G3 only (still no temp spool).
fn open_nested_gzip_tar(
    reader: Box<dyn ratarmount_core::ArchiveRead>,
    label: &Path,
    opts: &OpenOptions,
) -> std::io::Result<Arc<dyn MountSource>> {
    // Only reassigned when rapidgzip prefer fails and we recover the stream for G3.
    #[cfg(feature = "gzip-rapidgzip")]
    let mut reader = reader;
    #[cfg(not(feature = "gzip-rapidgzip"))]
    let reader = reader;

    let spacing = if opts.gzip_seek_point_spacing == 0 {
        ratarmount_compress::DEFAULT_GZIP_SEEK_SPACING
    } else {
        opts.gzip_seek_point_spacing
    };
    let threads = opts.threads_for("gzip");
    log::debug!(
        "nested reader open: {} detected as gzip (spacing={spacing}, -P gzip:{threads})",
        label.display()
    );

    #[cfg(feature = "gzip-rapidgzip")]
    if ratarmount_compress::prefer_rapidgzip_gzip_backend(&opts.use_backends) {
        let rg_threads = rapidgzip_threads(opts);
        // Hold the stream under Arc so a failed rapidgzip open (which takes
        // ownership of R) does not drop the compressed body — we can rewind
        // and fall through to G3. ArchiveRead is always Seek; residual is
        // recover/rewind failure, not a non-Seek trait object.
        let held: NestedGzipReaderHeld = Arc::new(std::sync::Mutex::new(reader));
        let attempt = NestedRecoverableGzipReader {
            inner: Arc::clone(&held),
        };
        match ratarmount_compress::open_seekable_gzip_rapidgzip_from_reader(
            attempt, spacing, rg_threads, label,
        ) {
            Ok(body) => {
                log::debug!(
                    "nested reader open: {} gzip-rapidgzip ({} uncompressed bytes, {} checkpoints, kind={})",
                    label.display(),
                    body.size(),
                    body.checkpoint_count(),
                    body.kind()
                );
                let is_tar = name_suggests_compressed_tar(label)
                    || body_looks_like_tar(&body).unwrap_or(false);
                if is_tar {
                    return open_tar_body(label, body, None, opts, true)
                        .map(|s| Arc::new(s) as Arc<dyn MountSource>)
                        .map_err(std::io::Error::other);
                }
                return open_nested_non_tar_seekable_body(label, body, opts, "gzip-rapidgzip");
            }
            Err(e) => {
                match take_and_rewind_nested_gzip_reader(held) {
                    Ok(recovered) => {
                        log::info!(
                            "nested rapidgzip open failed for {}: {e}; falling back to G3 seekable gzip",
                            label.display()
                        );
                        eprintln!(
                            "info: nested rapidgzip open failed ({e}); falling back to G3 seekable gzip"
                        );
                        reader = recovered;
                        // Fall through to SharedSeekableGzip below.
                    }
                    Err(rewind_err) => {
                        log::warn!(
                            "nested rapidgzip open failed for {} ({e}); cannot fall back to G3: {rewind_err}",
                            label.display()
                        );
                        return Err(std::io::Error::other(format!(
                            "nested rapidgzip open failed: {e} (G3 fallback unavailable: {rewind_err})"
                        )));
                    }
                }
            }
        }
    }

    let gzip = SharedSeekableGzip::open_with_threads_from_reader(reader, spacing, threads, label)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let is_tar =
        name_suggests_compressed_tar(label) || body_looks_like_tar_gzip(&gzip).unwrap_or(false);
    if is_tar {
        log::debug!(
            "nested reader open: {} gzip→tar ({} uncompressed bytes, {} checkpoints)",
            label.display(),
            gzip.size(),
            gzip.checkpoint_count()
        );
        // Nested: always rebuild in-memory index (opts already force index_in_memory).
        return SqliteIndexedTar::create_index_gzip(label, gzip, None, opts, VERSION)
            .map(|s| {
                log::debug!(
                    "nested reader open: gzip→tar {} mounted successfully",
                    label.display()
                );
                Arc::new(s) as Arc<dyn MountSource>
            })
            .map_err(|e| {
                log::warn!(
                    "nested reader open: gzip→tar {} failed: {e}",
                    label.display()
                );
                std::io::Error::other(e.to_string())
            });
    }
    // Plain nested .gz (or non-TAR archive body): seekable body, no temp spool.
    let body: Arc<dyn SeekableBody> = gzip;
    open_nested_non_tar_seekable_body(label, body, opts, "gzip")
}

/// Nested zstd/bzip2/xz: TAR when body matches; else formats / single-file over seekable body.
fn open_nested_seekable_tar<R, F>(
    reader: R,
    label: &Path,
    opts: &OpenOptions,
    codec: &str,
    threads: u32,
    open_body: F,
) -> std::io::Result<Arc<dyn MountSource>>
where
    R: std::io::Read + std::io::Seek + Send + 'static,
    F: FnOnce(R, u32, &Path) -> std::io::Result<Arc<dyn SeekableBody>>,
{
    log::debug!(
        "nested reader open: {} detected as {codec} (-P {codec}:{threads})",
        label.display()
    );
    let body = open_body(reader, threads, label)?;
    let is_tar = name_suggests_compressed_tar(label) || body_looks_like_tar(&body).unwrap_or(false);
    if is_tar {
        log::debug!(
            "nested reader open: {} {codec}→tar ({} uncompressed bytes, {} checkpoints)",
            label.display(),
            body.size(),
            body.checkpoint_count()
        );
        return open_tar_body(label, body, None, opts, true)
            .map(|s| {
                log::debug!(
                    "nested reader open: {codec}→tar {} mounted successfully",
                    label.display()
                );
                Arc::new(s) as Arc<dyn MountSource>
            })
            .map_err(|e| {
                log::warn!(
                    "nested reader open: {codec}→tar {} failed: {e}",
                    label.display()
                );
                std::io::Error::other(e)
            });
    }
    open_nested_non_tar_seekable_body(label, body, opts, codec)
}

/// Nested non-TAR compressed body: probe archive formats from reader, else single-file.
fn open_nested_non_tar_seekable_body(
    label: &Path,
    body: Arc<dyn SeekableBody>,
    opts: &OpenOptions,
    codec: &str,
) -> std::io::Result<Arc<dyn MountSource>> {
    log::debug!(
        "nested reader open: {} {codec} body is not TAR; trying format/single-file (no tmp)",
        label.display()
    );
    if let Some(src) =
        try_open_formats_from_seekable_body(label, Arc::clone(&body), None, opts, true)
            .map_err(std::io::Error::other)?
    {
        log::debug!(
            "nested reader open: {codec}→archive {} mounted successfully",
            label.display()
        );
        return Ok(src);
    }
    let stripped =
        strip_compression_suffix(label.file_name().and_then(|s| s.to_str()).unwrap_or("file"));
    log::debug!(
        "nested reader open: {codec}→single-file {} as {stripped} ({} bytes, no tmp)",
        label.display(),
        body.size()
    );
    SingleFileMountSource::from_seekable_body(stripped, body)
        .map(|s| Arc::new(s) as Arc<dyn MountSource>)
        .map_err(std::io::Error::other)
}

fn name_suggests_plain_tar(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name.ends_with(".tar") || name == "tar"
}

fn resolved_index(path: &Path, options: &OpenOptions, recreate: bool) -> IndexLocation {
    if options.index_in_memory {
        return IndexLocation::Memory;
    }
    // CLI factory: CliCompat → resolve_index_location `:memory:` last resort.
    // Embedders use Session::open → resolve_index(Sibling) which errors instead.
    crate::resolve::resolve_index(
        path,
        crate::IndexPolicy::CliCompat,
        options.index_file_path.as_deref(),
        &options.index_folders,
        recreate || options.clear_index_cache,
    )
    .unwrap_or(IndexLocation::Memory)
}

/// B-119 / `--index-minimum-file-count`: drop a freshly written on-disk SQLite index
/// when the archive has strictly fewer indexed members than the threshold.
///
/// Mount stays live via the open connection (unlinked file). `minimum == 0`,
/// `:memory:`, read-only index mode, or `write_index = false` leave the file alone.
fn maybe_discard_index_below_minimum(index_path: Option<&Path>, options: &OpenOptions) {
    let minimum = options.index_minimum_file_count;
    if minimum == 0 || options.index_in_memory || options.read_only_index || !options.write_index {
        return;
    }
    let Some(ip) = index_path else {
        return;
    };
    if !ip.exists() {
        return;
    }
    match discard_index_file_if_below_minimum(ip, minimum) {
        Ok(true) => {
            // Count is not re-queried here; helper already applied the gate.
            eprintln!(
                "info: not keeping on-disk index {} (archive has fewer than \
                 --index-minimum-file-count {minimum} indexed files)",
                ip.display()
            );
        }
        Ok(false) => {}
        Err(e) => {
            eprintln!(
                "info: could not apply --index-minimum-file-count gate on {}: {e}",
                ip.display()
            );
        }
    }
}

/// Open a multi-volume split set (Python JoinedFileFromFactory → open_mount_source).
///
/// Joins parts into a temp file, then reuses the normal open path. Index defaults
/// next to the first part (`foo.001.index.sqlite`) like Python.
fn open_split_set(
    parts: &[PathBuf],
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    if parts.is_empty() {
        return Err("empty split set".into());
    }
    let first = &parts[0];
    let joined_name = joined_base_name(first);
    let (tmp, size) = materialize_joined_parts(parts).map_err(|e| e.to_string())?;
    let tmp_path = tmp.path().to_path_buf();

    let mut opts = options.clone();
    if opts.index_file_path.is_none() && !opts.index_in_memory {
        let mut idx = first.as_os_str().to_os_string();
        idx.push(".index.sqlite");
        opts.index_file_path = Some(PathBuf::from(idx));
    }

    let compression = detect_compression(&tmp_path).map_err(|e| e.to_string())?;
    let looks_archive = compression != CompressionFormat::None
        || looks_like_tar(&tmp_path).unwrap_or(false)
        || looks_like_zip(&tmp_path)
        || looks_like_7z(&tmp_path)
        || {
            #[cfg(feature = "ar")]
            {
                looks_like_ar(&tmp_path)
            }
            #[cfg(not(feature = "ar"))]
            {
                false
            }
        }
        || {
            #[cfg(feature = "cpio")]
            {
                looks_like_cpio(&tmp_path)
            }
            #[cfg(not(feature = "cpio"))]
            {
                false
            }
        };

    if !looks_archive {
        // Plain joined file → virtual name without split suffix (Python SingleFileMountSource).
        return Ok(Arc::new(
            SingleFileMountSource::new(joined_name, tmp_path, size, Some(tmp))
                .map_err(|e| e.to_string())?,
        ));
    }

    // Archive/compressed stream: open without re-running split detection; keep temp alive.
    let inner = open_path_impl(&tmp_path, &opts, recreate, false, &mut false)?.source;
    Ok(Arc::new(KeepAliveMount { inner, _tmp: tmp }))
}

pub(crate) struct KeepAliveMount {
    pub(crate) inner: Arc<dyn MountSource>,
    pub(crate) _tmp: tempfile::NamedTempFile,
}

impl MountSource for KeepAliveMount {
    fn list(&self, path: &str) -> Option<ratarmount_core::ListResult> {
        self.inner.list(path)
    }
    fn list_mode(&self, path: &str) -> Option<ratarmount_core::ListModeResult> {
        self.inner.list_mode(path)
    }
    fn list_dirents(&self, path: &str) -> Option<Vec<ratarmount_core::CheapDirent>> {
        self.inner.list_dirents(path)
    }
    fn lookup(&self, path: &str, file_version: i32) -> Option<ratarmount_core::FileInfo> {
        self.inner.lookup(path, file_version)
    }
    fn search_cheap(&self, pattern: &str) -> Option<Vec<ratarmount_core::CheapSearchHit>> {
        self.inner.search_cheap(pattern)
    }
    fn open(
        &self,
        file_info: &ratarmount_core::FileInfo,
        buffering: i32,
    ) -> std::io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        self.inner.open(file_info, buffering)
    }
    fn read(
        &self,
        file_info: &ratarmount_core::FileInfo,
        size: usize,
        offset: u64,
    ) -> std::io::Result<Vec<u8>> {
        self.inner.read(file_info, size, offset)
    }
    fn is_immutable(&self) -> bool {
        self.inner.is_immutable()
    }
    fn exists(&self, path: &str) -> bool {
        self.inner.exists(path)
    }
    fn is_dir(&self, path: &str) -> bool {
        self.inner.is_dir(path)
    }
}

/// Delegating [`MountSource`] wrapper that caps `is_immutable()` by an outer
/// backing guarantee (e.g. a [`SeekableBody`] or arbitrary reader whose bytes
/// may not be fd-pinned) while forwarding every [`MountSource`] method.
struct ImmutabilityBoundedMount {
    inner: Arc<dyn MountSource>,
    allow_immutable: bool,
}

fn constrain_immutability(
    inner: Arc<dyn MountSource>,
    allow_immutable: bool,
) -> Arc<dyn MountSource> {
    if allow_immutable || !inner.is_immutable() {
        inner
    } else {
        Arc::new(ImmutabilityBoundedMount {
            inner,
            allow_immutable: false,
        })
    }
}

impl MountSource for ImmutabilityBoundedMount {
    fn list(&self, path: &str) -> Option<ratarmount_core::ListResult> {
        self.inner.list(path)
    }
    fn list_mode(&self, path: &str) -> Option<ratarmount_core::ListModeResult> {
        self.inner.list_mode(path)
    }
    fn list_dirents(&self, path: &str) -> Option<Vec<ratarmount_core::CheapDirent>> {
        self.inner.list_dirents(path)
    }
    fn lookup(&self, path: &str, file_version: i32) -> Option<ratarmount_core::FileInfo> {
        self.inner.lookup(path, file_version)
    }
    fn search_cheap(&self, pattern: &str) -> Option<Vec<ratarmount_core::CheapSearchHit>> {
        self.inner.search_cheap(pattern)
    }
    fn open(
        &self,
        file_info: &ratarmount_core::FileInfo,
        buffering: i32,
    ) -> std::io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        self.inner.open(file_info, buffering)
    }
    fn supports_backing_extents(&self) -> bool {
        self.inner.supports_backing_extents()
    }
    fn backing_extent(
        &self,
        fi: &ratarmount_core::FileInfo,
    ) -> Option<ratarmount_core::BackingExtent> {
        self.inner.backing_extent(fi)
    }
    fn member_seek_is_cheap(&self, file_info: &ratarmount_core::FileInfo) -> bool {
        self.inner.member_seek_is_cheap(file_info)
    }
    fn content_generation(&self) -> u64 {
        self.inner.content_generation()
    }
    fn read(
        &self,
        file_info: &ratarmount_core::FileInfo,
        size: usize,
        offset: u64,
    ) -> std::io::Result<Vec<u8>> {
        self.inner.read(file_info, size, offset)
    }
    fn versions(&self, path: &str) -> u32 {
        self.inner.versions(path)
    }
    fn statfs(&self) -> ratarmount_core::StatFs {
        self.inner.statfs()
    }
    fn is_immutable(&self) -> bool {
        self.allow_immutable && self.inner.is_immutable()
    }
    fn list_xattr(&self, file_info: &ratarmount_core::FileInfo) -> Vec<String> {
        self.inner.list_xattr(file_info)
    }
    fn get_xattr(&self, file_info: &ratarmount_core::FileInfo, key: &str) -> Option<Vec<u8>> {
        self.inner.get_xattr(file_info, key)
    }
    fn exists(&self, path: &str) -> bool {
        self.inner.exists(path)
    }
    fn is_dir(&self, path: &str) -> bool {
        self.inner.is_dir(path)
    }
}

/// Preflight the preparer's supported persisted seek-state profile before it writes.
/// Ordinary single-user mounts retain their single-block bzip2 decode fallback.
pub fn validate_worker_preparation(path: &Path) -> Result<(), String> {
    let input = path.to_string_lossy();
    let local = if ratarmount_remote::remote_url_scheme(&input).as_deref() == Some("file") {
        Some(ratarmount_remote::resolve_to_local(&input).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let path = local.as_ref().map_or(path, |local| local.path());
    if !path.is_file() {
        return Ok(());
    }
    if detect_compression(path).map_err(|e| e.to_string())? == CompressionFormat::Bzip2 {
        if let Err(e) = export_bzip2_blocks(path) {
            if e.to_string().contains("single bzip2 block") {
                return Err("single-block bzip2 cannot be prepared for read-only workers; use a multi-block bzip2 input".into());
            }
        }
    }
    Ok(())
}

/// Open a single path (file archive or directory).
pub fn open_path(
    path: &Path,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    open_path_impl(path, options, recreate, true, &mut false).map(|opened| opened.source)
}

/// The index an open selected, for the base-identity peek. The selected
/// location is always filled; `discovered_from` (the URL a remote index was
/// fetched from) and `sidecar_candidate` (the sidecar path an in-memory open
/// would have used) are filled by the callers that know them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndexUsed {
    pub location: IndexLocation,
    pub discovered_from: Option<String>,
    pub sidecar_candidate: Option<PathBuf>,
}

impl IndexUsed {
    fn none() -> Self {
        Self {
            location: IndexLocation::Memory,
            discovered_from: None,
            sidecar_candidate: None,
        }
    }
}

/// Kind of local backing eligible for [`crate::Session::member_extent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalExtentKind {
    /// Local plain TAR or tensor file (`.safetensors` / `.gguf`) whose regular,
    /// non-sparse, non-generated, non-link `UserData::Tar` rows map directly to
    /// `(ud.offset, fi.size)` in the backing file.
    IndexedFile,
    /// Local uncompressed single file (`SingleFileMountSource` from disk).
    SingleFile,
    /// Local host directory (`FolderMountSource`).
    Folder,
}

/// Provenance from the successful local probe, before compositing.
#[derive(Clone, Debug)]
pub(crate) struct LocalExtentBacking {
    pub(crate) kind: LocalExtentKind,
    pub(crate) path: PathBuf,
}

/// What [`open_path_impl`] opened: the source and, for the base-identity
/// token, what kind of source it is and where it was opened.
pub(crate) struct PathOpened {
    pub source: Arc<dyn MountSource>,
    pub kind: ServedKind,
    /// The path actually opened (the repository path for Git).
    pub location: PathBuf,
    pub index: IndexUsed,
    pub actual_artifact: Option<PathBuf>,
    pub local_extent: Option<LocalExtentKind>,
}

impl PathOpened {
    fn archive(source: Arc<dyn MountSource>, location: &Path, index: IndexUsed) -> Self {
        Self {
            source,
            kind: ServedKind::Archive,
            location: location.to_path_buf(),
            index,
            actual_artifact: None,
            local_extent: None,
        }
    }
}

fn open_path_impl(
    path: &Path,
    options: &OpenOptions,
    recreate: bool,
    allow_split: bool,
    plain_tar: &mut bool,
) -> Result<PathOpened, String> {
    if options.read_only_index
        && (options.index_in_memory
            || options.index_compact_only
            || options.index_file_path.as_deref()
                == Some(Path::new(ratarmount_index::MEMORY_INDEX)))
    {
        return Err("--no-recreate-index requires a prepared on-disk index; top-level memory/compact fallback is forbidden".into());
    }
    if options.read_only_index && !ratarmount_index::looks_like_url_archive(path) {
        ratarmount_compositing::journal_recovery::check_offline_journal(path)
            .map_err(|e| format!("--no-recreate-index forbids archive journal recovery: {e}"))?;
    }
    // Resolve inline refs before the normal filesystem existence check.
    #[cfg(feature = "git")]
    {
        let url = ratarmount_formats_git::parse_git_url(&path.to_string_lossy())
            .map_err(|e| e.to_string())?;
        let inline = if url.is_none() {
            ratarmount_formats_git::split_inline_reference(path)
        } else {
            None
        };
        let git_path = url.as_ref().map_or_else(
            || inline.as_ref().map_or(path, |(p, _)| p.as_path()),
            |(p, _)| p.as_path(),
        );
        let explicit =
            options.git || options.git_ref.is_some() || inline.is_some() || url.is_some();
        if serves_as_git(
            git_path,
            explicit,
            std::env::var_os("RATARMOUNT_FORCE_GIT").is_some(),
        ) {
            if !looks_like_git(git_path) {
                return Err(format!("{} is not a git repository", git_path.display()));
            }
            if (inline.is_some() || url.as_ref().is_some_and(|(_, r)| r.is_some()))
                && options.git_ref.is_some()
            {
                return Err("use either repo@REV or --git-ref, not both".into());
            }
            let reference = options
                .git_ref
                .as_deref()
                .or_else(|| inline.as_ref().map(|(_, r)| r.as_str()))
                .or_else(|| url.as_ref().map(|(_, r)| r.as_deref().unwrap_or("HEAD")));
            let mut git = GitMountSource::open(git_path, reference).map_err(|e| e.to_string())?;
            if let Some(prefix) = &options.git_prefix {
                git = git.with_prefix(prefix).map_err(|e| e.to_string())?;
            }
            if options.git_synthetic_head {
                let cache = ratarmount_index::platform_cache_root();
                if !cache.is_absolute() {
                    return Err("synthetic Git requires an absolute platform cache root; set XDG_CACHE_HOME or HOME (LOCALAPPDATA on Windows)".into());
                }
                let cache = cache.join("git-synthetic-v1");
                git = git.with_synthetic_head(&cache).map_err(|e| e.to_string())?;
            }
            // The tree after any subtree selection: what is actually served.
            let tree = git.tree_id();
            return Ok(PathOpened {
                source: Arc::new(git),
                kind: ServedKind::Git { tree },
                location: git_path.to_path_buf(),
                index: IndexUsed::none(),
                actual_artifact: None,
                local_extent: None,
            });
        }
    }
    if !options.read_only_index
        && options.recover_journals
        && !ratarmount_index::looks_like_url_archive(path)
    {
        ratarmount_compositing::recover_journal_at(
            path,
            None,
            ratarmount_compositing::Owner::Inode,
        )
        .map_err(|e| e.to_string())?;
    }
    if options.git_synthetic_head || options.git_prefix.is_some() {
        return Err("--git-synthetic-head and --git-prefix require Git mode (--git, --git-ref, repo@REV, a bare repo, or RATARMOUNT_FORCE_GIT)".into());
    }
    #[cfg(not(feature = "git"))]
    if options.git || options.git_ref.is_some() {
        return Err("Git support is not enabled in this build".into());
    }
    if path.is_dir() {
        return FolderMountSource::new(path)
            .map(|f| PathOpened {
                source: Arc::new(f) as Arc<dyn MountSource>,
                kind: ServedKind::Folder,
                location: path.to_path_buf(),
                index: IndexUsed::none(),
                actual_artifact: None,
                local_extent: Some(LocalExtentKind::Folder),
            })
            .map_err(|e| e.to_string());
    }
    if !path.exists() {
        return Err(format!("not found: {}", path.display()));
    }

    // Multi-volume split files (Python check_for_split_file_in_folder + JoinedFile).
    if allow_split {
        if let Some(split) = check_for_split_file_in_folder(path) {
            return open_split_set(&split.paths, options, recreate)
                .map(|source| PathOpened::archive(source, path, IndexUsed::none()));
        }
    }

    let compression = detect_compression(path).map_err(|e| e.to_string())?;
    // Ordinary callers retain historical candidate resolution. Strict callers
    // resolve lazily only after a matched backend requires a shared artifact.
    let mut index_loc = if options.read_only_index {
        IndexLocation::Memory
    } else {
        resolved_index(path, options, recreate)
    };
    let candidate = if options.read_only_index {
        None
    } else {
        sidecar_candidate(path, options, &index_loc)
    };
    let initial_index_path = index_loc.as_path().map(Path::to_path_buf);
    let mut used_index = false;
    let mut resolve_index = || -> Result<Option<PathBuf>, String> {
        if options.read_only_index && !used_index {
            index_loc = ratarmount_index::resolve_prepared_index_location(
                path,
                options
                    .index_file_path
                    .as_deref()
                    .map(|p| {
                        p.to_str()
                            .ok_or_else(|| "index path is not UTF-8".to_string())
                    })
                    .transpose()?,
                &options.index_folders,
            )
            .map_err(|e| e.to_string())?;
        }
        used_index = true;
        Ok(index_loc.as_path().map(Path::to_path_buf))
    };
    let persisted_seek_state = matches!(
        compression,
        CompressionFormat::Gzip | CompressionFormat::Zstd | CompressionFormat::Bzip2
    );
    let selected_compressed_index = if persisted_seek_state {
        resolve_index()?
    } else {
        initial_index_path.clone()
    };
    let index_path = selected_compressed_index.as_deref();
    let mut adjusted = options.clone();
    if compression != CompressionFormat::None || !options.read_only_index {
        if let Some(ip) = index_path.or({
            if !options.read_only_index {
                initial_index_path.as_deref()
            } else {
                None
            }
        }) {
            adjusted.index_file_path = Some(ip.to_path_buf());
            adjusted.index_in_memory = false;
        } else if !options.read_only_index {
            adjusted.index_file_path = None;
            adjusted.index_in_memory = true;
        }
    }
    let options = &adjusted;
    let mut body_artifact = None;
    let mut local_extent = None;
    let source_result = (|| -> Result<Arc<dyn MountSource>, String> {
        Ok(match compression {
            // Outer compression still wins (detect_compression first). Format
            // backends are reordered via options.use_backends only for plain files.
            CompressionFormat::None => open_uncompressed_path(
                path,
                &mut resolve_index,
                options,
                recreate,
                plain_tar,
                &mut local_extent,
            )?,
            CompressionFormat::Gzip => open_gzip(path, index_path, options, recreate)?,
            CompressionFormat::Bzip2 => open_bzip2(path, index_path, options, recreate)?,
            CompressionFormat::Xz => {
                let threads = options.threads_for("xz");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "xz",
                    &mut body_artifact,
                    || open_seekable_xz_with_threads(path, threads),
                )?
            }
            CompressionFormat::Zstd => open_zstd(path, index_path, options, recreate)?,
            CompressionFormat::Lz4 => {
                let threads = options.threads_for("lz4");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "lz4",
                    &mut body_artifact,
                    || open_seekable_lz4_with_threads(path, threads),
                )?
            }
            CompressionFormat::Lzip => {
                let threads = options.threads_for("lzip");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "lzip",
                    &mut body_artifact,
                    || open_seekable_lzip_with_threads(path, threads),
                )?
            }
            CompressionFormat::Lzo => {
                let threads = options.threads_for("lzo");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "lzo",
                    &mut body_artifact,
                    || open_seekable_lzo_with_threads(path, threads),
                )?
            }
            CompressionFormat::CompressZ => {
                let threads = options.threads_for("Z");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "compress-z",
                    &mut body_artifact,
                    || open_seekable_compress_z_with_threads(path, threads),
                )?
            }
            CompressionFormat::Lzma => {
                let threads = options.threads_for("lzma");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "lzma",
                    &mut body_artifact,
                    || open_seekable_lzma_with_threads(path, threads),
                )?
            }
            CompressionFormat::Zlib => {
                let threads = options.threads_for("zlib");
                open_seekable_codec(
                    path,
                    index_path,
                    options,
                    recreate,
                    "zlib",
                    &mut body_artifact,
                    || open_seekable_zlib_with_threads(path, threads),
                )?
            }
            CompressionFormat::Lrzip => open_lrzip(path, &mut resolve_index, options, recreate)?,
        })
    })();
    let source = source_result.map_err(|error| {
        if options.read_only_index {
            let selected = index_loc.as_path().or(options.index_file_path.as_deref()).unwrap_or(path);
            format!("prepared index {} is unavailable or invalid: {error}; --no-recreate-index forbids creating or rebuilding it; stop workers and prepare the base/index before retrying", selected.display())
        } else { error }
    })?;

    if let Some(artifact) = body_artifact {
        index_loc = IndexLocation::Path(artifact);
        used_index = true;
    }
    // Artifact bookkeeping is based on selected backend use, never on a
    // candidate that an unindexed source ignored. Discarded small indexes are
    // deliberately not handed to the preparer finalizer.
    let index_path = index_loc.as_path();
    if used_index {
        maybe_discard_index_below_minimum(index_path, options);
    }
    let actual_artifact = if used_index {
        index_path.filter(|p| p.is_file()).map(Path::to_path_buf)
    } else {
        None
    };
    let mut opened = PathOpened::archive(
        source,
        path,
        IndexUsed {
            sidecar_candidate: candidate,
            location: index_loc,
            discovered_from: None,
        },
    );
    opened.actual_artifact = actual_artifact;
    opened.local_extent = local_extent;
    Ok(opened)
}

/// The sidecar an in-memory open would have used, for a read-only peek at a
/// cached digest. A pure path computation: no index is created, written,
/// fetched or materialized. `None` when the open selected an on-disk index
/// itself (that path is the answer) or no existing sidecar is named.
fn sidecar_candidate(
    path: &Path,
    options: &OpenOptions,
    selected: &IndexLocation,
) -> Option<PathBuf> {
    if !selected.is_memory() {
        return None;
    }
    if let Some(explicit) = options.index_file_path.as_ref() {
        let text = explicit.to_string_lossy();
        if text == ratarmount_index::MEMORY_INDEX || ratarmount_index::is_index_url(&text) {
            return None;
        }
        return ratarmount_index::path_is_usable_existing_index(explicit).then(|| explicit.clone());
    }
    let folders = if options.index_folders.is_empty() {
        ratarmount_index::default_index_folders()
    } else {
        options.index_folders.clone()
    };
    ratarmount_index::possible_index_paths(path, &folders)
        .into_iter()
        .find(|candidate| ratarmount_index::path_is_usable_existing_index(candidate))
}

/// Open lrzip: prefer external `lrzip`/`lrunzip` materialize (then format probe);
/// if the CLI is missing / fails, fall back to libarchive (Python pure-RA path).
fn open_lrzip(
    path: &Path,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    match materialize(path, CompressionFormat::Lrzip) {
        Ok((tmp, size)) => {
            eprintln!(
                "lrzip materialize: {} ({} uncompressed bytes)",
                path.display(),
                size
            );
            let data_path = tmp.path().to_path_buf();
            let mut materialised = Some(tmp);
            if looks_like_tar(&data_path).unwrap_or(false) {
                let selected_index = resolve_index()?;
                let index_path = selected_index.as_deref();
                return Ok(Arc::new(open_tar(
                    path,
                    &data_path,
                    index_path,
                    options,
                    recreate,
                    &mut materialised,
                )?));
            }
            #[cfg(feature = "ext4")]
            if looks_like_ext4(&data_path) {
                let keep = materialised
                    .take()
                    .ok_or_else(|| "materialized lrzip missing".to_string())?
                    .into_temp_path()
                    .keep()
                    .map_err(|e| e.error.to_string())?;
                return Ok(Arc::new(
                    Ext4MountSource::open(&keep).map_err(|e| e.to_string())?,
                ));
            }
            if let Some(src) = try_stencil_archives_on_path(
                &data_path,
                resolve_index,
                options,
                recreate,
                &mut materialised,
            )? {
                return Ok(src);
            }
            #[cfg(feature = "libarchive")]
            if looks_like_libarchive(&data_path) {
                let selected_index = resolve_index()?;
                let index_path = selected_index.as_deref();
                let keep = materialised
                    .take()
                    .ok_or_else(|| "materialized lrzip missing".to_string())?
                    .into_temp_path()
                    .keep()
                    .map_err(|e| e.error.to_string())?;
                return Ok(Arc::new(
                    LibarchiveMountSource::open(&keep, index_path, options, VERSION, recreate)
                        .map_err(|e| e.to_string())?,
                ));
            }
            let stripped = strip_compression_suffix(
                path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
            );
            Ok(Arc::new(
                SingleFileMountSource::new(stripped, data_path, size, materialised.take())
                    .map_err(|e| e.to_string())?,
            ))
        }
        Err(cli_err) => {
            // Python keeps lrzip on libarchive only; filter_all includes lrzip when built-in.
            #[cfg(feature = "libarchive")]
            let result = {
                let selected_index = resolve_index()?;
                try_open_lrzip_via_libarchive(
                    path,
                    selected_index.as_deref(),
                    options,
                    VERSION,
                    recreate,
                )
            };
            #[cfg(feature = "libarchive")]
            match result {
                Ok(src) => {
                    eprintln!(
                        "lrzip via libarchive (CLI unavailable): {}",
                        path.display()
                    );
                    Ok(Arc::new(src))
                }
                Err(la_err) => Err(format!(
                    "lrzip open failed for {}: CLI materialize: {cli_err}; libarchive: {la_err}. \
                     Install `lrzip`/`lrunzip` on PATH, or use a libarchive built with the lrzip filter \
                     (runtime may still need the external lrzip program).",
                    path.display()
                )),
            }
            #[cfg(not(feature = "libarchive"))]
            Err(format!(
                "lrzip open failed for {}: CLI materialize: {cli_err}. Install `lrzip`/`lrunzip` on PATH.",
                path.display()
            ))
        }
    }
}

/// Session `Recreate::Never` / CLI `--no-recreate-index` must not replace a sidecar.
fn refuse_index_rebuild(options: &OpenOptions) -> bool {
    options.read_only_index
}

fn open_tar(
    archive_path: &Path,
    data_path: &Path,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
    materialised: &mut Option<tempfile::NamedTempFile>,
) -> Result<SqliteIndexedTar, String> {
    if let Some(ip) = index_path {
        if !recreate && !options.index_in_memory && ip.exists() {
            let meta_ok = std::fs::metadata(ip).map(|m| m.len() > 0).unwrap_or(false);
            if meta_ok {
                match SqliteIndexedTar::open_with_existing_index(
                    archive_path,
                    data_path,
                    ip,
                    options.clone(),
                    materialised,
                ) {
                    Ok(s) => return Ok(s),
                    Err(e) => {
                        if refuse_index_rebuild(options) {
                            return Err(format!("corrupt or mismatched index: {e}"));
                        }
                        eprintln!("info: could not load index ({e}); rebuilding");
                    }
                }
            }
        }
    }
    if refuse_index_rebuild(options) {
        return Err("corrupt or mismatched index: no usable sidecar".into());
    }
    SqliteIndexedTar::create_index(
        archive_path,
        data_path,
        index_path,
        options,
        VERSION,
        materialised,
    )
    .map_err(|e| e.to_string())
}

fn prepared_seek_error(
    index_path: Option<&Path>,
    codec: &str,
    reason: impl std::fmt::Display,
) -> String {
    format!("prepared {codec} index {} is unavailable or invalid: {reason}; --no-recreate-index forbids rebuilding seek state; stop workers and prepare the base/index before retrying", index_path.map_or_else(|| "<missing>".into(), |p| p.display().to_string()))
}

fn load_seek_state<T>(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
    options: &OpenOptions,
    codec: &str,
    load: impl FnOnce(&SqliteIndex) -> Result<T, String>,
) -> Result<Option<T>, String> {
    let result = (|| {
        if recreate {
            return Err("recreation requested".to_string());
        }
        let ip = index_path.ok_or_else(|| "no selected sidecar".to_string())?;
        let idx = SqliteIndex::open_lookup_for_open(ip, options).map_err(|e| e.to_string())?;
        if let Some(ap) = archive_path {
            if options.read_only_index {
                idx.check_prepared_tarstats(ap).map_err(|e| e.to_string())?;
            } else {
                idx.check_tarstats_matches_archive(ap)
                    .map_err(|e| e.to_string())?;
            }
        } else if options.read_only_index {
            return Err("missing base identity".into());
        }
        load(&idx)
    })();
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if options.read_only_index => Err(prepared_seek_error(index_path, codec, e)),
        Err(_) => Ok(None),
    }
}

fn require_g3_state(
    blob: &[u8],
    index_path: Option<&Path>,
    options: &OpenOptions,
) -> Result<(), String> {
    if !options.read_only_index {
        return Ok(());
    }
    let parsed = ratarmount_compress::try_import_gzip_seek_blob(blob)
        .map_err(|e| prepared_seek_error(index_path, "gzip RGZI", e))?;
    if parsed.format != ratarmount_compress::GzipSeekBlobFormat::Rgzi {
        return Err(prepared_seek_error(index_path, "gzip", "GZIDX cannot be consumed by strict G3 without internal repair; prepare native RGZI with G3"));
    }
    if !ratarmount_compress::gzip_seek_points_usable(&parsed.points) {
        return Err(prepared_seek_error(
            index_path,
            "gzip RGZI",
            "requires nonempty ordered points and an initial checkpoint at uncompressed offset 0",
        ));
    }
    Ok(())
}

/// Read the first gzip seek-index blob from an on-disk SQLite index, if present.
///
/// Used to hydrate Tier C RGZI checkpoints before a full spacing-based rebuild.
/// Returns `None` when recreate is set, the path is missing, the table is empty,
/// or stored `tarstats` does not match `archive_path` (stale index after in-place replace).
fn load_gzip_index_blob(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
    options: &OpenOptions,
) -> Result<Option<Vec<u8>>, String> {
    load_seek_state(index_path, archive_path, recreate, options, "gzip", |idx| {
        idx.get_gzip_index_blobs()
            .map_err(|e| e.to_string())?
            .into_iter()
            .next()
            .filter(|b| !b.is_empty())
            .ok_or_else(|| "missing or empty gzip seek-index blob".into())
    })
}

#[cfg(test)]
fn try_load_gzip_index_blob(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
) -> Option<Vec<u8>> {
    load_gzip_index_blob(index_path, archive_path, recreate, &OpenOptions::default())
        .ok()
        .flatten()
}

/// Short format label for gzip seek-index side-table blobs (import / fail logs).
///
/// Distinguishes native Tier C **`RGZI`** from Python `indexed_gzip` **`GZIDX`**
/// via magic prefix so logs do not claim RGZI when the blob is GZIDX (or vice versa).
fn gzip_seek_index_format_label(blob: &[u8]) -> &'static str {
    if blob.starts_with(GZIP_SEEK_INDEX_MAGIC) {
        "RGZI"
    } else if blob.starts_with(INDEXED_GZIP_INDEX_MAGIC) {
        "GZIDX"
    } else {
        "seek-index"
    }
}

/// Persist a Tier C RGZI seek-index blob into the SQLite side table when writable.
///
/// No-op for `:memory:` / missing path / read-only / `write_index = false`.
/// Creates the index file when the path is set but does not yet exist (plain `.gz`
/// has no TAR `files` build — same shell path as zstdblocks / bzip2blocks).
/// Also refreshes `tarstats` from the archive path so warm reimport can fingerprint.
fn persist_gzip_index_blob(
    gzip: &SharedSeekableGzip,
    index_path: Option<&Path>,
    options: &OpenOptions,
) {
    if !options.write_index || options.read_only_index || options.index_in_memory {
        return;
    }
    let Some(ip) = index_path else {
        return;
    };
    let blob = gzip.export_seek_index_blob();
    match open_or_create_writable_index(ip) {
        Ok(mut idx) => {
            if let Err(e) = idx.begin_write() {
                eprintln!("info: could not begin transaction for gzip blob: {e}");
                return;
            }
            if let Err(e) = idx.ensure_compression_tables() {
                eprintln!("info: could not ensure compression tables for gzip blob: {e}");
                return;
            }
            match idx.set_gzip_index_blob(&blob) {
                Ok(()) => eprintln!(
                    "gzip RGZI: stored {}-byte seek index in {}",
                    blob.len(),
                    ip.display()
                ),
                Err(e) => eprintln!("info: could not store gzip seek index blob: {e}"),
            }
            if let Err(e) = idx.store_tarstats_for_path(gzip.path()) {
                eprintln!("info: could not store tarstats for gzip index: {e}");
            }
            if let Err(e) = idx.commit_write() {
                eprintln!("info: could not commit gzip seek index transaction: {e}");
                return;
            }
            if let Err(e) = idx.publish_tmp() {
                eprintln!("info: could not publish gzip index {}: {e}", ip.display());
            }
        }
        Err(e) => eprintln!("info: could not open index to store gzip seek blob: {e}"),
    }
}

/// Open seekable gzip from a path, preferring an imported RGZI/GZIDX blob when available.
fn open_shared_seekable_gzip_path(
    path: &Path,
    spacing: u64,
    threads: u32,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<Arc<SharedSeekableGzip>, String> {
    if let Some(blob) = load_gzip_index_blob(index_path, Some(path), recreate, policy)? {
        require_g3_state(&blob, index_path, policy)?;
        let fmt = gzip_seek_index_format_label(&blob);
        match SharedSeekableGzip::open_with_imported_index(path, spacing, threads, &blob) {
            Ok(g) => {
                eprintln!(
                    "seekable gzip (imported {fmt}): {} ({} uncompressed bytes, {} checkpoints, -P gzip:{})",
                    path.display(),
                    g.size(),
                    g.checkpoint_count(),
                    threads
                );
                return Ok(g);
            }
            Err(e) => {
                if policy.read_only_index {
                    return Err(prepared_seek_error(index_path, "gzip import", e));
                }
                eprintln!("info: gzip {fmt} import failed ({e}); rebuilding seek checkpoints");
            }
        }
    }
    let gzip =
        SharedSeekableGzip::open_with_threads(path, spacing, threads).map_err(|e| e.to_string())?;
    eprintln!(
        "seekable gzip: {} ({} uncompressed bytes, {} checkpoints, -P gzip:{})",
        path.display(),
        gzip.size(),
        gzip.checkpoint_count(),
        threads
    );
    Ok(gzip)
}

/// Try opening seekable gzip from a Range reader using an on-disk RGZI/GZIDX blob.
///
/// Returns `None` when no blob is available or import fails (caller rebuilds with a
/// **fresh** reader — the passed reader is consumed on both success and failure).
fn try_open_gzip_imported_from_reader<R>(
    reader: R,
    label: &Path,
    spacing: u64,
    threads: u32,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<Option<Arc<SharedSeekableGzip>>, String>
where
    R: std::io::Read + std::io::Seek + Send + 'static,
{
    // Label may be virtual (HTTP); fingerprint only when it resolves to a real path.
    let Some(blob) = load_gzip_index_blob(index_path, Some(label), recreate, policy)? else {
        return Ok(None);
    };
    require_g3_state(&blob, index_path, policy)?;
    let fmt = gzip_seek_index_format_label(&blob);
    match SharedSeekableGzip::open_with_imported_index_from_reader(
        reader, spacing, threads, label, &blob,
    ) {
        Ok(g) => {
            eprintln!(
                "seekable gzip (imported {fmt}): {} ({} uncompressed bytes, {} checkpoints, -P gzip:{})",
                label.display(),
                g.size(),
                g.checkpoint_count(),
                threads
            );
            Ok(Some(g))
        }
        Err(e) => {
            if policy.read_only_index {
                return Err(prepared_seek_error(index_path, "gzip import", e));
            }
            eprintln!("info: gzip {fmt} import failed ({e}); rebuilding seek checkpoints");
            Ok(None)
        }
    }
}

/// Build seekable gzip from a Range reader, rebuilding checkpoints from scratch.
fn open_gzip_rebuilt_from_reader<R>(
    reader: R,
    label: &Path,
    spacing: u64,
    threads: u32,
) -> Result<Arc<SharedSeekableGzip>, String>
where
    R: std::io::Read + std::io::Seek + Send + 'static,
{
    let gzip = SharedSeekableGzip::open_with_threads_from_reader(reader, spacing, threads, label)
        .map_err(|e| e.to_string())?;
    eprintln!(
        "seekable gzip: {} ({} uncompressed bytes, {} checkpoints, -P gzip:{})",
        label.display(),
        gzip.size(),
        gzip.checkpoint_count(),
        threads
    );
    Ok(gzip)
}

/// Resolve rapidgzip worker budget (`-P rapidgzip-gzip:N` wins over `-P gzip:N`).
///
/// Do not `.max()` the two: unlisted backends fall back to
/// [`ParallelizationSpec`](ratarmount_core::ParallelizationSpec) defaults (often CPU
/// count), which would ignore a lower `-P gzip:N`.
#[cfg(feature = "gzip-rapidgzip")]
fn rapidgzip_threads(options: &OpenOptions) -> u32 {
    if options
        .parallelization
        .by_backend
        .contains_key("rapidgzip-gzip")
    {
        options.threads_for("rapidgzip-gzip")
    } else {
        options.threads_for("gzip")
    }
}

/// Open path-backed rapidgzip, optionally hydrating a SQLite GZIDX blob first.
///
/// Keeps a typed [`ratarmount_compress::SharedRapidgzip`] so GZIDX export can run after
/// TAR/body open without downcasting `Arc<dyn SeekableBody>`.
///
/// Tries [`SharedRapidgzip::open_with_imported_index`] when a side-table blob loads;
/// invalid / foreign (e.g. RGZI-only) blobs fall through to a cold
/// [`SharedRapidgzip::open_with_threads`] rebuild (never panics).
#[cfg(feature = "gzip-rapidgzip")]
fn open_shared_rapidgzip_path(
    path: &Path,
    spacing: u64,
    threads: u32,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<Arc<ratarmount_compress::SharedRapidgzip>, String> {
    if let Some(blob) = load_gzip_index_blob(index_path, Some(path), recreate, policy)? {
        let fmt = gzip_seek_index_format_label(&blob);
        match ratarmount_compress::SharedRapidgzip::open_with_imported_index(
            path, spacing, threads, &blob,
        ) {
            Ok(shared) => {
                eprintln!(
                    "seekable gzip-rapidgzip (imported {fmt}): {} ({} uncompressed bytes, {} checkpoints, -P rapidgzip-gzip:{})",
                    path.display(),
                    shared.size(),
                    shared.checkpoint_count(),
                    threads
                );
                return Ok(shared);
            }
            Err(e) => {
                if policy.read_only_index {
                    return Err(prepared_seek_error(index_path, "gzip import", e));
                }
                eprintln!("info: rapidgzip {fmt} import failed ({e}); rebuilding seek index");
            }
        }
    }
    let shared = ratarmount_compress::SharedRapidgzip::open_with_threads(path, spacing, threads)
        .map_err(|e| e.to_string())?;
    eprintln!(
        "seekable gzip-rapidgzip: {} ({} uncompressed bytes, {} checkpoints, -P rapidgzip-gzip:{})",
        path.display(),
        shared.size(),
        shared.checkpoint_count(),
        threads
    );
    Ok(shared)
}

/// Persist rapidgzip GZIDX into the SQLite side table when writable.
///
/// Mirrors [`persist_gzip_index_blob`] control flow (`write_index`, not RO / `:memory:`).
/// Creates the index file when the path is set but does not yet exist (plain `.gz`
/// has no TAR `files` build — same shell path as G3 RGZI / zstdblocks).
/// Stores Python `indexed_gzip` (`GZIDX`) bytes via
/// [`SharedRapidgzip::export_gzidx_blob`](ratarmount_compress::SharedRapidgzip::export_gzidx_blob).
#[cfg(feature = "gzip-rapidgzip")]
fn persist_rapidgzip_index_blob(
    shared: &ratarmount_compress::SharedRapidgzip,
    index_path: Option<&Path>,
    options: &OpenOptions,
) {
    if !options.write_index || options.read_only_index || options.index_in_memory {
        return;
    }
    let Some(ip) = index_path else {
        return;
    };
    let blob = match shared.export_gzidx_blob() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("info: rapidgzip GZIDX export failed: {e}");
            return;
        }
    };
    match open_or_create_writable_index(ip) {
        Ok(mut idx) => {
            if let Err(e) = idx.begin_write() {
                eprintln!("info: could not begin transaction for rapidgzip blob: {e}");
                return;
            }
            if let Err(e) = idx.ensure_compression_tables() {
                eprintln!("info: could not ensure compression tables for gzip blob: {e}");
                return;
            }
            match idx.set_gzip_index_blob(&blob) {
                Ok(()) => eprintln!(
                    "gzip GZIDX (rapidgzip): stored {}-byte seek index in {}",
                    blob.len(),
                    ip.display()
                ),
                Err(e) => eprintln!("info: could not store rapidgzip GZIDX blob: {e}"),
            }
            if let Err(e) = idx.store_tarstats_for_path(shared.path()) {
                eprintln!("info: could not store tarstats for rapidgzip index: {e}");
            }
            if let Err(e) = idx.commit_write() {
                eprintln!("info: could not commit rapidgzip GZIDX transaction: {e}");
                return;
            }
            if let Err(e) = idx.publish_tmp() {
                eprintln!(
                    "info: could not publish rapidgzip index {}: {e}",
                    ip.display()
                );
            }
        }
        Err(e) => eprintln!("info: could not open index to store rapidgzip GZIDX: {e}"),
    }
}

/// Open gzip: always seekable (RGZI/GZIDX import when present); TAR / formats / single-file over body.
///
/// Plain single-file `.gz` uses [`SingleFileMountSource::from_seekable_body`] — **no materialize**.
/// Path-only residual backends (EXT4 superblock, SquashFS, libarchive-only) may still materialize.
///
/// With feature `gzip-rapidgzip` and `RATARMOUNT_GZIP_BACKEND=rapidgzip` (or
/// `--use-backend rapidgzip`), path / nested / Range opens prefer the parallel
/// IndexedReader backend (typed [`SharedRapidgzip`](ratarmount_compress::SharedRapidgzip)
/// for GZIDX import/export) and fall back to G3 on path open failure, nested
/// prefer failure after rewind when the stream is recoverable, and Range reopen
/// when a fresh handle remains. Residual: nested recover/rewind failure has no
/// second handle (unlike path reopen / Range).
fn open_gzip(
    path: &Path,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    let spacing = if options.gzip_seek_point_spacing == 0 {
        ratarmount_compress::DEFAULT_GZIP_SEEK_SPACING
    } else {
        options.gzip_seek_point_spacing
    };
    let threads = options.threads_for("gzip");

    #[cfg(feature = "gzip-rapidgzip")]
    if ratarmount_compress::prefer_rapidgzip_gzip_backend(&options.use_backends) {
        let rg_threads = rapidgzip_threads(options);
        match open_shared_rapidgzip_path(path, spacing, rg_threads, index_path, recreate, options) {
            Ok(shared) => {
                // Keep typed Arc for GZIDX export after body/TAR open (create_index_body
                // already accepts Arc<dyn SeekableBody>).
                let body: Arc<dyn SeekableBody> = shared.clone();
                let src = open_from_seekable_body(
                    path,
                    body,
                    index_path,
                    options,
                    recreate,
                    "gzip-rapidgzip",
                )?;
                persist_rapidgzip_index_blob(shared.as_ref(), index_path, options);
                return Ok(src);
            }
            Err(e) => {
                if options.read_only_index {
                    return Err(e);
                }
                eprintln!(
                    "info: rapidgzip gzip open failed ({e}); falling back to G3 seekable gzip"
                );
            }
        }
    }

    let gzip =
        open_shared_seekable_gzip_path(path, spacing, threads, index_path, recreate, options)?;

    let is_tar =
        name_suggests_compressed_tar(path) || body_looks_like_tar_gzip(&gzip).unwrap_or(false);
    if is_tar {
        let tar = open_tar_gzip(path, Arc::clone(&gzip), index_path, options, recreate)?;
        persist_gzip_index_blob(&gzip, index_path, options);
        return Ok(Arc::new(tar));
    }

    // Plain `.gz` / non-TAR body: still persist RGZI so warm remount imports
    // checkpoints (index shell created if missing — no TAR files table required).
    let body: Arc<dyn SeekableBody> = gzip.clone();
    let src = open_from_seekable_body(path, body, index_path, options, recreate, "gzip")?;
    persist_gzip_index_blob(&gzip, index_path, options);
    Ok(src)
}

/// After compression materialize: prefer pure stencil ISO/WARC/XAR/CAB before libarchive.
#[cfg_attr(
    not(any(
        feature = "iso9660",
        feature = "warc",
        feature = "xar",
        feature = "cab"
    )),
    allow(unused_variables)
)]
fn try_stencil_archives_on_path(
    data_path: &Path,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
    materialised: &mut Option<tempfile::NamedTempFile>,
) -> Result<Option<Arc<dyn MountSource>>, String> {
    #[cfg_attr(
        not(any(
            feature = "iso9660",
            feature = "warc",
            feature = "xar",
            feature = "cab"
        )),
        allow(unused_variables)
    )]
    let keep_path =
        |materialised: &mut Option<tempfile::NamedTempFile>| -> Result<PathBuf, String> {
            if let Some(tmp) = materialised.take() {
                tmp.into_temp_path().keep().map_err(|e| e.error.to_string())
            } else {
                Ok(data_path.to_path_buf())
            }
        };

    #[cfg(feature = "iso9660")]
    if looks_like_iso(data_path) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let keep = keep_path(materialised)?;
        return Ok(Some(Arc::new(
            Iso9660MountSource::open(&keep, index_path, options, VERSION, recreate)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "warc")]
    if looks_like_warc(data_path) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let keep = keep_path(materialised)?;
        return Ok(Some(Arc::new(
            WarcMountSource::open(&keep, index_path, options, VERSION, recreate)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "xar")]
    if looks_like_xar(data_path) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let keep = keep_path(materialised)?;
        return Ok(Some(Arc::new(
            XarMountSource::open(&keep, index_path, options, VERSION, recreate)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "cab")]
    if looks_like_cab(data_path) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let keep = keep_path(materialised)?;
        match CabMountSource::open(&keep, index_path, options, VERSION, recreate) {
            Ok(s) => return Ok(Some(Arc::new(s))),
            #[cfg(feature = "libarchive")]
            Err(CabError::UnsupportedCompression(_)) => {
                return Ok(Some(Arc::new(
                    LibarchiveMountSource::open(&keep, index_path, options, VERSION, recreate)
                        .map_err(|e| e.to_string())?,
                )));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(None)
}

fn open_tar_gzip(
    archive_path: &Path,
    gzip: Arc<SharedSeekableGzip>,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<SqliteIndexedTar, String> {
    if let Some(ip) = index_path {
        if !recreate && !options.index_in_memory && ip.exists() {
            let meta_ok = std::fs::metadata(ip).map(|m| m.len() > 0).unwrap_or(false);
            if meta_ok {
                match SqliteIndexedTar::open_with_existing_index_gzip(
                    archive_path,
                    Arc::clone(&gzip),
                    ip,
                    options.clone(),
                ) {
                    Ok(s) => return Ok(s),
                    Err(e) => {
                        if refuse_index_rebuild(options) {
                            return Err(format!("corrupt or mismatched index: {e}"));
                        }
                        eprintln!("info: could not load index ({e}); rebuilding");
                    }
                }
            }
        }
    }
    if refuse_index_rebuild(options) {
        return Err("corrupt or mismatched index: no usable sidecar".into());
    }
    SqliteIndexedTar::create_index_gzip(archive_path, gzip, index_path, options, VERSION)
        .map_err(|e| e.to_string())
}

/// Open bzip2/xz/zstd via SeekableBody (RAM/temp decode; multi-frame zstd when applicable).
fn open_seekable_codec(
    path: &Path,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
    label: &str,
    actual_artifact: &mut Option<PathBuf>,
    open_body: impl FnOnce() -> Result<Arc<dyn SeekableBody>, ratarmount_compress::CompressError>,
) -> Result<Arc<dyn MountSource>, String> {
    let body = open_body().map_err(|e| e.to_string())?;
    open_from_seekable_body_with_artifact(
        path,
        body,
        index_path,
        options,
        recreate,
        label,
        actual_artifact,
    )
}

/// Convert SQLite `zstdblocks` `(i64, i64)` pairs to `(u64, u64)`.
///
/// Returns `None` when any offset is negative (corrupt side table → rebuild).
fn zstd_blocks_i64_to_u64(blocks: &[(i64, i64)]) -> Option<Vec<(u64, u64)>> {
    let mut out = Vec::with_capacity(blocks.len());
    for &(c, d) in blocks {
        if c < 0 || d < 0 {
            return None;
        }
        out.push((c as u64, d as u64));
    }
    Some(out)
}

/// Convert exported `(u64, u64)` pairs for SQLite storage.
///
/// Returns `None` when any offset exceeds `i64::MAX` (should not happen for real archives).
fn zstd_blocks_u64_to_i64(blocks: &[(u64, u64)]) -> Option<Vec<(i64, i64)>> {
    let mut out = Vec::with_capacity(blocks.len());
    for &(c, d) in blocks {
        if c > i64::MAX as u64 || d > i64::MAX as u64 {
            return None;
        }
        out.push((c as i64, d as i64));
    }
    Some(out)
}

/// Read Python-compatible `zstdblocks` from an on-disk SQLite index, if present.
///
/// Returns `None` when recreate is set, the path is missing, the table is empty,
/// offsets cannot be converted to `u64`, or `tarstats` mismatches `archive_path`.
fn load_zstd_blocks(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
    options: &OpenOptions,
) -> Result<Option<Vec<(u64, u64)>>, String> {
    load_seek_state(
        index_path,
        archive_path,
        recreate,
        options,
        "zstdblocks",
        |idx| {
            let raw = idx.get_zstd_blocks().map_err(|e| e.to_string())?;
            if raw.is_empty() {
                return Err("missing or empty zstdblocks map".into());
            }
            zstd_blocks_i64_to_u64(&raw).ok_or_else(|| "invalid zstdblocks offsets".into())
        },
    )
}

#[cfg(test)]
fn try_load_zstd_blocks(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
) -> Option<Vec<(u64, u64)>> {
    load_zstd_blocks(index_path, archive_path, recreate, &OpenOptions::default())
        .ok()
        .flatten()
}

/// Open or create a writable on-disk index for compression side-table writes.
///
/// Creates a fresh schema when the path is missing so plain compress opens
/// (no TAR `files` table build) can still persist `zstdblocks` / `bzip2blocks`.
fn open_or_create_writable_index(ip: &Path) -> Result<SqliteIndex, String> {
    if ip.exists() {
        SqliteIndex::open_writable(ip).map_err(|e| e.to_string())
    } else {
        SqliteIndex::create_writable(Some(ip)).map_err(|e| e.to_string())
    }
}

/// Persist exported `zstdblocks` into the SQLite side table when writable.
///
/// No-op for `:memory:` / missing path / read-only / `write_index = false` / empty map.
/// Creates the index file when the path is set but does not yet exist (plain compress).
/// When `archive_path` is set, also stores `tarstats` for warm-open fingerprinting.
fn store_zstd_blocks_in_index(
    blocks: &[(u64, u64)],
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    options: &OpenOptions,
) {
    if blocks.is_empty() {
        return;
    }
    if !options.write_index || options.read_only_index || options.index_in_memory {
        return;
    }
    let Some(ip) = index_path else {
        return;
    };
    let Some(i64_blocks) = zstd_blocks_u64_to_i64(blocks) else {
        eprintln!("info: zstdblocks offsets exceed i64 range; skipping side-table write");
        return;
    };
    match open_or_create_writable_index(ip) {
        Ok(mut idx) => {
            if let Err(e) = idx.begin_write() {
                eprintln!("info: could not begin transaction for zstdblocks: {e}");
                return;
            }
            if let Err(e) = idx.ensure_compression_tables() {
                eprintln!("info: could not ensure compression tables for zstdblocks: {e}");
                return;
            }
            match idx.set_zstd_blocks(&i64_blocks) {
                Ok(()) => eprintln!(
                    "zstdblocks: stored {} offset pairs in {}",
                    i64_blocks.len(),
                    ip.display()
                ),
                Err(e) => eprintln!("info: could not store zstdblocks: {e}"),
            }
            if let Some(ap) = archive_path {
                if let Err(e) = idx.store_tarstats_for_path(ap) {
                    eprintln!("info: could not store tarstats for zstdblocks index: {e}");
                }
            }
            if let Err(e) = idx.commit_write() {
                eprintln!("info: could not commit zstdblocks transaction: {e}");
                return;
            }
            if let Err(e) = idx.publish_tmp() {
                eprintln!(
                    "info: could not publish zstdblocks index {}: {e}",
                    ip.display()
                );
            }
        }
        Err(e) => eprintln!("info: could not open index to store zstdblocks: {e}"),
    }
}

/// Export frame map from a local path and store as `zstdblocks` when writable.
fn persist_zstd_blocks_from_path(path: &Path, index_path: Option<&Path>, options: &OpenOptions) {
    if !options.write_index || options.read_only_index || options.index_in_memory {
        return;
    }
    if index_path.is_none() {
        return;
    }
    match export_zstd_blocks(path) {
        Ok(blocks) => store_zstd_blocks_in_index(&blocks, index_path, Some(path), options),
        Err(e) => eprintln!("info: could not export zstdblocks: {e}"),
    }
}

/// Open seekable zstd from a path, preferring imported `zstdblocks` when available.
///
/// Returns `(body, true)` when the side-table map was used (caller may skip re-export).
fn open_seekable_zstd_prefer_blocks(
    path: &Path,
    options: ratarmount_compress::ZstdReadOptions,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<(Arc<dyn SeekableBody>, bool), String> {
    let threads = options.threads;
    if let Some(blocks) = load_zstd_blocks(index_path, Some(path), recreate, policy)? {
        match ratarmount_compress::SeekableZstd::open_with_zstd_blocks_options(
            path, options, &blocks,
        ) {
            Ok(body) => {
                eprintln!(
                    "seekable zstd (imported zstdblocks): {} ({} uncompressed bytes, {} checkpoints, -P zstd:{})",
                    path.display(),
                    body.size(),
                    body.checkpoint_count(),
                    threads
                );
                return Ok((body, true));
            }
            Err(e) => {
                if policy.read_only_index {
                    return Err(prepared_seek_error(index_path, "zstd import", e));
                }
                eprintln!("info: zstdblocks import failed ({e}); rebuilding frame map");
            }
        }
    }
    ratarmount_compress::SeekableZstd::open_with_options(path, options)
        .map(|body| (body, false))
        .map_err(|e| e.to_string())
}

/// Try opening seekable zstd from a Range reader using on-disk `zstdblocks`.
///
/// Returns `None` when no map is available or import fails (caller rebuilds with a
/// **fresh** reader — the passed reader is consumed on both success and failure).
fn try_open_zstd_imported_from_reader<R>(
    reader: R,
    label: &Path,
    threads: u32,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<Option<Arc<dyn SeekableBody>>, String>
where
    R: std::io::Read + std::io::Seek + Send + 'static,
{
    let Some(blocks) = load_zstd_blocks(index_path, Some(label), recreate, policy)? else {
        return Ok(None);
    };
    match open_seekable_zstd_with_zstd_blocks_from_reader(reader, threads, label, &blocks) {
        Ok(body) => {
            eprintln!(
                "seekable zstd (imported zstdblocks): {} ({} uncompressed bytes, {} checkpoints, -P zstd:{})",
                label.display(),
                body.size(),
                body.checkpoint_count(),
                threads
            );
            Ok(Some(body))
        }
        Err(e) => {
            if policy.read_only_index {
                return Err(prepared_seek_error(index_path, "zstd import", e));
            }
            eprintln!("info: zstdblocks import failed ({e}); rebuilding frame map");
            Ok(None)
        }
    }
}

/// Open zstd: seekable multi-frame / seek-table body; import `zstdblocks` when present.
///
/// After a successful TAR (or other) open via the seekable body, export and store
/// the frame map in the SQLite side table when the index is writable **and** the
/// open did not already reuse a side-table map (avoids a full stream rescan on
/// warm reimport — FR-9).
fn open_zstd(
    path: &Path,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    let threads = options.threads_for("zstd");
    let (body, used_blocks) = open_seekable_zstd_prefer_blocks(
        path,
        ratarmount_compress::ZstdReadOptions {
            threads,
            readahead_bytes: options.zstd_readahead_bytes,
            direct_io: options.direct_io,
        },
        index_path,
        recreate,
        options,
    )?;
    let src = open_from_seekable_body(path, body, index_path, options, recreate, "zstd")?;
    // Index is now on disk (or memory); side-table write only when path exists
    // and we rebuilt the frame map (cold open / import miss / import failure).
    if !used_blocks {
        persist_zstd_blocks_from_path(path, index_path, options);
    }
    Ok(src)
}

/// Read Python-compatible `bzip2blocks` from an on-disk SQLite index, if present.
///
/// Returns `None` when `tarstats` mismatches `archive_path` (stale after in-place replace).
fn load_bzip2_blocks(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
    options: &OpenOptions,
) -> Result<Option<Vec<(u64, u64)>>, String> {
    load_seek_state(
        index_path,
        archive_path,
        recreate,
        options,
        "bzip2blocks",
        |idx| {
            let raw = idx.get_bzip2_blocks().map_err(|e| e.to_string())?;
            if raw.is_empty() {
                return Err("missing or empty bzip2blocks map".into());
            }
            zstd_blocks_i64_to_u64(&raw).ok_or_else(|| "invalid bzip2blocks offsets".into())
        },
    )
}

#[cfg(test)]
fn try_load_bzip2_blocks(
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    recreate: bool,
) -> Option<Vec<(u64, u64)>> {
    load_bzip2_blocks(index_path, archive_path, recreate, &OpenOptions::default())
        .ok()
        .flatten()
}

fn store_bzip2_blocks_in_index(
    blocks: &[(u64, u64)],
    index_path: Option<&Path>,
    archive_path: Option<&Path>,
    options: &OpenOptions,
) {
    if blocks.is_empty() {
        return;
    }
    if !options.write_index || options.read_only_index || options.index_in_memory {
        return;
    }
    let Some(ip) = index_path else {
        return;
    };
    let Some(i64_blocks) = zstd_blocks_u64_to_i64(blocks) else {
        eprintln!("info: bzip2blocks offsets exceed i64 range; skipping side-table write");
        return;
    };
    match open_or_create_writable_index(ip) {
        Ok(mut idx) => {
            if let Err(e) = idx.begin_write() {
                eprintln!("info: could not begin transaction for bzip2blocks: {e}");
                return;
            }
            if let Err(e) = idx.ensure_compression_tables() {
                eprintln!("info: could not ensure compression tables for bzip2blocks: {e}");
                return;
            }
            match idx.set_bzip2_blocks(&i64_blocks) {
                Ok(()) => eprintln!(
                    "bzip2blocks: stored {} offset pairs in {}",
                    i64_blocks.len(),
                    ip.display()
                ),
                Err(e) => eprintln!("info: could not store bzip2blocks: {e}"),
            }
            if let Some(ap) = archive_path {
                if let Err(e) = idx.store_tarstats_for_path(ap) {
                    eprintln!("info: could not store tarstats for bzip2blocks index: {e}");
                }
            }
            if let Err(e) = idx.commit_write() {
                eprintln!("info: could not commit bzip2blocks transaction: {e}");
                return;
            }
            if let Err(e) = idx.publish_tmp() {
                eprintln!(
                    "info: could not publish bzip2blocks index {}: {e}",
                    ip.display()
                );
            }
        }
        Err(e) => eprintln!("info: could not open index to store bzip2blocks: {e}"),
    }
}

fn persist_bzip2_blocks_from_path(path: &Path, index_path: Option<&Path>, options: &OpenOptions) {
    if !options.write_index || options.read_only_index || options.index_in_memory {
        return;
    }
    if index_path.is_none() {
        return;
    }
    match export_bzip2_blocks(path) {
        Ok(blocks) => store_bzip2_blocks_in_index(&blocks, index_path, Some(path), options),
        Err(e) => eprintln!("info: could not export bzip2blocks: {e}"),
    }
}

/// Open seekable bzip2 from a path, preferring imported `bzip2blocks` when available.
///
/// Returns `(body, true)` when the side-table map was used (caller may skip re-export).
fn open_seekable_bzip2_prefer_blocks(
    path: &Path,
    threads: u32,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<(Arc<dyn SeekableBody>, bool), String> {
    if let Some(blocks) = load_bzip2_blocks(index_path, Some(path), recreate, policy)? {
        match open_seekable_bzip2_with_bzip2_blocks(path, threads, &blocks) {
            Ok(body) => {
                eprintln!(
                    "seekable bzip2 (imported bzip2blocks): {} ({} uncompressed bytes, {} checkpoints, -P bzip2:{})",
                    path.display(),
                    body.size(),
                    body.checkpoint_count(),
                    threads
                );
                return Ok((body, true));
            }
            Err(e) => {
                if policy.read_only_index {
                    return Err(prepared_seek_error(index_path, "bzip2 import", e));
                }
                eprintln!("info: bzip2blocks import failed ({e}); rebuilding bit-block map");
            }
        }
    }
    open_seekable_bzip2_with_threads(path, threads)
        .map(|body| (body, false))
        .map_err(|e| e.to_string())
}

fn try_open_bzip2_imported_from_reader<R>(
    reader: R,
    label: &Path,
    threads: u32,
    index_path: Option<&Path>,
    recreate: bool,
    policy: &OpenOptions,
) -> Result<Option<Arc<dyn SeekableBody>>, String>
where
    R: std::io::Read + std::io::Seek + Send + 'static,
{
    let Some(blocks) = load_bzip2_blocks(index_path, Some(label), recreate, policy)? else {
        return Ok(None);
    };
    match open_seekable_bzip2_with_bzip2_blocks_from_reader(reader, threads, label, &blocks) {
        Ok(body) => {
            eprintln!(
                "seekable bzip2 (imported bzip2blocks): {} ({} uncompressed bytes, {} checkpoints, -P bzip2:{})",
                label.display(),
                body.size(),
                body.checkpoint_count(),
                threads
            );
            Ok(Some(body))
        }
        Err(e) => {
            if policy.read_only_index {
                return Err(prepared_seek_error(index_path, "bzip2 import", e));
            }
            eprintln!("info: bzip2blocks import failed ({e}); rebuilding bit-block map");
            Ok(None)
        }
    }
}

/// Open bzip2 with optional `bzip2blocks` side-table import/export.
///
/// On warm open, a present `bzip2blocks` side table is imported so the bit-block
/// map is not rebuilt. Export runs only when the open rebuilt the map (FR-9).
fn open_bzip2(
    path: &Path,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    let threads = options.threads_for("bzip2");
    let (body, used_blocks) =
        open_seekable_bzip2_prefer_blocks(path, threads, index_path, recreate, options)?;
    let src = open_from_seekable_body(path, body, index_path, options, recreate, "bzip2")?;
    if !used_blocks {
        persist_bzip2_blocks_from_path(path, index_path, options);
    }
    Ok(src)
}

/// Mount from an already-opened seekable uncompressed body (path or remote Range codec).
///
/// TAR → index over body; other archives → `open_from_reader` when practical;
/// plain single-file → [`SingleFileMountSource::from_seekable_body`] (**no** full `io::copy`).
/// Residual path-only backends (EXT4 / classic SquashFS lzma / libarchive-only) may still materialize.
fn open_from_seekable_body(
    path: &Path,
    body: Arc<dyn SeekableBody>,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
    label: &str,
) -> Result<Arc<dyn MountSource>, String> {
    open_from_seekable_body_with_artifact(
        path, body, index_path, options, recreate, label, &mut None,
    )
}

#[allow(clippy::too_many_arguments)]
fn open_from_seekable_body_with_artifact(
    path: &Path,
    body: Arc<dyn SeekableBody>,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
    label: &str,
    actual_artifact: &mut Option<PathBuf>,
) -> Result<Arc<dyn MountSource>, String> {
    eprintln!(
        "seekable {label}: {} ({} uncompressed bytes, {} checkpoints, kind={})",
        path.display(),
        body.size(),
        body.checkpoint_count(),
        body.kind()
    );

    let mut resolve_index = || -> Result<Option<PathBuf>, String> {
        let selected = if options.read_only_index {
            ratarmount_index::resolve_prepared_index_location(
                path,
                index_path
                    .or(options.index_file_path.as_deref())
                    .map(|p| {
                        p.to_str()
                            .ok_or_else(|| "index path is not UTF-8".to_string())
                    })
                    .transpose()?,
                &options.index_folders,
            )
            .map_err(|e| e.to_string())?
            .as_path()
            .map(Path::to_path_buf)
        } else {
            index_path.map(Path::to_path_buf)
        };
        *actual_artifact = selected.clone();
        Ok(selected)
    };
    let is_tar = name_suggests_compressed_tar(path) || body_looks_like_tar(&body).unwrap_or(false);

    if is_tar {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        return Ok(Arc::new(open_tar_body(
            path, body, index_path, options, recreate,
        )?));
    }

    if let Some(src) = try_open_formats_from_seekable_body_with_index(
        path,
        Arc::clone(&body),
        &mut resolve_index,
        options,
        recreate,
    )? {
        return Ok(src);
    }

    // Residual path-only backends that cannot open from a reader yet.
    if body_needs_path_materialize(&body) {
        return materialize_seekable_body_for_path_backends_with_index(
            path,
            body,
            &mut resolve_index,
            options,
            recreate,
        );
    }

    let stripped =
        strip_compression_suffix(path.file_name().and_then(|s| s.to_str()).unwrap_or("file"));
    Ok(Arc::new(
        SingleFileMountSource::from_seekable_body(stripped, body).map_err(|e| e.to_string())?,
    ))
}

/// Probe uncompressed archive formats via `open_from_reader` on a seekable body (no `/tmp`).
///
/// Returns `Ok(None)` when magic/name does not match a reader-capable backend (caller
/// may single-file or residual-materialize). Hard open errors propagate as `Err`.
fn try_open_formats_from_seekable_body(
    label: &Path,
    body: Arc<dyn SeekableBody>,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Option<Arc<dyn MountSource>>, String> {
    try_open_formats_from_seekable_body_with_index(
        label,
        body,
        &mut || Ok(index_path.map(Path::to_path_buf)),
        options,
        recreate,
    )
}

fn try_open_formats_from_seekable_body_with_index(
    label: &Path,
    body: Arc<dyn SeekableBody>,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Option<Arc<dyn MountSource>>, String> {
    // Secondary format backends opened via `open_from_reader` do not know
    // whether `body` is fd-pinned or path-reopening/remote; cap their
    // `is_immutable()` by `body.is_immutable()` at this choke point.
    let body_immutable = body.is_immutable();
    let Some(src) =
        try_open_formats_from_seekable_body_inner(label, body, resolve_index, options, recreate)?
    else {
        return Ok(None);
    };
    Ok(Some(constrain_immutability(src, body_immutable)))
}

fn try_open_formats_from_seekable_body_inner(
    label: &Path,
    body: Arc<dyn SeekableBody>,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Option<Arc<dyn MountSource>>, String> {
    use std::io::Read;
    #[cfg(any(
        feature = "iso9660",
        feature = "udf",
        feature = "fat",
        feature = "exfat",
        feature = "ntfs",
        feature = "squashfs",
        feature = "ext4",
        feature = "dmg",
        feature = "wim",
        feature = "block",
        feature = "qcow2",
        feature = "vhd",
        feature = "vmdk"
    ))]
    use std::io::{Seek, SeekFrom};

    let mut head = [0u8; 512];
    let n = {
        let mut r = body.open_reader().map_err(|e| e.to_string())?;
        r.read(&mut head).map_err(|e| e.to_string())?
    };
    let head = &head[..n];

    let open_reader = || body.open_reader().map_err(|e| e.to_string());

    // 7z
    if head.len() >= 6 && &head[..6] == b"7z\xBC\xAF'\x1C" {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            SevenZipMountSource::open_from_reader(r, label, index_path, options, VERSION, recreate)
                .map_err(|e| e.to_string())?,
        )));
    }
    // Unix ar
    #[cfg(feature = "ar")]
    if head.len() >= 8 && &head[..8] == b"!<arch>\n" {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            ArMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    // XAR
    #[cfg(feature = "xar")]
    if head.len() >= 4 && &head[..4] == b"xar!" {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            XarMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    // CAB (store/MSZIP; LZX → residual materialize + libarchive)
    #[cfg(feature = "cab")]
    if head.len() >= 4 && &head[..4] == b"MSCF" {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        match CabMountSource::open_from_reader(r, label, index_path, options, VERSION, recreate) {
            Ok(s) => return Ok(Some(Arc::new(s))),
            Err(CabError::UnsupportedCompression(_)) => {
                return Ok(Some(materialize_seekable_body_for_path_backends(
                    label, body, index_path, options, recreate,
                )?));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    // SQLAR / SQLite
    #[cfg(feature = "sqlar")]
    if head.len() >= 16 && &head[..16] == b"SQLite format 3\0" {
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            SqlarMountSource::open_from_reader(r, label, options).map_err(|e| e.to_string())?,
        )));
    }
    // CPIO
    #[cfg(feature = "cpio")]
    if head_looks_like_cpio(head) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            CpioMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    // WARC
    #[cfg(feature = "warc")]
    if head.len() >= 5 && &head[..5] == b"WARC/" {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            WarcMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    // ZIP
    if head.len() >= 4 && &head[..2] == b"PK" {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        if options.read_only_index && !options.index_compact_only {
            return Err(prepared_seek_error(
                index_path,
                "compressed ZIP prepared reader",
                "the reader route requires rebuilding its file table",
            ));
        }
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            ZipMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    // TAR (ustar / name) — normally handled before this helper, but catch edge cases.
    if (head.len() >= 262 && &head[257..262] == b"ustar")
        || (head.len() >= 265 && &head[257..263] == b"ustar ")
        || name_suggests_plain_tar(label)
    {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            SqliteIndexedTar::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    // UDF VRS (NSR02/NSR03) before ISO CD001 so mixed discs stay UDF-primary.
    #[cfg(feature = "udf")]
    {
        let mut r = open_reader()?;
        let looks_udf = name_suggests_ext(label, &["udf"]) || looks_like_udf_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_udf {
            return Ok(Some(Arc::new(
                UdfMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    // ISO 9660: PVD at sector 16 or name
    #[cfg(feature = "iso9660")]
    {
        let mut r = open_reader()?;
        let looks_iso = name_suggests_iso(label)
            || ratarmount_formats_iso9660::looks_like_iso9660_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_iso {
            let selected_index = resolve_index()?;
            let index_path = selected_index.as_deref();
            return Ok(Some(Arc::new(
                Iso9660MountSource::open_from_reader(r, label, index_path, options, VERSION)
                    .map_err(|e| e.to_string())?,
            )));
        }
    }
    // ASAR by name
    #[cfg(feature = "asar")]
    if name_suggests_asar(label) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            AsarMountSource::open_from_reader(r, label, index_path, options, VERSION, recreate)
                .map_err(|e| e.to_string())?,
        )));
    }
    // Extension fallbacks (magic missed)
    #[cfg(feature = "warc")]
    if name_suggests_ext(label, &["warc"]) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            WarcMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "cpio")]
    if name_suggests_ext(label, &["cpio"]) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            CpioMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "ar")]
    if name_suggests_ext(label, &["ar", "a"]) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            ArMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "xar")]
    if name_suggests_ext(label, &["xar"]) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            XarMountSource::open_from_reader(r, label, index_path, options, VERSION)
                .map_err(|e| e.to_string())?,
        )));
    }
    #[cfg(feature = "cab")]
    if name_suggests_ext(label, &["cab"]) {
        let selected_index = resolve_index()?;
        let index_path = selected_index.as_deref();
        let r = open_reader()?;
        match CabMountSource::open_from_reader(r, label, index_path, options, VERSION, recreate) {
            Ok(s) => return Ok(Some(Arc::new(s))),
            Err(CabError::UnsupportedCompression(_)) => {
                return Ok(Some(materialize_seekable_body_for_path_backends(
                    label, body, index_path, options, recreate,
                )?));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    #[cfg(feature = "sqlar")]
    if name_suggests_ext(label, &["sqlar"]) {
        let r = open_reader()?;
        return Ok(Some(Arc::new(
            SqlarMountSource::open_from_reader(r, label, options).map_err(|e| e.to_string())?,
        )));
    }
    // FAT image
    #[cfg(feature = "fat")]
    {
        let mut r = open_reader()?;
        let looks_fat = name_suggests_ext(label, &["fat", "vfat", "fat12", "fat16", "fat32"])
            || looks_like_fat_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_fat {
            return Ok(Some(Arc::new(
                FatMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    // Superfloppy exFAT / NTFS at offset 0 before Block.
    #[cfg(feature = "exfat")]
    {
        let mut r = open_reader()?;
        let looks_exfat = name_suggests_ext(label, &["exfat"]) || looks_like_exfat_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_exfat {
            return Ok(Some(Arc::new(
                ExfatMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    #[cfg(feature = "ntfs")]
    {
        let mut r = open_reader()?;
        let looks_ntfs = name_suggests_ext(label, &["ntfs"]) || looks_like_ntfs_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_ntfs {
            return Ok(Some(Arc::new(
                NtfsMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    // SquashFS (in-process backhand; classic LZMA → Ok(None) → path materialize residual)
    #[cfg(feature = "squashfs")]
    {
        let mut r = open_reader()?;
        let looks_sqfs = name_suggests_ext(label, &["squashfs", "sqfs", "snap"])
            || looks_like_squashfs_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_sqfs {
            match SquashFsMountSource::open_from_reader(r, label) {
                Ok(s) => return Ok(Some(Arc::new(s))),
                Err(e) => {
                    log::debug!(
                        "squashfs open_from_reader failed for {} ({e}); residual path materialize",
                        label.display()
                    );
                    return Ok(None);
                }
            }
        }
    }
    // EXT2/3/4 (pure ext4-view shared stream; pure fail → Ok(None) → path materialize / debugfs)
    #[cfg(feature = "ext4")]
    {
        let mut r = open_reader()?;
        let looks_ext4 = name_suggests_ext(label, &["ext2", "ext3", "ext4", "ext4img"])
            || looks_like_ext4_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_ext4 {
            match Ext4MountSource::open_from_reader(r, label) {
                Ok(s) => return Ok(Some(Arc::new(s))),
                Err(e) => {
                    log::debug!(
                        "ext4 open_from_reader failed for {} ({e}); residual path materialize",
                        label.display()
                    );
                    return Ok(None);
                }
            }
        }
    }
    #[cfg(feature = "dmg")]
    {
        let mut r = open_reader()?;
        let looks_dmg = name_suggests_ext(label, &["dmg"]) || looks_like_dmg_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_dmg {
            return Ok(Some(Arc::new(
                DmgMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    #[cfg(feature = "wim")]
    {
        let mut r = open_reader()?;
        let looks_wim = name_suggests_ext(label, &["wim"]) || looks_like_wim_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_wim {
            return Ok(Some(Arc::new(
                WimMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    #[cfg(feature = "block")]
    {
        let mut r = open_reader()?;
        let looks_block = name_suggests_ext(label, &["gpt"]) || looks_like_block_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_block {
            return Ok(Some(Arc::new(
                BlockMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    #[cfg(feature = "qcow2")]
    {
        let mut r = open_reader()?;
        let looks_qcow2 =
            name_suggests_ext(label, &["qcow2", "qcow"]) || looks_like_qcow2_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_qcow2 {
            return Ok(Some(Arc::new(
                Qcow2MountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    #[cfg(feature = "vhd")]
    {
        let mut r = open_reader()?;
        let looks_vhd =
            name_suggests_ext(label, &["vhd", "vhdx"]) || looks_like_vhd_or_vhdx_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_vhd {
            return Ok(Some(Arc::new(
                VhdMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }
    #[cfg(feature = "vmdk")]
    {
        let mut r = open_reader()?;
        let looks_vmdk = name_suggests_ext(label, &["vmdk"]) || looks_like_vmdk_reader(&mut r);
        let _ = r.seek(SeekFrom::Start(0));
        if looks_vmdk {
            return Ok(Some(Arc::new(
                VmdkMountSource::open_from_reader(r, label).map_err(|e| e.to_string())?,
            )));
        }
    }

    Ok(None)
}

/// True when the uncompressed body looks like a path-only residual (EXT4 / classic SquashFS lzma / RAR…).
fn body_needs_path_materialize(body: &Arc<dyn SeekableBody>) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut r = match body.open_reader() {
        Ok(r) => r,
        Err(_) => return false,
    };
    // EXT superblock magic 0xEF53 at absolute offset 1024+0x38.
    if r.seek(SeekFrom::Start(1024 + 0x38)).is_ok() {
        let mut m = [0u8; 2];
        if r.read_exact(&mut m).is_ok() && u16::from_le_bytes(m) == 0xEF53 {
            return true;
        }
    }
    let _ = r.seek(SeekFrom::Start(0));
    let mut head = [0u8; 16];
    let n = r.read(&mut head).unwrap_or(0);
    let head = &head[..n];
    // SquashFS little/big endian magic — only residual when open_from_reader failed
    // (classic LZMA / corrupt); in-process codecs open earlier without materialize.
    if head.len() >= 4 && (&head[..4] == b"hsqs" || &head[..4] == b"sqsh") {
        return true;
    }
    // RAR (libarchive path residual)
    if (head.len() >= 7 && &head[..7] == b"Rar!\x1a\x07\x00")
        || (head.len() >= 8 && &head[..8] == b"Rar!\x1a\x07\x01\x00")
    {
        return true;
    }
    // CAB LZX residual is detected only after Cab open fails; MSCF alone is not enough.
    false
}

/// Materialize a seekable body once for residual path-only backends (EXT4 / SquashFS / libarchive).
#[cfg(feature = "cab")]
fn materialize_seekable_body_for_path_backends(
    path: &Path,
    body: Arc<dyn SeekableBody>,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    materialize_seekable_body_for_path_backends_with_index(
        path,
        body,
        &mut || Ok(index_path.map(Path::to_path_buf)),
        options,
        recreate,
    )
}

fn materialize_seekable_body_for_path_backends_with_index(
    path: &Path,
    body: Arc<dyn SeekableBody>,
    resolve_index: &mut dyn FnMut() -> Result<Option<PathBuf>, String>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<Arc<dyn MountSource>, String> {
    let size = body.size();
    let mut reader = body.open_reader().map_err(|e| e.to_string())?;
    drop(body);
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0538-M01","item":"ratarmount_session::factory::materialize_seekable_body_for_path_backends_with_index","disposition":"output-owner","mode_policy":"0600","category":"output-owner","reason":"Materialize a seekable archive body in a private temporary file for path-only format backends.","creation":{"policy":"0600","basis":"NamedTempFile creates the materialized body with mode 0600; regression_materialize_tempfile_is_created_0600 verifies its creation permissions."}}"###
    )]
    let mut tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    std::io::copy(&mut reader, &mut tmp).map_err(|e| e.to_string())?;
    let data_path = tmp.path().to_path_buf();
    #[cfg(feature = "ext4")]
    if looks_like_ext4(&data_path) {
        let keep = tmp
            .into_temp_path()
            .keep()
            .map_err(|e| e.error.to_string())?;
        return Ok(Arc::new(
            Ext4MountSource::open(&keep).map_err(|e| e.to_string())?,
        ));
    }
    #[cfg(feature = "squashfs")]
    if looks_like_squashfs(&data_path) {
        let keep = tmp
            .into_temp_path()
            .keep()
            .map_err(|e| e.error.to_string())?;
        return Ok(Arc::new(
            SquashFsMountSource::open(&keep).map_err(|e| e.to_string())?,
        ));
    }
    #[cfg(feature = "fat")]
    if looks_like_fat(&data_path) {
        let keep = tmp
            .into_temp_path()
            .keep()
            .map_err(|e| e.error.to_string())?;
        return Ok(Arc::new(
            FatMountSource::open(&keep).map_err(|e| e.to_string())?,
        ));
    }
    let selected_index = resolve_index()?;
    let index_path = selected_index.as_deref();
    let mut materialised = Some(tmp);
    if let Some(src) = try_stencil_archives_on_path(
        &data_path,
        &mut || Ok(index_path.map(Path::to_path_buf)),
        options,
        recreate,
        &mut materialised,
    )? {
        return Ok(src);
    }
    #[cfg(feature = "libarchive")]
    if looks_like_libarchive(&data_path) {
        let keep = materialised
            .take()
            .ok_or_else(|| "materialized body missing".to_string())?
            .into_temp_path()
            .keep()
            .map_err(|e| e.error.to_string())?;
        return Ok(Arc::new(
            LibarchiveMountSource::open(&keep, index_path, options, VERSION, recreate)
                .map_err(|e| e.to_string())?,
        ));
    }
    // Fallback: keep temp as single-file (should be rare after body_needs_path_materialize).
    let stripped =
        strip_compression_suffix(path.file_name().and_then(|s| s.to_str()).unwrap_or("file"));
    Ok(Arc::new(
        SingleFileMountSource::new(stripped, data_path, size, materialised.take())
            .map_err(|e| e.to_string())?,
    ))
}

fn open_tar_body(
    archive_path: &Path,
    body: Arc<dyn SeekableBody>,
    index_path: Option<&Path>,
    options: &OpenOptions,
    recreate: bool,
) -> Result<SqliteIndexedTar, String> {
    if let Some(ip) = index_path {
        if !recreate && !options.index_in_memory && ip.exists() {
            let meta_ok = std::fs::metadata(ip).map(|m| m.len() > 0).unwrap_or(false);
            if meta_ok {
                match SqliteIndexedTar::open_with_existing_index_body(
                    archive_path,
                    Arc::clone(&body),
                    ip,
                    options.clone(),
                ) {
                    Ok(s) => return Ok(s),
                    Err(e) => {
                        if refuse_index_rebuild(options) {
                            return Err(format!("corrupt or mismatched index: {e}"));
                        }
                        eprintln!("info: could not load index ({e}); rebuilding");
                    }
                }
            }
        }
    }
    if refuse_index_rebuild(options) {
        return Err("corrupt or mismatched index: no usable sidecar".into());
    }
    SqliteIndexedTar::create_index_body(archive_path, body, index_path, options, VERSION)
        .map_err(|e| e.to_string())
}

/// THE sniff: does the factory serve this local path as Git? Called by the
/// mount dispatch (`open_path_impl`, with the explicit selectors `--git`,
/// `--git-ref`, `repo@REV`, `git://`) and by the offline commit classifier
/// (`served_without_indexing`, with none), so the two cannot drift. A bare
/// repository is always Git; an explicit selector forces Git; a repository
/// directory is Git under `RATARMOUNT_FORCE_GIT` (`force_env`).
#[cfg(feature = "git")]
fn serves_as_git(path: &Path, explicit: bool, force_env: bool) -> bool {
    let is_bare = path.join("HEAD").is_file()
        && path.join("objects").is_dir()
        && path.join("refs").is_dir()
        && !path.join(".git").exists();
    is_bare || explicit || (path.is_dir() && looks_like_git(path) && force_env)
}

/// The Git kind the factory serves for a directory without any flag: a bare
/// repository (or any repository under `RATARMOUNT_FORCE_GIT`), with the tree
/// id of `HEAD`. Reads the repository's refs and one tree object; no index.
#[cfg(feature = "git")]
fn git_served_kind(path: &Path) -> Result<Option<ServedKind>, String> {
    git_served_kind_with(path, std::env::var_os("RATARMOUNT_FORCE_GIT").is_some())
}

/// [`git_served_kind`] with `RATARMOUNT_FORCE_GIT` passed in.
#[cfg(feature = "git")]
fn git_served_kind_with(path: &Path, force_git: bool) -> Result<Option<ServedKind>, String> {
    if !serves_as_git(path, false, force_git) {
        return Ok(None);
    }
    let git = GitMountSource::open(path, None).map_err(|e| e.to_string())?;
    Ok(Some(ServedKind::Git {
        tree: git.tree_id(),
    }))
}

#[cfg(not(feature = "git"))]
fn git_served_kind(_path: &Path) -> Result<Option<ServedKind>, String> {
    Ok(None)
}

/// What the first factory-opened source served: the kind and location the
/// base-identity token records. `None` location only for a declared source
/// with no location (a corpus).
#[derive(Clone, Debug)]
pub struct Served {
    pub kind: ServedKind,
    pub location: Option<ServedLocation>,
    pub index: IndexProvenance,
    /// Sidecar path an in-memory open would have used (read-only peek target).
    pub sidecar_candidate: Option<PathBuf>,
    /// The first source was fetched to a temporary local copy.
    pub fetched: bool,
}

/// What the factory would serve for `path`, answered without opening it: no
/// index is built or loaded, no sidecar read or written, no commit journal
/// recovered. It asks the same questions the mount dispatch asks, in the same
/// order: a remote input (a local `*.torrent` under `--features bittorrent`
/// is a remote folder; a `file://` URL is the local path; anything else is
/// not a local base), then a bare Git repository (or any repository under
/// `RATARMOUNT_FORCE_GIT`) is Git, any other directory a folder, a file an
/// archive.
///
/// For a verb that only needs to know what it is about to rewrite
/// (`--commit-overlay`): indexing a large archive to learn that it is an
/// archive is the cost this avoids. `sidecar_candidate` is the existing sidecar
/// a cold open would have used, for a read-only digest peek.
pub fn served_without_indexing(path: &Path, index_folders: &[PathBuf]) -> Result<Served, String> {
    let typed = path.to_string_lossy();
    let mut local = path.to_path_buf();
    if ratarmount_remote::is_remote_url(&typed) {
        if ratarmount_remote::is_torrent_input(&typed) {
            // A torrent mounts as a lazy remote tree even when the metainfo
            // file is local (`open_remote_input_inner`).
            return Ok(Served {
                kind: ServedKind::Folder,
                location: Some(ServedLocation::Remote(typed.into_owned())),
                index: IndexProvenance::None,
                sidecar_candidate: None,
                fetched: false,
            });
        }
        if ratarmount_remote::remote_url_scheme(&typed).as_deref() != Some("file") {
            return Err(format!(
                "{typed} is not a local archive or directory; an offline commit needs a local base"
            ));
        }
        let resolved = ratarmount_remote::resolve_to_local(&typed).map_err(|e| e.to_string())?;
        match &resolved {
            ratarmount_remote::RemoteLocal::Local(path) => local = path.clone(),
            _ => return Err(format!("{typed} is not a local archive or directory")),
        }
    }
    let path = local.as_path();
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let kind = if meta.is_dir() {
        git_served_kind(path)?.unwrap_or(ServedKind::Folder)
    } else if meta.is_file() {
        ServedKind::Archive
    } else {
        return Err(format!(
            "{} is neither a file nor a directory",
            path.display()
        ));
    };
    let sidecar_candidate = (kind == ServedKind::Archive)
        .then(|| {
            ratarmount_index::possible_index_paths(path, index_folders)
                .into_iter()
                .find(|p| p.is_file())
        })
        .flatten();
    Ok(Served {
        kind,
        location: Some(ServedLocation::Local(path.to_path_buf())),
        index: IndexProvenance::None,
        sidecar_candidate,
        fetched: false,
    })
}

/// Holds remote downloads for process lifetime (deleted on drop).
pub struct MountBundle {
    pub source: Arc<dyn MountSource>,
    /// What the first element in factory order served (`inputs[0]`, else the
    /// first declared source). `None` only when nothing was opened.
    pub served: Option<Served>,
    /// Actual local persistent artifacts used or produced, excluding unused candidates.
    pub prepared_artifacts: Vec<PathBuf>,
    /// Provenance from the successful local probe, before compositing.
    /// No remote, split, compressed, recursive, or path-transforming source.
    pub(crate) local_extent: Option<LocalExtentBacking>,
    /// Fetched HTTP bodies etc. must outlive `source`.
    _remotes: Vec<ratarmount_remote::RemoteLocal>,
}

impl MountBundle {
    /// The private downloads that must outlive the source, and nothing else:
    /// never the bundle itself, whose source a live commit replaces.
    pub fn into_keep_alive(self) -> Box<dyn std::any::Any + Send + Sync> {
        Box::new(self._remotes)
    }
}

/// Extra compositing options beyond [`OpenOptions`].
#[derive(Clone, Debug, Default)]
pub struct CompositingOptions {
    pub recursive: bool,
    /// When true with recursive, mount nested archives on first access.
    pub lazy: bool,
    pub file_versions: bool,
    pub prefix: Option<String>,
    /// Mount `foo.tar` at `foo/` instead of `foo.tar/`.
    pub strip_recursive_extension: bool,
    /// Regex `(pattern, replacement)` for nested mount points.
    pub transform_recursive: Option<(String, String)>,
    /// Python `--transform` member path rewrite.
    pub transform: Option<(String, String)>,
    /// Python `--disable-union-mount`: each source under its basename.
    pub disable_union_mount: bool,
    /// Python `--recursive-extensions` selection string.
    pub recursive_extensions: Option<String>,
    /// Union folder-cache knobs (Python `--union-mount-cache-*`).
    pub union_cache: UnionMountOptions,
    /// Cap for eager AutoMount same-dir nested opens (FR-6 / #80).
    /// `0` = auto `available_parallelism`; `1` = sequential; `N≥2` = cap workers.
    /// Ignored when `lazy` is true. Default `0` matches [`AutoMountOptions`].
    pub parallel_nested_threads: u32,
}

/// Apply transform / recursive AutoMount / disable-union prefix layers.
///
/// `archive_path` is the outer archive path used to resolve the default on-disk
/// index location for durable nested indexes (`nestedindexes` side table).
#[allow(clippy::too_many_arguments)]
fn apply_compositing(
    mut src: Arc<dyn MountSource>,
    opts: &OpenOptions,
    comp: &CompositingOptions,
    ext_set: &RecursiveExtSet,
    n_sources: usize,
    folder_hint: &str,
    archive_path: &Path,
    folder_opener: Option<OpenNestedReaderFn>,
) -> Result<Arc<dyn MountSource>, String> {
    if let Some((ref pat, ref rep)) = comp.transform {
        src = Arc::new(TransformMountSource::new(pat, rep, src)?);
    }
    if comp.recursive {
        let opener = open_nested_fn(opts.clone());
        let remote_folder = folder_opener.is_some();
        let reader_opener = folder_opener.unwrap_or_else(|| open_nested_reader_fn(opts.clone()));
        #[cfg(feature = "bittorrent")]
        let reader_opener = if archive_path.to_string_lossy().starts_with("torrent:") {
            remote_open::torrent_nested_reader_fn(src.clone(), opts.clone())
        } else {
            reader_opener
        };
        let depth = match opts.recursion_depth.unwrap_or(0) {
            d if d < 0 => 0,
            d => d as u32,
        };
        // Outer on-disk index home for nested durable side table (`nestedindexes`).
        // Resolve the same default sibling / folders path that `open_path` used so
        // warm nested load works even when `opts.index_file_path` was unset (default).
        let outer_index_path = if opts.index_in_memory {
            None
        } else if let Some(ref p) = opts.index_file_path {
            Some(p.clone())
        } else if !archive_path.as_os_str().is_empty() {
            if opts.read_only_index {
                ratarmount_index::resolve_prepared_index_location(
                    archive_path,
                    None,
                    &opts.index_folders,
                )
                .ok()
                .and_then(|loc| loc.as_path().map(Path::to_path_buf))
            } else {
                let loc = resolved_index(archive_path, opts, false);
                loc.as_path().map(Path::to_path_buf)
            }
        } else {
            None
        };
        let write_nested_index = opts.write_index
            && !opts.read_only_index
            && !opts.index_in_memory
            && outer_index_path.is_some();
        let layer = AutoMountLayer::new_with_openers(
            src,
            depth,
            opener,
            Some(reader_opener),
            AutoMountOptions {
                lazy: comp.lazy || remote_folder,
                lazy_listing: remote_folder,
                strip_recursive_extension: comp.strip_recursive_extension,
                transform: comp.transform_recursive.clone(),
                recursive_extensions: ext_set.clone(),
                // FR-6 / #80: CLI `--parallel-nested` (0 = auto available_parallelism).
                parallel_nested_threads: comp.parallel_nested_threads,
                outer_index_path,
                write_nested_index,
            },
        );
        src = Arc::new(layer);
    }
    if comp.disable_union_mount && n_sources > 1 {
        let folder = strip_source_name(folder_hint);
        src = Arc::new(PrefixMountSource::new(&folder, src));
    }
    Ok(src)
}

/// Resolve index options for a remote URL label (same rules as local `open_path`).
fn remote_index_setup(
    label: &Path,
    opts: &OpenOptions,
    recreate: bool,
) -> Result<(OpenOptions, Option<PathBuf>), String> {
    let index_loc = if opts.read_only_index {
        ratarmount_index::resolve_prepared_index_location(
            label,
            opts.index_file_path
                .as_deref()
                .map(|p| {
                    p.to_str()
                        .ok_or_else(|| "index path is not UTF-8".to_string())
                })
                .transpose()?,
            &opts.index_folders,
        )
        .map_err(|e| e.to_string())?
    } else {
        resolved_index(label, opts, recreate)
    };
    let mut o = opts.clone();
    let index_path = if index_loc.is_memory() {
        o.index_in_memory = true;
        o.index_file_path = None;
        None
    } else if let Some(p) = index_loc.as_path() {
        o.index_file_path = Some(p.to_path_buf());
        o.index_in_memory = false;
        Some(p.to_path_buf())
    } else {
        None
    };
    Ok((o, index_path))
}

/// Result of a successful live-Range open (label path + mount source).
pub(crate) type LiveRangeOpened = (PathBuf, Arc<dyn MountSource>);

/// Open TAR/ZIP/gzip/bzip2/xz/zstd from a live Range-capable `Read+Seek` body.
///
/// Returns `Ok(None)` when the probed format is unsupported (caller should materialize).
/// `transport` is a short label for logs (`HTTP Range`, `S3 Range`).
///
/// `reopen` rebuilds a fresh reader after a failed gzip RGZI import (reader was consumed).
fn open_from_live_range<R, F>(
    mut range: R,
    range_len: u64,
    input: &str,
    opts: &OpenOptions,
    recreate: bool,
    transport: &str,
    reopen: F,
) -> Result<Option<LiveRangeOpened>, String>
where
    R: std::io::Read + std::io::Seek + Send + 'static,
    F: FnOnce() -> Result<R, String>,
{
    let mut magic = [0u8; 512];
    let n = std::io::Read::read(&mut range, &mut magic).map_err(|e| e.to_string())?;
    std::io::Seek::seek(&mut range, std::io::SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let kind = probe_archive_magic(&magic[..n]);
    let label = PathBuf::from(input);
    let (o, index_path) = remote_index_setup(&label, opts, recreate)?;
    let ip = index_path.as_deref();

    match kind {
        "tar" => {
            eprintln!(
                "{transport} TAR: {} ({range_len} bytes, live Range)",
                ratarmount_core::redact_base_url(input)
            );
            if !recreate && !o.clear_index_cache {
                if let Some(path) = ip.filter(|p| p.is_file()) {
                    match SqliteIndexedTar::open_with_existing_index_from_reader(
                        range,
                        &label,
                        path,
                        o.clone(),
                    ) {
                        Ok(src) => return Ok(Some((label, Arc::new(src)))),
                        Err(e) => {
                            if refuse_index_rebuild(&o) {
                                return Err(format!("corrupt or mismatched index: {e}"));
                            }
                            eprintln!("info: could not load remote TAR index ({e}); rebuilding");
                            range = reopen()?;
                        }
                    }
                }
            }
            if refuse_index_rebuild(&o) {
                return Err("corrupt or mismatched index: no usable sidecar".into());
            }
            let src = SqliteIndexedTar::open_from_reader(range, &label, ip, &o, VERSION)
                .map_err(|e| e.to_string())?;
            Ok(Some((label, Arc::new(src))))
        }
        "zip" => {
            eprintln!(
                "{transport} ZIP: {} ({range_len} bytes, live Range)",
                ratarmount_core::redact_base_url(input)
            );
            let src = ZipMountSource::open_from_reader(range, &label, ip, &o, VERSION)
                .map_err(|e| e.to_string())?;
            Ok(Some((label, Arc::new(src))))
        }
        "gzip" => {
            let spacing = if o.gzip_seek_point_spacing == 0 {
                ratarmount_compress::DEFAULT_GZIP_SEEK_SPACING
            } else {
                o.gzip_seek_point_spacing
            };
            let threads = o.threads_for("gzip");
            eprintln!(
                "{transport} gzip: {input} ({range_len} compressed bytes, live Range, -P gzip:{threads})"
            );

            // Single reopen token shared by rapidgzip prefer-path and G3 import-fail.
            let mut reopen_opt = Some(reopen);

            #[cfg(feature = "gzip-rapidgzip")]
            if ratarmount_compress::prefer_rapidgzip_gzip_backend(&o.use_backends) {
                let rg_threads = rapidgzip_threads(&o);
                let rg_result: Result<Arc<ratarmount_compress::SharedRapidgzip>, String> =
                    if let Some(blob) = load_gzip_index_blob(ip, Some(&label), recreate, &o)? {
                        let fmt = gzip_seek_index_format_label(&blob);
                        match ratarmount_compress::SharedRapidgzip::open_with_imported_index_from_reader(
                            range, spacing, rg_threads, &label, &blob,
                        ) {
                            Ok(shared) => {
                                eprintln!(
                                    "seekable gzip-rapidgzip (imported {fmt}): {} ({} uncompressed bytes, {} checkpoints, -P rapidgzip-gzip:{})",
                                    label.display(),
                                    shared.size(),
                                    shared.checkpoint_count(),
                                    rg_threads
                                );
                                Ok(shared)
                            }
                            Err(e) => {
                                if o.read_only_index { return Err(prepared_seek_error(ip, "rapidgzip import", e)); }
                                eprintln!(
                                    "info: rapidgzip {fmt} import failed ({e}); rebuilding seek index"
                                );
                                let reopen_fn = reopen_opt.take().ok_or_else(|| {
                                    "internal: reopen already consumed".to_string()
                                })?;
                                let fresh = reopen_fn()?;
                                ratarmount_compress::SharedRapidgzip::open_with_threads_from_reader(
                                    fresh, spacing, rg_threads, &label,
                                )
                                .map_err(|e| e.to_string())
                            }
                        }
                    } else {
                        ratarmount_compress::SharedRapidgzip::open_with_threads_from_reader(
                            range, spacing, rg_threads, &label,
                        )
                        .map_err(|e| e.to_string())
                    };

                match rg_result {
                    Ok(shared) => {
                        let body: Arc<dyn SeekableBody> = shared.clone();
                        let src = open_from_seekable_body(
                            &label,
                            body,
                            ip,
                            &o,
                            recreate,
                            "gzip-rapidgzip",
                        )?;
                        persist_rapidgzip_index_blob(shared.as_ref(), ip, &o);
                        return Ok(Some((label, src)));
                    }
                    Err(e) => {
                        if o.read_only_index {
                            return Err(e);
                        }
                        eprintln!(
                            "info: rapidgzip gzip open failed ({e}); falling back to G3 seekable gzip"
                        );
                        let reopen_fn = reopen_opt.take().ok_or_else(|| {
                            format!(
                                "rapidgzip gzip open failed and no {transport} Range reopen left: {e}"
                            )
                        })?;
                        range = reopen_fn()?;
                    }
                }
            }

            // Prefer RGZI/GZIDX import; on failure rebuild with a fresh Range handle.
            let gzip = if load_gzip_index_blob(ip, Some(&label), recreate, &o)?.is_some() {
                match try_open_gzip_imported_from_reader(
                    range, &label, spacing, threads, ip, recreate, &o,
                )? {
                    Some(g) => g,
                    None => {
                        let reopen_fn = reopen_opt
                            .take()
                            .ok_or_else(|| "internal: reopen already consumed".to_string())?;
                        let fresh = reopen_fn()?;
                        open_gzip_rebuilt_from_reader(fresh, &label, spacing, threads)?
                    }
                }
            } else {
                open_gzip_rebuilt_from_reader(range, &label, spacing, threads)?
            };
            let is_tar = name_suggests_compressed_tar(&label)
                || body_looks_like_tar_gzip(&gzip).unwrap_or(false);
            if is_tar {
                let src = open_tar_gzip(&label, Arc::clone(&gzip), ip, &o, recreate)?;
                persist_gzip_index_blob(&gzip, ip, &o);
                return Ok(Some((label, Arc::new(src))));
            }
            // Plain .gz: formats / single-file over seekable body (no materialize).
            // Persist RGZI so warm Range remount can import (create index shell if needed).
            let body: Arc<dyn SeekableBody> = gzip.clone();
            let src = open_from_seekable_body(&label, body, ip, &o, recreate, "gzip")?;
            persist_gzip_index_blob(&gzip, ip, &o);
            Ok(Some((label, src)))
        }
        "bzip2" => {
            let threads = o.threads_for("bzip2");
            eprintln!(
                "{transport} bzip2: {input} ({range_len} compressed bytes, live Range, -P bzip2:{threads})"
            );
            // Prefer bzip2blocks import; on success skip re-export (FR-9). Keep
            // `reopen` for post-open export only when the map was rebuilt.
            let mut reopen_opt = Some(reopen);
            let mut used_blocks = false;
            let body = if load_bzip2_blocks(ip, Some(&label), recreate, &o)?.is_some() {
                match try_open_bzip2_imported_from_reader(range, &label, threads, ip, recreate, &o)?
                {
                    Some(b) => {
                        used_blocks = true;
                        b
                    }
                    None => {
                        let reopen_fn = reopen_opt
                            .take()
                            .ok_or_else(|| "internal: reopen already consumed".to_string())?;
                        let fresh = reopen_fn()?;
                        open_seekable_bzip2_with_threads_from_reader(fresh, threads, &label)
                            .map_err(|e| e.to_string())?
                    }
                }
            } else {
                open_seekable_bzip2_with_threads_from_reader(range, threads, &label)
                    .map_err(|e| e.to_string())?
            };
            let src = open_from_seekable_body(&label, body, ip, &o, recreate, "bzip2")?;
            if !used_blocks {
                if let Some(reopen_fn) = reopen_opt {
                    if o.write_index && !o.read_only_index && !o.index_in_memory {
                        if let Some(ipath) = ip {
                            if ipath.exists() {
                                match reopen_fn() {
                                    Ok(mut fresh) => {
                                        match export_bzip2_blocks_from_reader(&mut fresh) {
                                            Ok(blocks) => store_bzip2_blocks_in_index(
                                                &blocks,
                                                ip,
                                                Some(&label),
                                                &o,
                                            ),
                                            Err(e) => {
                                                eprintln!("info: could not export bzip2blocks: {e}")
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!(
                                            "info: could not reopen stream for bzip2blocks: {e}"
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(Some((label, src)))
        }
        "xz" => {
            let threads = o.threads_for("xz");
            eprintln!(
                "{transport} xz: {input} ({range_len} compressed bytes, live Range, -P xz:{threads})"
            );
            let body = open_seekable_xz_with_threads_from_reader(range, threads, &label)
                .map_err(|e| e.to_string())?;
            let src = open_from_seekable_body(&label, body, ip, &o, recreate, "xz")?;
            Ok(Some((label, src)))
        }
        "zstd" => {
            let threads = o.threads_for("zstd");
            eprintln!(
                "{transport} zstd: {input} ({range_len} compressed bytes, live Range, -P zstd:{threads})"
            );
            // Prefer zstdblocks import; on success skip re-export (FR-9). Keep
            // `reopen` for post-open export only when the map was rebuilt.
            let mut reopen_opt = Some(reopen);
            let mut used_blocks = false;
            let body = if load_zstd_blocks(ip, Some(&label), recreate, &o)?.is_some() {
                match try_open_zstd_imported_from_reader(range, &label, threads, ip, recreate, &o)?
                {
                    Some(b) => {
                        used_blocks = true;
                        b
                    }
                    None => {
                        let reopen_fn = reopen_opt
                            .take()
                            .ok_or_else(|| "internal: reopen already consumed".to_string())?;
                        let fresh = reopen_fn()?;
                        open_seekable_zstd_with_threads_from_reader(fresh, threads, &label)
                            .map_err(|e| e.to_string())?
                    }
                }
            } else {
                open_seekable_zstd_with_threads_from_reader(range, threads, &label)
                    .map_err(|e| e.to_string())?
            };
            let src = open_from_seekable_body(&label, body, ip, &o, recreate, "zstd")?;
            // Best-effort export via a fresh Range handle when still available
            // and we rebuilt (cold open / import miss).
            if !used_blocks {
                if let Some(reopen_fn) = reopen_opt {
                    if o.write_index && !o.read_only_index && !o.index_in_memory {
                        if let Some(ipath) = ip {
                            if ipath.exists() {
                                match reopen_fn() {
                                    Ok(mut fresh) => {
                                        match export_zstd_blocks_from_reader(&mut fresh) {
                                            Ok(blocks) => store_zstd_blocks_in_index(
                                                &blocks,
                                                ip,
                                                Some(&label),
                                                &o,
                                            ),
                                            Err(e) => {
                                                eprintln!("info: could not export zstdblocks: {e}")
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!(
                                            "info: could not reopen stream for zstdblocks: {e}"
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(Some((label, src)))
        }
        _ => {
            eprintln!(
                "info: {transport} for {input} is not TAR/ZIP/gzip/bzip2/xz/zstd; materializing"
            );
            Ok(None)
        }
    }
}

fn probe_archive_magic(magic: &[u8]) -> &'static str {
    // Outer compression first (remote .tar.gz / .bz2 / .xz / .zst)
    if magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return "gzip";
    }
    if magic.len() >= 3 && &magic[..3] == b"BZh" {
        return "bzip2";
    }
    // xz: FD 37 7A 58 5A 00
    if magic.len() >= 6
        && magic[0] == 0xfd
        && magic[1] == 0x37
        && magic[2] == 0x7a
        && magic[3] == 0x58
        && magic[4] == 0x5a
        && magic[5] == 0x00
    {
        return "xz";
    }
    // zstd frame magic
    if magic.len() >= 4
        && magic[0] == 0x28
        && magic[1] == 0xb5
        && magic[2] == 0x2f
        && magic[3] == 0xfd
    {
        return "zstd";
    }
    // ustar at offset 257
    if magic.len() >= 262 && &magic[257..262] == b"ustar" {
        return "tar";
    }
    // GNU tar old magic
    if magic.len() >= 265 && &magic[257..263] == b"ustar " {
        return "tar";
    }
    // Empty / sparse TAR often still has null blocks — check for tar-like name + mode digits
    if magic.len() >= 100 {
        // crude: many tars have spaces/nulls in name and octal mode at 100
        let mode = &magic[100..108.min(magic.len())];
        if mode
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b' ' || *b == 0)
            && magic.iter().take(20).any(|b| b.is_ascii_graphic())
            && magic.get(257).copied().unwrap_or(0) == 0
        {
            // could be pre-POSIX tar without ustar; leave to path open after materialize
        }
    }
    if magic.len() >= 4 && &magic[0..2] == b"PK" {
        // Local file header / EOCD
        return "zip";
    }
    "other"
}

/// Peek whether a seekable gzip body starts with a TAR stream.
fn body_looks_like_tar_gzip(gzip: &SharedSeekableGzip) -> Result<bool, String> {
    let mut r = gzip.reader().map_err(|e| e.to_string())?;
    use std::io::Read;
    let mut hdr = [0u8; 512];
    let n = r.read(&mut hdr).map_err(|e| e.to_string())?;
    if n < 262 {
        return Ok(false);
    }
    Ok(&hdr[257..262] == b"ustar" || (n >= 265 && &hdr[257..263] == b"ustar "))
}

/// Build final mount source from one or more inputs (local paths or URLs).
#[allow(dead_code)]
pub fn build_mount_source(
    paths: &[PathBuf],
    options: &mut OpenOptions,
    recreate: bool,
    recursive: bool,
) -> Result<MountBundle, String> {
    build_mount_source_ex(
        paths,
        options,
        recreate,
        CompositingOptions {
            recursive,
            lazy: false,
            file_versions: true,
            prefix: None,
            strip_recursive_extension: false,
            transform_recursive: None,
            transform: None,
            disable_union_mount: false,
            recursive_extensions: None,
            union_cache: UnionMountOptions::default(),
            parallel_nested_threads: 0, // auto
        },
    )
}

/// Build with full compositing knobs (versions, prefix, lazy).
pub fn build_mount_source_ex(
    paths: &[PathBuf],
    options: &mut OpenOptions,
    recreate: bool,
    comp: CompositingOptions,
) -> Result<MountBundle, String> {
    build_mount_source_with_bindings(paths, options, recreate, comp, SourceBindings::default())
}

fn input_is_git(path: &Path, options: &OpenOptions) -> bool {
    #[cfg(feature = "git")]
    {
        if path.to_string_lossy().starts_with("git://") {
            return true;
        }
        if ratarmount_remote::is_remote_url(&path.to_string_lossy()) {
            return false;
        }
        let inline = ratarmount_formats_git::split_inline_reference(path);
        let git_path = inline.as_ref().map_or(path, |(p, _)| p.as_path());
        inline.is_some()
            || (git_path.is_dir()
                && looks_like_git(git_path)
                && (options.git
                    || options.git_ref.is_some()
                    || git_path.file_name().is_some_and(|name| name == ".git")
                    || git_path.join("HEAD").is_file()
                    || std::env::var_os("RATARMOUNT_FORCE_GIT").is_some()))
    }
    #[cfg(not(feature = "git"))]
    {
        let _ = (path, options);
        false
    }
}

/// Sources placed before the global file-version and prefix layers.
#[derive(Default)]
pub struct SourceBindings {
    /// Applied after positional inputs, in this order (later sources win).
    pub binds: Vec<SourceBind>,
    /// Already opened root sources, e.g. a lazy corpus. They precede positional inputs.
    pub sources: Vec<DeclaredSource>,
}

/// An already opened root source and what its caller says it is. A declared
/// source has no opener to ask: the caller built it and names what it built
/// (a small, stated exception to "the factory reports the kind").
pub struct DeclaredSource {
    pub src: Arc<dyn MountSource>,
    pub kind: ServedKind,
    /// `None` for a corpus, which has no single location.
    pub location: Option<ServedLocation>,
    /// Human label (the rolling series' active generation).
    pub label: String,
}

/// Build a union with per-source mount paths. Explicit binds take precedence
/// over `disable_union_mount`'s inferred basename prefixes.
pub fn build_mount_source_with_bindings(
    paths: &[PathBuf],
    options: &mut OpenOptions,
    recreate: bool,
    comp: CompositingOptions,
    bindings: SourceBindings,
) -> Result<MountBundle, String> {
    if options.read_only_index
        && (options.index_in_memory
            || options.index_compact_only
            || options.index_file_path.as_deref()
                == Some(Path::new(ratarmount_index::MEMORY_INDEX)))
    {
        return Err("--no-recreate-index requires a prepared on-disk index; top-level memory/compact fallback is forbidden".into());
    }
    for bind in &bindings.binds {
        ratarmount_compositing::validate_mount_path(&bind.mount_path)?;
        if bind.source.is_empty() {
            return Err("bind source must not be empty".into());
        }
    }
    let inputs: Vec<(PathBuf, Option<&str>)> = paths
        .iter()
        .cloned()
        .map(|p| (p, None))
        .chain(
            bindings
                .binds
                .iter()
                .map(|b| (PathBuf::from(&b.source), Some(b.mount_path.as_str()))),
        )
        .collect();
    let source_count = inputs.len() + bindings.sources.len();
    let git_inputs: Vec<bool> = inputs
        .iter()
        .map(|(p, _)| input_is_git(p, options))
        .collect();
    if options.git_synthetic_head
        && (git_inputs.iter().filter(|&&git| git).count() != 1 || !bindings.sources.is_empty())
    {
        return Err("--git-synthetic-head requires exactly one Git source (a local Git repository); multiple Git sources are not supported".into());
    }
    if source_count == 1
        && inputs
            .first()
            .is_some_and(|(p, _)| ratarmount_remote::is_remote_url(&p.to_string_lossy()))
        && (options.git || options.git_ref.is_some() || options.git_prefix.is_some())
    {
        return Err("Git options require a local Git repository".into());
    }
    if source_count > 1
        && !git_inputs.iter().any(|&git| git)
        && (options.git || options.git_ref.is_some() || options.git_prefix.is_some())
    {
        return Err("Git options require a local Git repository".into());
    }
    if source_count == 0 {
        return Err("no input paths".into());
    }
    let ext_set: RecursiveExtSet = comp
        .recursive_extensions
        .as_deref()
        .map(parse_recursive_extensions)
        .unwrap_or_default();
    #[cfg(feature = "tensors")]
    let ext_set = {
        let mut ext_set = ext_set;
        // Tensor containers join the archive category without widening explicit
        // suffix selections such as `--recursive-extensions .tar`.
        if comp.recursive_extensions.as_deref().is_none_or(|spec| {
            spec.split(',')
                .any(|token| matches!(token.trim(), "/archive" | "/all"))
        }) {
            for suffix in [".safetensors", ".gguf"] {
                if !ext_set.suffixes.iter().any(|entry| entry == suffix) {
                    ext_set.suffixes.push(suffix.to_string());
                }
            }
        }
        ext_set
    };
    let mut sources = Vec::new();
    // `inputs[0]` wins over a declared source when both exist.
    let mut served: Option<Served> = if inputs.is_empty() {
        bindings.sources.first().map(|declared| Served {
            kind: declared.kind.clone(),
            location: declared.location.clone(),
            index: IndexProvenance::None,
            sidecar_candidate: None,
            fetched: false,
        })
    } else {
        None
    };
    for declared in bindings.sources {
        let src = declared.src;
        sources.push(apply_compositing(
            src,
            options,
            &comp,
            &ext_set,
            source_count,
            "corpus",
            Path::new(""),
            None,
        )?);
    }
    let mut remotes = Vec::new();
    let mut prepared_artifacts = Vec::new();
    let mut local_extent = None;
    // Per-input clone of the CLI options. `read_only_index` may clear write
    // flags on that clone only. A discovered `index_file_path` is copied back
    // onto `options` (the value `spawn_interval_commits` clones). Do not inject
    // one input's sidecar into the next input's clone.
    let cli_opts = options.clone();
    for (position, ((p, mount_path), is_git)) in inputs.iter().zip(git_inputs).enumerate() {
        let input = p.to_string_lossy();
        // Do not force a default index path here — `open_path` resolves via folders / :memory:.
        let mut opts = cli_opts.clone();
        // Git selectors apply to Git inputs only when mixed with an image/archive.
        if !is_git && source_count > 1 {
            opts.git = false;
            opts.git_ref = None;
            opts.git_prefix = None;
            opts.git_synthetic_head = false;
        }
        let mut input_comp = comp.clone();
        if mount_path.is_some() {
            input_comp.disable_union_mount = false;
        }
        if opts.read_only_index {
            opts.write_index = false;
            opts.clear_index_cache = false;
        }
        let recreate_src = recreate && !opts.read_only_index;

        // Dropbox folders: browse via API (list + download-on-open). Files fall through.
        if let Some(ms) = remote_open::try_open_dropbox_folder(input.as_ref())? {
            if position == 0 {
                served = Some(Served {
                    kind: ServedKind::Folder,
                    location: Some(ServedLocation::Remote(input.to_string())),
                    index: IndexProvenance::None,
                    sidecar_candidate: None,
                    fetched: false,
                });
            }
            let src = apply_compositing(
                ms,
                &opts,
                &input_comp,
                &ext_set,
                source_count,
                "dropbox",
                Path::new(""),
                None,
            )?;
            sources.push(match mount_path {
                Some(prefix) => {
                    Arc::new(PrefixMountSource::new(prefix, src)) as Arc<dyn MountSource>
                }
                None => src,
            });
            continue;
        }

        let remote = ratarmount_remote::is_remote_url(&input);
        let mut folder_opener = None;
        let (local_path, mut src, input_served) = if remote {
            let opened = remote_open::open_remote_input_with_nested(
                input.as_ref(),
                &mut opts,
                recreate_src,
                &mut remotes,
                &mut folder_opener,
            )?;
            let served = served_from_remote(&input, &opened);
            if let Some(artifact) = &opened.actual_artifact {
                if !prepared_artifacts.contains(artifact) {
                    prepared_artifacts.push(artifact.clone());
                }
            }
            (opened.path, opened.source, served)
        } else {
            let local_path = p.clone();
            let mut plain_tar = false;
            let opened = open_path_impl(&local_path, &opts, recreate_src, true, &mut plain_tar)?;
            if let Some(artifact) = &opened.actual_artifact {
                if !prepared_artifacts.contains(artifact) {
                    prepared_artifacts.push(artifact.clone());
                }
            }
            let input_served = Served {
                kind: opened.kind,
                location: Some(ServedLocation::Local(opened.location)),
                index: index_provenance(&opened.index),
                sidecar_candidate: opened.index.sidecar_candidate.clone(),
                fetched: false,
            };
            let src = opened.source;
            if let Some(kind) = opened.local_extent {
                if source_count == 1
                    && mount_path.is_none()
                    && !comp.recursive
                    && comp.transform.is_none()
                    && comp.prefix.as_deref().is_none_or(str::is_empty)
                {
                    if let Ok(path) = std::fs::canonicalize(&local_path) {
                        local_extent = Some(LocalExtentBacking { kind, path });
                    }
                }
            }
            (local_path, src, input_served)
        };
        if position == 0 {
            served = Some(input_served);
        }
        if remote && options.index_file_path.is_none() {
            if let Some(path) = opts.index_file_path.clone() {
                options.index_file_path = Some(path);
            }
        }

        let folder_hint = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("source");
        src = apply_compositing(
            src,
            &opts,
            &input_comp,
            &ext_set,
            source_count,
            folder_hint,
            &local_path,
            folder_opener,
        )?;
        sources.push(match mount_path {
            Some(prefix) => Arc::new(PrefixMountSource::new(prefix, src)) as Arc<dyn MountSource>,
            None => src,
        });
    }
    let mut source = if sources.len() == 1 {
        sources.pop().unwrap()
    } else {
        Arc::new(UnionMountSource::new_with_options(
            sources,
            comp.union_cache.clone(),
        ))
    };
    if comp.file_versions {
        source = Arc::new(FileVersionLayer::new(source));
    }
    if let Some(ref p) = comp.prefix {
        if !p.is_empty() {
            source = Arc::new(PrefixMountSource::new(p, source));
        }
    }
    Ok(MountBundle {
        source,
        served,
        local_extent,
        prepared_artifacts,
        _remotes: remotes,
    })
}

/// The index an open selected, as the token records it.
/// What a remote open served, for the base-identity token. A body that is a
/// plain local path (`file://`) is `Local`; everything else, including a body
/// downloaded to a temporary copy (ssh, webdav, smb, ftp, ...) and a torrent
/// whose "path" is `torrent:<infohash>`, is `Remote` at the typed location.
fn served_from_remote(input: &str, opened: &remote_open::RemoteOpened) -> Served {
    let location = if opened.local {
        ServedLocation::Local(opened.path.clone())
    } else {
        ServedLocation::Remote(input.to_string())
    };
    Served {
        kind: opened.kind.clone(),
        location: Some(location),
        index: index_provenance(&opened.index),
        sidecar_candidate: opened.index.sidecar_candidate.clone(),
        fetched: opened.fetched,
    }
}

fn index_provenance(used: &IndexUsed) -> IndexProvenance {
    match (used.location.as_path(), &used.discovered_from) {
        (Some(path), Some(from)) => IndexProvenance::Discovered {
            path: path.to_path_buf(),
            from: from.clone(),
        },
        (Some(path), None) => IndexProvenance::Local(path.to_path_buf()),
        (None, _) => IndexProvenance::None,
    }
}

fn strip_source_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for suf in [
        ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar", ".tgz", ".zip", ".7z", ".rar",
    ] {
        if lower.ends_with(suf) && name.len() > suf.len() {
            return name[..name.len() - suf.len()].to_string();
        }
    }
    name.to_string()
}

#[cfg(test)]
#[path = "../../test-harness/sevenzip_fixture.rs"]
mod sevenzip_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};
    use std::process::Command;

    /// Regression: #320 through the factory and payload cache (the FUSE xattr
    /// and open path): solid 7z members report their own `user.hash.sha256`,
    /// and a stale shared-slot digest from an older build is not reported, so a
    /// same-size sibling's cached bytes are never served for a member.
    #[test]
    fn regression_320_solid_7z_hashes_through_factory_and_payload_cache() {
        let members: [(&str, &[u8]); 3] = [
            ("b.txt", b"second file\n"),
            ("c.txt", b"third member\n"),
            ("text.txt", b"content hash\n"),
        ];
        assert_eq!(members[1].1.len(), members[2].1.len());
        let dir = tempfile::tempdir().unwrap();
        let hashed = dir.path().join("hashed.7z");
        let stale = dir.path().join("stale.7z");
        for path in [&hashed, &stale] {
            std::fs::write(
                path,
                super::sevenzip_fixture::copy_7z_fixture(&members, true),
            )
            .unwrap();
        }
        let with_hashes = OpenOptions {
            hashes: vec!["sha256".into()],
            ..OpenOptions::default()
        };
        let source = open_path(&hashed, &with_hashes, true).unwrap();
        for (name, body) in members {
            let fi = source.lookup(&format!("/{name}"), 0).unwrap();
            assert_eq!(
                source.get_xattr(&fi, "user.hash.sha256"),
                Some(ratarmount_index::sha256_hex(body).into_bytes()),
                "{name}"
            );
            assert_eq!(source.list_xattr(&fi), vec!["user.hash.sha256".to_string()]);
        }
        drop(source);
        let warm = open_path(&hashed, &OpenOptions::default(), false).unwrap();
        for (name, body) in members {
            let fi = warm.lookup(&format!("/{name}"), 0).unwrap();
            assert_eq!(
                warm.get_xattr(&fi, "user.hash.sha256"),
                Some(ratarmount_index::sha256_hex(body).into_bytes()),
                "{name} warm"
            );
        }
        drop(warm);

        // Older index: the last member's digest under the shared pack offset.
        let source = open_path(&stale, &OpenOptions::default(), true).unwrap();
        let fi = source.lookup("/text.txt", 0).unwrap();
        let pack = fi
            .userdata
            .iter()
            .find_map(|u| match u {
                ratarmount_core::UserData::Tar(t) => t.offsetheader,
                _ => None,
            })
            .unwrap() as i64;
        drop(source);
        let sidecar = dir.path().join("stale.7z.index.sqlite");
        let index = ratarmount_index::SqliteIndex::open_writable(&sidecar).unwrap();
        let text_sha = ratarmount_index::sha256_hex(members[2].1);
        index
            .insert_xattr(pack, "user.hash.sha256", text_sha.as_bytes())
            .unwrap();
        index.wal_checkpoint_truncate().unwrap();
        drop(index);

        let cache = ratarmount_index::PayloadCache::with_dir(
            dir.path().join("payload"),
            Some(1 << 20),
            1 << 20,
        );
        cache
            .get_or_fill(&text_sha, members[2].1.len() as u64, || {
                Ok(std::io::Cursor::new(members[2].1.to_vec()))
            })
            .unwrap();
        let inner = open_path(&stale, &OpenOptions::default(), false).unwrap();
        let layer = ratarmount_compositing::PayloadCacheLayer::new(inner, cache);
        for (name, body) in members {
            let fi = layer.lookup(&format!("/{name}"), 0).unwrap();
            assert!(layer.get_xattr(&fi, "user.hash.sha256").is_none(), "{name}");
            let mut got = Vec::new();
            layer.open(&fi, 0).unwrap().read_to_end(&mut got).unwrap();
            assert_eq!(
                got, body,
                "{name} must not be served a sibling's cached bytes"
            );
        }
    }

    /// Regression: #102, a factory `eprintln!` (`could not load index;
    /// rebuilding`) panicked (exit 101) once stdout/stderr had no reader.
    /// The rebuild then prints the tar offset-dictionary lines.
    #[cfg(target_os = "linux")]
    #[test]
    fn factory_prints_survive_dead_stdout() {
        use std::os::fd::AsRawFd;
        const CHILD_ENV: &str = "RATARMOUNT_SESSION_QUIET_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            let dir = tempfile::tempdir().unwrap();
            let tar_path = dir.path().join("t.tar");
            {
                let mut f = std::fs::File::create(&tar_path).unwrap();
                ratarmount_formats_tar::write_ustar_members(
                    &mut f,
                    &[ratarmount_formats_tar::UstarMember {
                        xattrs: &[],
                        path: "hello.txt",
                        payload: ratarmount_formats_tar::UstarPayload::File {
                            bytes: b"hello world\n",
                        },
                        mode: 0o644,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                    }],
                )
                .unwrap();
                ratarmount_formats_tar::write_tar_eof(&mut f).unwrap();
            }
            let idx = dir.path().join("bad.index.sqlite");
            std::fs::write(&idx, b"not a sqlite database").unwrap();
            let (r1, w1) = std::io::pipe().unwrap();
            let (r2, w2) = std::io::pipe().unwrap();
            drop((r1, r2));
            let ok =
                unsafe { libc::dup2(w1.as_raw_fd(), 1) == 1 && libc::dup2(w2.as_raw_fd(), 2) == 2 };
            if !ok {
                drop(dir);
                std::process::exit(3);
            }
            drop((w1, w2));
            let mut mat = None;
            let code = match open_tar(
                &tar_path,
                &tar_path,
                Some(&idx),
                &OpenOptions::default(),
                false,
                &mut mat,
            ) {
                Ok(_) => 0,
                Err(_) => 4,
            };
            drop(dir);
            std::process::exit(code);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD_ENV, "1")
            .args([
                "factory::tests::factory_prints_survive_dead_stdout",
                "--exact",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "child stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("running 1 test"),
            "child must have run the test"
        );
    }

    /// Plain 1-file TAR for B-119 index-minimum-file-count regression tests.
    fn make_tiny_plain_tar(dir: &Path) -> PathBuf {
        let data = dir.join("data-plain");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("hello.txt"), b"hello world\n").expect("write");
        let tar_path = dir.join("tiny-plain.tar");
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&data)
            .arg("hello.txt")
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -cf failed");
        tar_path
    }

    fn make_tiny_tar_gz(dir: &Path) -> PathBuf {
        let data = dir.join("data");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("hello.txt"), b"hello world\n").expect("write");
        let tar_gz = dir.join("tiny.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&tar_gz)
            .arg("-C")
            .arg(&data)
            .arg("hello.txt")
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -czf failed");
        tar_gz
    }

    /// Regression: Dec 31 1969-style silent wrong data class — warm `*.index.sqlite` reuse
    /// without archive fingerprint. After replacing the archive in place (size/mtime
    /// change), remount with the existing index path must rebuild and serve **new** bytes.
    #[test]
    fn warm_index_rebuilds_when_archive_size_or_mtime_changes() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data-swap");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("hello.txt"), b"content-v1\n").expect("write v1");
        let archive = dir.path().join("swap.tar");
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&archive)
            .arg("-C")
            .arg(&data)
            .arg("hello.txt")
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -cf v1 failed");

        let index = dir.path().join("swap.tar.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            write_index: true,
            index_minimum_file_count: 0,
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold open");
        let info = src.lookup("/hello.txt", 0).expect("lookup v1");
        let mut buf = Vec::new();
        src.open(&info, 0)
            .expect("open v1")
            .read_to_end(&mut buf)
            .expect("read v1");
        assert_eq!(buf, b"content-v1\n");
        drop(src);
        assert!(index.exists() && std::fs::metadata(&index).unwrap().len() > 0);

        // Overwrite archive at the same path with different content (size changes).
        std::fs::write(data.join("hello.txt"), b"content-v2-longer\n").expect("write v2");
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&archive)
            .arg("-C")
            .arg(&data)
            .arg("hello.txt")
            .status()
            .expect("spawn tar rewrite");
        assert!(status.success(), "tar -cf v2 failed");

        // Warm open: no force-recreate; tarstats mismatch must rebuild the index.
        let src2 = open_path(&archive, &opts, false).expect("warm open after replace");
        let info2 = src2.lookup("/hello.txt", 0).expect("lookup v2");
        let mut buf2 = Vec::new();
        src2.open(&info2, 0)
            .expect("open v2")
            .read_to_end(&mut buf2)
            .expect("read v2");
        assert_eq!(
            buf2,
            b"content-v2-longer\n",
            "must serve new archive data after tarstats mismatch rebuild, got {:?}",
            String::from_utf8_lossy(&buf2)
        );
    }

    /// Regression: B-119 / upstream #119 — small archive must not leave an on-disk index
    /// when `--index-minimum-file-count` is above the member count (even with explicit
    /// `--index-file`). Mount still serves content via the live (unlinked) index.
    #[test]
    fn index_minimum_file_count_skips_small_archive() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_plain_tar(dir.path());
        let index = dir.path().join("forced.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            write_index: true,
            index_minimum_file_count: 1000,
            ..Default::default()
        };
        let src = open_path(&archive, &opts, true).expect("open small tar");
        // Content readable without FUSE.
        let info = src.lookup("/hello.txt", 0).expect("lookup hello.txt");
        let mut r = src.open(&info, 0).expect("open member");
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).expect("read member");
        assert_eq!(buf, b"hello world\n");
        drop(src);
        assert!(
            !index.exists(),
            "expected no on-disk index for small archive with index_minimum_file_count=1000; \
             path still present: {}",
            index.display()
        );
    }

    /// Regression: B-119 — minimum 0 (always allow) or 1 (tiny archive meets threshold)
    /// still writes the index when write_index is true.
    #[test]
    fn index_minimum_file_count_zero_or_one_writes_index() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_plain_tar(dir.path());

        for (min, name) in [(0u64, "min0"), (1u64, "min1")] {
            let index = dir.path().join(format!("{name}.index.sqlite"));
            let opts = OpenOptions {
                index_file_path: Some(index.clone()),
                write_index: true,
                index_minimum_file_count: min,
                ..Default::default()
            };
            let src = open_path(&archive, &opts, true).expect("open");
            drop(src);
            assert!(
                index.exists(),
                "expected on-disk index when index_minimum_file_count={min}"
            );
            let meta = std::fs::metadata(&index).expect("stat index");
            assert!(meta.len() > 0, "index should be non-empty for min={min}");
        }
    }

    /// Sibling auto index next to the archive honors the same minimum gate (B-119).
    #[test]
    fn index_minimum_file_count_skips_sibling_auto_index() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_plain_tar(dir.path());
        // Empty index_folders entry → next to archive.
        let opts = OpenOptions {
            index_file_path: None,
            index_folders: vec![PathBuf::from("")],
            write_index: true,
            index_minimum_file_count: 1000,
            ..Default::default()
        };
        let sibling = {
            let mut p = archive.as_os_str().to_os_string();
            p.push(".index.sqlite");
            PathBuf::from(p)
        };
        let src = open_path(&archive, &opts, true).expect("open");
        drop(src);
        assert!(
            !sibling.exists(),
            "sibling auto index should not remain for small archive"
        );
    }

    fn make_tiny_tar_zst(dir: &Path) -> PathBuf {
        let data = dir.join("data-zst");
        std::fs::create_dir_all(&data).expect("mkdir");
        // Multi-member payload so multi-frame / seek-table export has meaningful pairs.
        std::fs::write(data.join("hello.txt"), b"hello world from zstd\n").expect("write");
        std::fs::write(data.join("pad.bin"), vec![b'x'; 4096]).expect("write pad");
        let tar_path = dir.join("tiny.tar");
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&data)
            .args(["hello.txt", "pad.bin"])
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -cf failed");
        let tar_zst = dir.join("tiny.tar.zst");
        // Compress as multi-frame when possible (frame size small → multiple frames).
        // Skip when `zstd` is not on PATH (e.g. stock macOS CI without brew zstd).
        let Ok(status) = Command::new("zstd")
            .args(["-f", "-19", "--stream-size=1024", "-o"])
            .arg(&tar_zst)
            .arg(&tar_path)
            .status()
        else {
            // Caller tests that need this fixture should skip when missing.
            return PathBuf::new();
        };
        if !status.success() {
            // Older zstd without --stream-size: plain compress still yields exportable map.
            let Ok(status) = Command::new("zstd")
                .args(["-f", "-o"])
                .arg(&tar_zst)
                .arg(&tar_path)
                .status()
            else {
                return PathBuf::new();
            };
            if !status.success() {
                return PathBuf::new();
            }
        }
        tar_zst
    }

    /// Patterned payload spanning >1 bzip2 block at compression level 1 (100 KiB).
    fn multi_block_bz2_payload() -> Vec<u8> {
        let mut data = Vec::with_capacity(350_000);
        for i in 0..350_000u32 {
            data.push(((i / 17) % 251) as u8);
        }
        data
    }

    fn make_tiny_tar_bz2(dir: &Path) -> PathBuf {
        let data = dir.join("data-bz2");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("hello.txt"), b"hello world from bzip2\n").expect("write");
        // Multi-block: level-1 bzip2 uses 100 KiB blocks; pad must exceed one block.
        std::fs::write(data.join("pad.bin"), multi_block_bz2_payload()).expect("write pad");
        let tar_path = dir.join("tiny-bz2.tar");
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&data)
            .args(["hello.txt", "pad.bin"])
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -cf failed");
        let tar_bz2 = dir.join("tiny.tar.bz2");
        // `-1` → 100 KiB blocks so export_bzip2_blocks sees a multi-block map.
        let Ok(out) = std::fs::File::create(&tar_bz2) else {
            return PathBuf::new();
        };
        let Ok(status) = Command::new("bzip2")
            .args(["-1", "-k", "-f", "-c"])
            .arg(&tar_path)
            .stdout(out)
            .status()
        else {
            return PathBuf::new();
        };
        if !status.success() {
            return PathBuf::new();
        }
        tar_bz2
    }

    /// Plain multi-frame `.zst` (not TAR) for side-table wire on plain compress open.
    fn make_plain_multi_zst(dir: &Path) -> PathBuf {
        let plain = dir.join("plain.txt");
        std::fs::write(&plain, vec![b'z'; 8192]).expect("write plain");
        let zst = dir.join("plain.txt.zst");
        let Ok(status) = Command::new("zstd")
            .args(["-f", "--stream-size=1024", "-o"])
            .arg(&zst)
            .arg(&plain)
            .status()
        else {
            return PathBuf::new();
        };
        if !status.success() {
            let Ok(status) = Command::new("zstd")
                .args(["-f", "-o"])
                .arg(&zst)
                .arg(&plain)
                .status()
            else {
                return PathBuf::new();
            };
            if !status.success() {
                return PathBuf::new();
            }
        }
        zst
    }

    fn make_plain_bz2(dir: &Path) -> PathBuf {
        let plain = dir.join("plain-bz2.txt");
        // Patterned multi-block payload (not zeros — zeros collapse to one tiny block).
        std::fs::write(&plain, multi_block_bz2_payload()).expect("write plain");
        let bz2 = dir.join("plain-bz2.txt.bz2");
        let Ok(out) = std::fs::File::create(&bz2) else {
            return PathBuf::new();
        };
        let Ok(status) = Command::new("bzip2")
            .args(["-1", "-k", "-f", "-c"])
            .arg(&plain)
            .stdout(out)
            .status()
        else {
            return PathBuf::new();
        };
        if !status.success() {
            return PathBuf::new();
        }
        bz2
    }

    #[test]
    fn probe_magic_detects_gzip_and_zip() {
        assert_eq!(probe_archive_magic(&[0x1f, 0x8b, 0x08]), "gzip");
        assert_eq!(probe_archive_magic(b"BZh91"), "bzip2");
        assert_eq!(probe_archive_magic(b"PK\x03\x04"), "zip");
        assert_eq!(probe_archive_magic(b"not-an-archive"), "other");
    }

    #[test]
    fn gzip_rgzi_blob_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_gz(dir.path());
        let index = dir.path().join("tiny.index.sqlite");
        // Tiny spacing so checkpoints are cheap.
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 64 * 1024,
            write_index: true,
            ..Default::default()
        };

        // Cold open: build seek table + TAR index, then store RGZI side blob.
        let src = open_path(&archive, &opts, true).expect("cold open");
        assert_eq!(
            read_all(src.as_ref(), "/hello.txt"),
            b"hello world\n".as_slice()
        );
        drop(src);

        let idx = SqliteIndex::open_read_only(&index).expect("open index");
        let blobs = idx.get_gzip_index_blobs().expect("get blobs");
        assert_eq!(blobs.len(), 1, "expected single gzipindex blob");
        assert!(
            blobs[0].starts_with(b"RGZI"),
            "blob should be Tier C RGZI magic"
        );
        assert!(
            !blobs[0].is_empty(),
            "RGZI blob must be non-empty after cold"
        );
        let stored = blobs[0].clone();
        drop(idx);

        // Side table is loadable and importable without a full spacing rebuild.
        let loaded = try_load_gzip_index_blob(Some(&index), Some(&archive), false)
            .expect("try_load must surface RGZI before warm open");
        assert_eq!(loaded, stored);
        SharedSeekableGzip::open_with_imported_index(&archive, 64 * 1024, 1, &loaded)
            .expect("stored RGZI must open via import path");

        // Warm open: import blob (no full spacing rebuild required for offsets).
        let src2 = open_path(&archive, &opts, false).expect("warm open with import");
        assert_eq!(
            read_all(src2.as_ref(), "/hello.txt"),
            b"hello world\n".as_slice()
        );
        drop(src2);

        let idx2 = SqliteIndex::open_read_only(&index).expect("reopen index");
        let blobs2 = idx2.get_gzip_index_blobs().expect("blobs again");
        assert_eq!(blobs2, vec![stored]);
        // recreate=true must ignore side table for body build.
        assert!(try_load_gzip_index_blob(Some(&index), Some(&archive), true).is_none());
    }

    /// Regression: plain (non-TAR) `.gz` + write_index creates an index shell and
    /// stores RGZI; second open imports the blob (skips full checkpoint rebuild).
    #[test]
    fn plain_gzip_rgzi_blob_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        // SeekableGzip clamps spacing to ≥64 KiB — payload must exceed 2× that for
        // multiple checkpoints (import path is still meaningful with one, but multi
        // proves cold build + export encoded more than the member-start point).
        let mut payload = Vec::new();
        for i in 0..400u32 {
            payload.extend(format!("plain-gz-{i:04}-").repeat(64).into_bytes());
            payload.push(b'\n');
        }
        assert!(
            payload.len() as u64 > 2 * 64 * 1024,
            "payload must exceed 2× min spacing for multi-checkpoint RGZI"
        );
        let plain = dir.path().join("blob.bin");
        std::fs::write(&plain, &payload).expect("write plain");
        let gz = dir.path().join("blob.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let index = dir.path().join("plain.gz.index.sqlite");
        // 64 KiB is the effective floor; passing a smaller value is clamped the same way.
        let spacing = 64 * 1024u64;
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: spacing,
            write_index: true,
            ..Default::default()
        };

        // Cold open: no TAR index — must still create SQLite shell + RGZI side blob.
        let src = open_path(&gz, &opts, true).expect("cold plain .gz");
        assert_eq!(read_all(src.as_ref(), "/blob.bin"), payload);
        drop(src);

        assert!(
            index.exists(),
            "plain .gz cold open with write_index must create index path for RGZI"
        );
        let stored = {
            let idx = SqliteIndex::open_read_only(&index).expect("open index");
            let blobs = idx.get_gzip_index_blobs().expect("get blobs");
            assert_eq!(blobs.len(), 1, "expected single gzipindex blob");
            assert!(
                blobs[0].starts_with(b"RGZI"),
                "blob should be Tier C RGZI magic, got {:?}",
                blobs[0].get(..8)
            );
            assert!(!blobs[0].is_empty());
            blobs[0].clone()
        };

        // Direct import proves warm path can hydrate without spacing rebuild.
        let loaded = try_load_gzip_index_blob(Some(&index), Some(&gz), false)
            .expect("try_load RGZI after plain cold open");
        assert_eq!(loaded, stored);
        let imported = SharedSeekableGzip::open_with_imported_index(&gz, spacing, 1, &loaded)
            .expect("import path must accept stored RGZI");
        assert!(
            imported.checkpoint_count() >= 2,
            "expected multiple checkpoints on multi-block plain .gz, got {}",
            imported.checkpoint_count()
        );

        // Warm open via factory: import + serve full payload + mid seek.
        let src2 = open_path(&gz, &opts, false).expect("warm plain .gz with RGZI import");
        assert_eq!(read_all(src2.as_ref(), "/blob.bin"), payload);
        let mid = payload.len() / 2;
        assert_eq!(
            read_seek_mid(src2.as_ref(), "/blob.bin", mid as u64).as_slice(),
            &payload[mid..]
        );
        drop(src2);

        let blobs2 = SqliteIndex::open_read_only(&index)
            .expect("reopen")
            .get_gzip_index_blobs()
            .expect("blobs");
        assert_eq!(blobs2, vec![stored], "warm remount must keep RGZI blob");
    }

    /// Regression: write_index=false must not leave an RGZI side table on disk.
    #[test]
    fn plain_gzip_rgzi_skipped_when_write_index_false() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"no-rgzi-when-write-index-false\n";
        let plain = dir.path().join("n.txt");
        std::fs::write(&plain, payload).expect("write");
        let gz = dir.path().join("n.txt.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let index = dir.path().join("n.gz.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 16 * 1024,
            write_index: false,
            ..Default::default()
        };
        let src = open_path(&gz, &opts, true).expect("open with write_index=false");
        assert_eq!(read_all(src.as_ref(), "/n.txt"), payload.as_slice());
        drop(src);

        // No shell / no side table: either missing file or empty gzip blobs.
        if index.exists() {
            let blobs = SqliteIndex::open_read_only(&index)
                .expect("ro")
                .get_gzip_index_blobs()
                .unwrap_or_default();
            assert!(
                blobs.is_empty(),
                "write_index=false must not store RGZI, got {} blob(s)",
                blobs.len()
            );
        }
    }

    #[test]
    fn gzip_rgzi_invalid_blob_falls_back_to_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_gz(dir.path());
        let index = dir.path().join("tiny.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 64 * 1024,
            write_index: true,
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold open");
        drop(src);

        // Poison the side table with a non-RGZI payload.
        {
            let idx = SqliteIndex::open_writable(&index).expect("writable");
            idx.set_gzip_index_blob(b"not-a-valid-rgzi-blob")
                .expect("set garbage");
        }

        // Import must fail open; factory falls back to normal checkpoint rebuild.
        let src2 = open_path(&archive, &opts, false).expect("open after invalid blob");
        assert_eq!(
            read_all(src2.as_ref(), "/hello.txt"),
            b"hello world\n".as_slice()
        );
        drop(src2);

        // Rebuild should have rewritten a valid RGZI blob.
        let idx = SqliteIndex::open_read_only(&index).expect("ro");
        let blobs = idx.get_gzip_index_blobs().expect("blobs");
        assert!(!blobs.is_empty());
        assert!(blobs[0].starts_with(b"RGZI"));
    }

    #[test]
    fn gzip_rgzi_memory_index_skips_side_table_path() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_gz(dir.path());
        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 64 * 1024,
            ..Default::default()
        };

        // No on-disk index path → open works; nothing to assert on side tables.
        let src = open_path(&archive, &opts, false).expect("memory index open");
        drop(src);
        // Sibling default index must not be required / created for :memory: path.
        let sibling = archive.with_extension("gz.index.sqlite");
        // default sibling name varies; just ensure open succeeded without panic.
        let _ = sibling;
    }

    #[test]
    fn try_load_gzip_index_blob_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.sqlite");
        assert!(try_load_gzip_index_blob(Some(&missing), None, false).is_none());
        assert!(try_load_gzip_index_blob(None, None, false).is_none());
        assert!(try_load_gzip_index_blob(Some(&missing), None, true).is_none());
    }

    /// Regression: import/persist logs must label blob magic (RGZI vs GZIDX), not hardcode one.
    #[test]
    fn gzip_seek_index_format_label_distinguishes_rgzi_gzidx() {
        assert_eq!(
            gzip_seek_index_format_label(b"RGZI\x01\x00\x00\x00"),
            "RGZI"
        );
        assert_eq!(gzip_seek_index_format_label(b"GZIDX\x01\x00rest"), "GZIDX");
        assert_eq!(
            gzip_seek_index_format_label(b"XXXX-not-an-index"),
            "seek-index"
        );
        assert_eq!(gzip_seek_index_format_label(b""), "seek-index");
        assert_eq!(gzip_seek_index_format_label(GZIP_SEEK_INDEX_MAGIC), "RGZI");
        assert_eq!(
            gzip_seek_index_format_label(INDEXED_GZIP_INDEX_MAGIC),
            "GZIDX"
        );
    }

    #[test]
    fn zstd_blocks_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_zst(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: zstd CLI unavailable");
            return;
        }
        let index = dir.path().join("tiny.zst.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        // Cold open: build frame map + TAR index, then store zstdblocks side table.
        let src = open_path(&archive, &opts, true).expect("cold open");
        drop(src);

        let idx = SqliteIndex::open_read_only(&index).expect("open index");
        let blocks = idx.get_zstd_blocks().expect("get zstdblocks");
        assert!(
            !blocks.is_empty(),
            "expected non-empty zstdblocks after cold open"
        );
        let stored = blocks.clone();
        drop(idx);

        // Warm open: import zstdblocks (no full multi-frame rescan required).
        let src2 = open_path(&archive, &opts, false).expect("warm open with import");
        drop(src2);

        let idx2 = SqliteIndex::open_read_only(&index).expect("reopen index");
        let blocks2 = idx2.get_zstd_blocks().expect("blocks again");
        assert_eq!(blocks2, stored);
    }

    #[test]
    fn zstd_blocks_invalid_map_falls_back_to_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_zst(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: zstd CLI unavailable");
            return;
        }
        let index = dir.path().join("tiny.zst.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold open");
        drop(src);

        // Poison the side table with a non-monotonic / bogus map.
        {
            let idx = SqliteIndex::open_writable(&index).expect("writable");
            // Decreasing compressed offsets must fail import validation.
            idx.set_zstd_blocks(&[(100, 0), (50, 10), (200, 20)])
                .expect("set garbage");
        }

        // Import must fail; factory falls back to normal frame-map rebuild.
        let src2 = open_path(&archive, &opts, false).expect("open after invalid blocks");
        drop(src2);

        // Rebuild should have rewritten a valid (non-empty, sorted) map.
        let idx = SqliteIndex::open_read_only(&index).expect("ro");
        let blocks = idx.get_zstd_blocks().expect("blocks");
        assert!(!blocks.is_empty());
        for w in blocks.windows(2) {
            assert!(w[0].0 <= w[1].0, "blockoffset must be non-decreasing");
        }
    }

    #[test]
    fn zstd_blocks_memory_index_skips_side_table_path() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_zst(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: zstd CLI unavailable");
            return;
        }
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };

        let src = open_path(&archive, &opts, false).expect("memory index open");
        drop(src);
    }

    #[test]
    fn try_load_zstd_blocks_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.sqlite");
        assert!(try_load_zstd_blocks(Some(&missing), None, false).is_none());
        assert!(try_load_zstd_blocks(None, None, false).is_none());
        assert!(try_load_zstd_blocks(Some(&missing), None, true).is_none());
    }

    /// Regression: missing-path `store_zstd_blocks_in_index` publishes dest (WAL on
    /// dest, not `{dest}.tmp.{pid}.{seq}`). Drop without publish would unlink tmp.
    #[test]
    fn regression_store_zstd_blocks_in_index_missing_path_publishes_dest_wal() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("plain.zst.index.sqlite");
        assert!(!dest.exists());
        let dest_wal = {
            let mut s = dest.as_os_str().to_os_string();
            s.push("-wal");
            PathBuf::from(s)
        };
        let opts = OpenOptions {
            write_index: true,
            ..Default::default()
        };
        store_zstd_blocks_in_index(&[(0, 0), (10, 100)], Some(&dest), None, &opts);
        assert!(dest.exists(), "helper must leave a readable sibling");
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            assert!(!name.contains(".tmp."), "leftover tmp companion {name}");
        }
        let idx = SqliteIndex::open_read_only(&dest).expect("open published dest");
        assert_eq!(idx.get_zstd_blocks().unwrap(), vec![(0, 0), (10, 100)]);
        assert!(
            dest_wal.exists(),
            "WAL companion is dest-wal (open of published dest), not tmp-wal"
        );
    }

    #[test]
    fn zstd_blocks_i64_u64_roundtrip_helpers() {
        let u = vec![(0u64, 0u64), (10, 20), (100, 200)];
        let i = zstd_blocks_u64_to_i64(&u).expect("to i64");
        assert_eq!(i, vec![(0i64, 0i64), (10, 20), (100, 200)]);
        let back = zstd_blocks_i64_to_u64(&i).expect("to u64");
        assert_eq!(back, u);

        assert!(zstd_blocks_i64_to_u64(&[(-1, 0)]).is_none());
        assert!(zstd_blocks_u64_to_i64(&[(u64::MAX, 0)]).is_none());
    }

    /// Regression: FR-9 warm open loads `zstdblocks` and skips full frame rescan export.
    #[test]
    fn zstd_blocks_warm_open_uses_side_table_without_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_zst(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: zstd CLI unavailable");
            return;
        }
        let index = dir.path().join("tiny.zst.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold open");
        drop(src);
        let stored = {
            let idx = SqliteIndex::open_read_only(&index).expect("open index");
            let blocks = idx.get_zstd_blocks().expect("get zstdblocks");
            assert!(!blocks.is_empty());
            blocks
        };

        // Mark side table with a sentinel last-row identity: warm open must import,
        // not re-export (re-export would rewrite the same pairs; we assert load works
        // and prefer_blocks path is taken via try_load).
        let loaded =
            try_load_zstd_blocks(Some(&index), Some(&archive), false).expect("load for warm open");
        assert_eq!(
            loaded.len(),
            stored.len(),
            "try_load must surface side table before warm open"
        );

        let src2 = open_path(&archive, &opts, false).expect("warm open with import");
        // MountSource stays usable after import-backed body open.
        let _ = src2.list("/");
        drop(src2);

        let blocks2 = {
            let idx = SqliteIndex::open_read_only(&index).expect("reopen");
            idx.get_zstd_blocks().expect("blocks after warm")
        };
        assert_eq!(blocks2, stored, "warm import must not clobber side table");
        // recreate=true must ignore side table for body build (persist may rewrite).
        assert!(try_load_zstd_blocks(Some(&index), Some(&archive), true).is_none());
    }

    /// Regression (R6-G5, #6): consulting a sidecar's `zstdblocks` /
    /// `bzip2blocks` opened it writable, so a DELETE-journal sidecar gained
    /// WAL files and schema changes from a lookup that only reads.
    #[test]
    fn regression_try_load_blocks_never_writes_the_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_zst(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: zstd CLI unavailable");
            return;
        }
        let index = dir.path().join("tiny.zst.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };
        drop(open_path(&archive, &opts, true).expect("cold open"));
        {
            let conn = rusqlite::Connection::open(&index).unwrap();
            conn.query_row("PRAGMA journal_mode=DELETE", [], |_| Ok(()))
                .unwrap();
        }
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", index.display()));
        }
        let names = || {
            let mut all: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            all.sort();
            all
        };
        let (listing, bytes) = (names(), std::fs::read(&index).unwrap());
        assert!(try_load_zstd_blocks(Some(&index), Some(&archive), false).is_some());
        let _ = try_load_bzip2_blocks(Some(&index), Some(&archive), false);
        assert_eq!(names(), listing, "a lookup created files");
        assert!(std::fs::read(&index).unwrap() == bytes, "sidecar rewritten");
    }

    /// Regression (R6-J4, audit D2-D4): the zstd, bzip2 and gzip block loaders
    /// opened a published WAL sidecar read-only and left `-wal` / `-shm`
    /// beside the archive. (The R6-G5 test above forces DELETE mode.)
    #[test]
    fn regression_blocks_loaders_of_a_wal_sidecar_create_no_side_files() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        {
            let members = [ratarmount_formats_tar::UstarMember {
                path: "f",
                payload: ratarmount_formats_tar::UstarPayload::File { bytes: b"x" },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: &[],
            }];
            let mut file = std::fs::File::create(&archive).unwrap();
            ratarmount_formats_tar::write_ustar_members(&mut file, &members).unwrap();
            ratarmount_formats_tar::write_tar_eof(&mut file).unwrap();
        }
        let index = dir.path().join("a.tar.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };
        drop(open_path(&archive, &opts, true).expect("cold open"));
        let mode: String = rusqlite::Connection::open(&index)
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal", "the published sidecar is a WAL database");
        for suffix in ["-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", index.display()));
        }
        let names = || {
            let mut all: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            all.sort();
            all
        };
        let (listing, bytes) = (names(), std::fs::read(&index).unwrap());
        let _ = try_load_zstd_blocks(Some(&index), Some(&archive), false);
        assert_eq!(names(), listing, "the zstd loader created files");
        let _ = try_load_bzip2_blocks(Some(&index), Some(&archive), false);
        assert_eq!(names(), listing, "the bzip2 loader created files");
        let _ = try_load_gzip_index_blob(Some(&index), Some(&archive), false);
        assert_eq!(names(), listing, "the gzip loader created files");
        assert!(std::fs::read(&index).unwrap() == bytes, "sidecar rewritten");
    }

    /// Regression (R6-H2, B2): a sidecar that cannot be opened and validated
    /// read-only (here an incomplete DELETE-journal database with no index
    /// tables) fell back to a WRITABLE open in the zstd and bzip2 loaders, and
    /// the gzip RGZI loader opened writable first; the writable open switched
    /// the journal mode and created tables before anything was validated. A
    /// lookup that only reads now refuses without touching the file: no bytes
    /// change and no `-wal` / `-shm` / `-journal` file appears.
    #[test]
    fn regression_blocks_loaders_never_write_an_incomplete_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.bin");
        std::fs::write(&archive, b"archive bytes").unwrap();
        let index = dir.path().join("a.bin.index.sqlite");
        {
            let conn = rusqlite::Connection::open(&index).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=DELETE; CREATE TABLE unrelated(x INTEGER); INSERT INTO unrelated VALUES (1);",
            )
            .unwrap();
        }
        let names = || {
            let mut all: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            all.sort();
            all
        };
        let (listing, bytes) = (names(), std::fs::read(&index).unwrap());
        assert!(try_load_zstd_blocks(Some(&index), Some(&archive), false).is_none());
        assert!(try_load_bzip2_blocks(Some(&index), Some(&archive), false).is_none());
        assert!(try_load_gzip_index_blob(Some(&index), Some(&archive), false).is_none());
        assert_eq!(names(), listing, "a lookup created files");
        assert!(
            std::fs::read(&index).unwrap() == bytes,
            "the sidecar was modified"
        );
    }

    /// Regression: FR-9 plain `.zst` also auto-wires `zstdblocks` on open.
    #[test]
    fn zstd_blocks_plain_zst_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_plain_multi_zst(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: zstd CLI unavailable");
            return;
        }
        let index = dir.path().join("plain.zst.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold plain zst");
        drop(src);

        let blocks = {
            let idx = SqliteIndex::open_read_only(&index).expect("index");
            let b = idx.get_zstd_blocks().expect("zstdblocks");
            assert!(
                !b.is_empty(),
                "plain .zst cold open should store zstdblocks"
            );
            b
        };

        let src2 = open_path(&archive, &opts, false).expect("warm plain zst");
        drop(src2);
        let blocks2 = SqliteIndex::open_read_only(&index)
            .expect("index")
            .get_zstd_blocks()
            .expect("blocks");
        assert_eq!(blocks2, blocks);
    }

    #[test]
    fn bzip2_blocks_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_bz2(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: bzip2 CLI unavailable");
            return;
        }
        let index = dir.path().join("tiny.bz2.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        // Cold open: build bit-block map + TAR index, then store bzip2blocks side table.
        let src = open_path(&archive, &opts, true).expect("cold open");
        drop(src);

        let idx = SqliteIndex::open_read_only(&index).expect("open index");
        let blocks = idx.get_bzip2_blocks().expect("get bzip2blocks");
        assert!(
            !blocks.is_empty(),
            "expected non-empty bzip2blocks after cold open"
        );
        let stored = blocks.clone();
        drop(idx);

        // Warm open: import bzip2blocks (no full bit-scan rebuild required).
        let src2 = open_path(&archive, &opts, false).expect("warm open with import");
        drop(src2);

        let idx2 = SqliteIndex::open_read_only(&index).expect("reopen index");
        let blocks2 = idx2.get_bzip2_blocks().expect("blocks again");
        assert_eq!(blocks2, stored);
    }

    /// Regression: corrupt `bzip2blocks` falls back to rebuild and rewrites the table.
    #[test]
    fn bzip2_blocks_invalid_map_falls_back_to_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_bz2(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: bzip2 CLI unavailable");
            return;
        }
        let index = dir.path().join("tiny.bz2.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold open");
        drop(src);

        {
            let idx = SqliteIndex::open_writable(&index).expect("writable");
            // Decreasing bit offsets must fail import validation.
            idx.set_bzip2_blocks(&[(100, 0), (50, 10), (200, 20)])
                .expect("set garbage");
        }

        let src2 = open_path(&archive, &opts, false).expect("open after invalid blocks");
        drop(src2);

        let idx = SqliteIndex::open_read_only(&index).expect("ro");
        let blocks = idx.get_bzip2_blocks().expect("blocks");
        assert!(!blocks.is_empty());
        for w in blocks.windows(2) {
            assert!(w[0].0 <= w[1].0, "blockoffset must be non-decreasing");
        }
    }

    #[test]
    fn bzip2_blocks_memory_index_skips_side_table_path() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_bz2(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: bzip2 CLI unavailable");
            return;
        }
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };

        let src = open_path(&archive, &opts, false).expect("memory index open");
        drop(src);
    }

    #[test]
    fn try_load_bzip2_blocks_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.sqlite");
        assert!(try_load_bzip2_blocks(Some(&missing), None, false).is_none());
        assert!(try_load_bzip2_blocks(None, None, false).is_none());
        assert!(try_load_bzip2_blocks(Some(&missing), None, true).is_none());
    }

    /// Regression: FR-9 plain `.bz2` also auto-wires `bzip2blocks` on open.
    #[test]
    fn bzip2_blocks_plain_bz2_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_plain_bz2(dir.path());
        if archive.as_os_str().is_empty() {
            eprintln!("skip: bzip2 CLI unavailable");
            return;
        }
        let index = dir.path().join("plain.bz2.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            ..Default::default()
        };

        let src = open_path(&archive, &opts, true).expect("cold plain bz2");
        drop(src);

        let blocks = {
            let idx = SqliteIndex::open_read_only(&index).expect("index");
            let b = idx.get_bzip2_blocks().expect("bzip2blocks");
            assert!(
                !b.is_empty(),
                "plain .bz2 cold open should store bzip2blocks"
            );
            b
        };

        let src2 = open_path(&archive, &opts, false).expect("warm plain bz2");
        drop(src2);
        let blocks2 = SqliteIndex::open_read_only(&index)
            .expect("index")
            .get_bzip2_blocks()
            .expect("blocks");
        assert_eq!(blocks2, blocks);
    }

    /// Multi-file `.tar.gz` for nested random-read checks.
    fn make_multi_tar_gz(dir: &Path) -> PathBuf {
        let data = dir.join("tg-data");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("alpha.txt"), b"alpha-payload-line\n").expect("write");
        std::fs::write(
            data.join("beta.txt"),
            b"beta-RANDOM-seek-target-0123456789\n",
        )
        .expect("write");
        let tar_gz = dir.join("inner.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&tar_gz)
            .arg("-C")
            .arg(&data)
            .args(["alpha.txt", "beta.txt"])
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -czf multi failed");
        tar_gz
    }

    /// Shared multi-member plain TAR (alpha/beta) for nested compressed-TAR fixtures.
    fn make_multi_plain_tar(dir: &Path, data_subdir: &str, tar_name: &str) -> PathBuf {
        let data = dir.join(data_subdir);
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("alpha.txt"), b"alpha-payload-line\n").expect("write");
        std::fs::write(
            data.join("beta.txt"),
            b"beta-RANDOM-seek-target-0123456789\n",
        )
        .expect("write");
        let tar_path = dir.join(tar_name);
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&data)
            .args(["alpha.txt", "beta.txt"])
            .status()
            .expect("spawn tar");
        assert!(status.success(), "tar -cf multi failed");
        tar_path
    }

    /// Multi-file `.tar.zst` for nested no-tmp open via `open_nested_reader_fn`.
    /// Returns `None` when `zstd` is missing or fails (caller skips).
    fn make_multi_tar_zst(dir: &Path) -> Option<PathBuf> {
        let tar_path = make_multi_plain_tar(dir, "tzst-data", "inner-zst.tar");
        let tar_zst = dir.join("inner.tar.zst");
        let Ok(status) = Command::new("zstd")
            .args(["-q", "-f", "-o"])
            .arg(&tar_zst)
            .arg(&tar_path)
            .status()
        else {
            return None;
        };
        if !status.success() || !tar_zst.exists() {
            return None;
        }
        Some(tar_zst)
    }

    /// Multi-file `.tar.bz2` for nested no-tmp open via `open_nested_reader_fn`.
    fn make_multi_tar_bz2(dir: &Path) -> Option<PathBuf> {
        let tar_path = make_multi_plain_tar(dir, "tbz-data", "inner-bz2.tar");
        let tar_bz2 = dir.join("inner.tar.bz2");
        let Ok(out) = std::fs::File::create(&tar_bz2) else {
            return None;
        };
        let Ok(status) = Command::new("bzip2")
            .args(["-c"])
            .arg(&tar_path)
            .stdout(out)
            .status()
        else {
            return None;
        };
        if !status.success() || !tar_bz2.exists() {
            return None;
        }
        Some(tar_bz2)
    }

    /// Multi-file `.tar.xz` for nested no-tmp open via `open_nested_reader_fn`.
    fn make_multi_tar_xz(dir: &Path) -> Option<PathBuf> {
        let tar_path = make_multi_plain_tar(dir, "txz-data", "inner-xz.tar");
        let tar_xz = dir.join("inner.tar.xz");
        let Ok(status) = Command::new("xz")
            .args(["-f", "-k", "-T1", "-c"])
            .arg(&tar_path)
            .stdout(std::fs::File::create(&tar_xz).ok()?)
            .status()
        else {
            return None;
        };
        if !status.success() || !tar_xz.exists() {
            return None;
        }
        Some(tar_xz)
    }

    /// Shared asserts for nested multi-member compressed TAR opened from Cursor
    /// (list + full read + mid-member seek; no NamedTempFile in the open path).
    fn assert_nested_multi_tar_from_cursor(label: &str, bytes: Vec<u8>) {
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(std::io::Cursor::new(bytes));
        let inner = opener(boxed, Path::new(label), NestedOpenContext::default()).unwrap_or_else(|e| {
            panic!("nested {label} open_nested_reader_fn from Cursor must succeed without temp spool: {e}")
        });
        assert_eq!(
            read_all(inner.as_ref(), "/alpha.txt"),
            b"alpha-payload-line\n"
        );
        let beta = read_all(inner.as_ref(), "/beta.txt");
        assert_eq!(beta, b"beta-RANDOM-seek-target-0123456789\n");
        let mid = read_seek_mid(inner.as_ref(), "/beta.txt", 5);
        assert_eq!(mid.as_slice(), &beta[5..]);
    }

    fn make_multi_zip(dir: &Path) -> PathBuf {
        let data = dir.join("zip-data");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("one.txt"), b"zip-one-contents\n").expect("write");
        std::fs::write(data.join("two.txt"), b"zip-two-SEEK-ME-abcdef\n").expect("write");
        let zip_path = dir.join("inner.zip");
        let status = Command::new("zip")
            .args(["-q", "-j"])
            .arg(&zip_path)
            .arg(data.join("one.txt"))
            .arg(data.join("two.txt"))
            .status()
            .expect("spawn zip");
        assert!(status.success(), "zip failed");
        zip_path
    }

    /// Store/non-solid outer 7z (no solid compression — random outer member open is free).
    fn make_store_7z_with_member(dir: &Path, member: &Path, outer_name: &str) -> Option<PathBuf> {
        let outer = dir.join(outer_name);
        // Prefer 7z; fall back to 7za.
        for bin in ["7z", "7za"] {
            let status = Command::new(bin)
                .args(["a", "-t7z", "-mx0", "-y"])
                .arg(&outer)
                .arg(member)
                .status();
            match status {
                Ok(s) if s.success() && outer.exists() => return Some(outer),
                _ => continue,
            }
        }
        None
    }

    fn read_all(ms: &dyn MountSource, path: &str) -> Vec<u8> {
        let fi = ms
            .lookup(path, 0)
            .unwrap_or_else(|| panic!("lookup {path}"));
        let mut r = ms.open(&fi, 0).expect("open");
        let mut buf = Vec::new();
        use std::io::Read;
        r.read_to_end(&mut buf).expect("read");
        buf
    }

    fn read_seek_mid(ms: &dyn MountSource, path: &str, start: u64) -> Vec<u8> {
        use std::io::{Read, Seek, SeekFrom};
        let fi = ms.lookup(path, 0).expect("lookup");
        let mut r = ms.open(&fi, 0).expect("open");
        r.seek(SeekFrom::Start(start)).expect("seek");
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).expect("read");
        buf
    }

    #[test]
    fn nested_tar_gz_inside_store_7z_reader_random_read_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let tar_gz = make_multi_tar_gz(dir.path());
        let Some(outer) = make_store_7z_with_member(dir.path(), &tar_gz, "outer-tgz.7z") else {
            eprintln!("skip: 7z/7za not available");
            return;
        };

        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 64 * 1024,
            ..Default::default()
        };
        let outer_ms = SevenZipMountSource::open(&outer, None, &opts, VERSION, true)
            .expect("open store 7z outer");
        let nested_name = tar_gz.file_name().unwrap().to_str().unwrap();
        let nested_path = format!("/{nested_name}");
        let nested_fi = outer_ms
            .lookup(&nested_path, 0)
            .unwrap_or_else(|| panic!("lookup nested member {nested_path}"));
        let nested_reader = outer_ms
            .open(&nested_fi, 0)
            .expect("open nested member stream (no tmp)");

        let opener = open_nested_reader_fn(opts.clone());
        let inner = opener(
            nested_reader,
            Path::new(nested_name),
            NestedOpenContext::default(),
        )
        .expect("nested open_nested_reader_fn must open .tar.gz from 7z member without temp spool");

        let alpha = read_all(inner.as_ref(), "/alpha.txt");
        assert_eq!(alpha, b"alpha-payload-line\n");
        let beta = read_all(inner.as_ref(), "/beta.txt");
        assert_eq!(beta, b"beta-RANDOM-seek-target-0123456789\n");
        // True random read: mid-member seek on gzip-backed TAR.
        let mid = read_seek_mid(inner.as_ref(), "/beta.txt", 5);
        assert_eq!(mid.as_slice(), &beta[5..]);
    }

    #[test]
    fn nested_zip_inside_store_7z_reader_random_read_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = make_multi_zip(dir.path());
        let Some(outer) = make_store_7z_with_member(dir.path(), &zip_path, "outer-zip.7z") else {
            eprintln!("skip: 7z/7za not available");
            return;
        };

        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let outer_ms = SevenZipMountSource::open(&outer, None, &opts, VERSION, true)
            .expect("open store 7z outer");
        let nested_name = zip_path.file_name().unwrap().to_str().unwrap();
        let nested_fi = outer_ms
            .lookup(&format!("/{nested_name}"), 0)
            .expect("lookup inner.zip");
        let nested_reader = outer_ms
            .open(&nested_fi, 0)
            .expect("open zip member stream");

        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            nested_reader,
            Path::new(nested_name),
            NestedOpenContext::default(),
        )
        .expect("nested ZIP open_from_reader without temp spool");

        let one = read_all(inner.as_ref(), "/one.txt");
        assert_eq!(one, b"zip-one-contents\n");
        let two = read_all(inner.as_ref(), "/two.txt");
        assert_eq!(two, b"zip-two-SEEK-ME-abcdef\n");
        let mid = read_seek_mid(inner.as_ref(), "/two.txt", 4);
        assert_eq!(mid.as_slice(), &two[4..]);
    }

    #[test]
    fn nested_tar_gz_from_cursor_direct() {
        // No outer 7z: pure nested gzip→tar path (what AutoMount feeds after parent.open).
        let dir = tempfile::tempdir().unwrap();
        let tar_gz = make_multi_tar_gz(dir.path());
        let bytes = std::fs::read(&tar_gz).expect("read tar.gz");
        let reader = std::io::Cursor::new(bytes);
        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 32 * 1024,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(reader);
        let inner = opener(
            boxed,
            Path::new("inner.tar.gz"),
            NestedOpenContext::default(),
        )
        .expect("gzip→tar nested");
        assert_eq!(
            read_all(inner.as_ref(), "/alpha.txt"),
            b"alpha-payload-line\n"
        );
        let beta = read_all(inner.as_ref(), "/beta.txt");
        assert_eq!(
            read_seek_mid(inner.as_ref(), "/beta.txt", 10).as_slice(),
            &beta[10..]
        );
    }

    /// Nested `.tar.zst` via `open_nested_reader_fn` Cursor — zstd→TAR no-tmp path.
    #[test]
    fn nested_tar_zst_from_cursor_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let Some(tar_zst) = make_multi_tar_zst(dir.path()) else {
            eprintln!("skip: zstd not available or failed to compress multi TAR");
            return;
        };
        let bytes = std::fs::read(&tar_zst).expect("read tar.zst");
        assert_nested_multi_tar_from_cursor("inner.tar.zst", bytes);
    }

    /// Nested `.tar.bz2` via `open_nested_reader_fn` Cursor — bzip2→TAR no-tmp path.
    #[test]
    fn nested_tar_bz2_from_cursor_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let Some(tar_bz2) = make_multi_tar_bz2(dir.path()) else {
            eprintln!("skip: bzip2 not available or failed to compress multi TAR");
            return;
        };
        let bytes = std::fs::read(&tar_bz2).expect("read tar.bz2");
        assert_nested_multi_tar_from_cursor("inner.tar.bz2", bytes);
    }

    /// Nested `.tar.xz` via `open_nested_reader_fn` Cursor — xz→TAR no-tmp path.
    #[test]
    fn nested_tar_xz_from_cursor_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let Some(tar_xz) = make_multi_tar_xz(dir.path()) else {
            eprintln!("skip: xz not available or failed to compress multi TAR");
            return;
        };
        let bytes = std::fs::read(&tar_xz).expect("read tar.xz");
        assert_nested_multi_tar_from_cursor("inner.tar.xz", bytes);
    }

    /// Plain (non-TAR) `.gz` via `open_path` / seekable body — no materialize to single-file path.
    #[test]
    fn plain_gzip_single_file_open_path_no_materialize() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"plain-gzip-SEEK-ME-payload-0123456789\n";
        let plain = dir.path().join("hello.txt");
        std::fs::write(&plain, payload).expect("write plain");
        let gz = dir.path().join("hello.txt.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 16 * 1024,
            ..Default::default()
        };
        let src = open_path(&gz, &opts, false).expect("open plain .gz");
        // Stripped name: hello.txt
        assert_eq!(read_all(src.as_ref(), "/hello.txt"), payload);
        let mid = read_seek_mid(src.as_ref(), "/hello.txt", 6);
        assert_eq!(mid.as_slice(), &payload[6..]);
    }

    /// Tier D POC: path-backed rapidgzip when feature + `--use-backend rapidgzip`.
    ///
    /// Regression: factory must serve full payload and mid-seek without materialize.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn plain_gzip_rapidgzip_backend_open_path_seek() {
        let dir = tempfile::tempdir().unwrap();
        // Large enough for multiple checkpoints at 4 KiB spacing.
        let mut payload = Vec::new();
        for i in 0..80u32 {
            payload.extend(format!("rgz-{i:04}-").repeat(128).into_bytes());
            payload.push(b'\n');
        }
        let plain = dir.path().join("blob.bin");
        std::fs::write(&plain, &payload).expect("write plain");
        let gz = dir.path().join("blob.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        // Prove rapidgzip can open this file (factory may fall back to G3 on error).
        let body = ratarmount_compress::open_seekable_gzip_rapidgzip(&gz, 4 * 1024, 2)
            .expect("rapidgzip open must succeed for this corpus");
        assert_eq!(
            body.kind(),
            ratarmount_compress::RAPIDGZIP_BODY_KIND,
            "must take rapidgzip SeekableBody path"
        );
        assert!(body.checkpoint_count() >= 2);

        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 4 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            ..Default::default()
        };
        let src = open_path(&gz, &opts, false).expect("open plain .gz via rapidgzip");
        assert_eq!(read_all(src.as_ref(), "/blob.bin"), payload);
        let mid = payload.len() / 2;
        let mid_bytes = read_seek_mid(src.as_ref(), "/blob.bin", mid as u64);
        assert_eq!(mid_bytes.as_slice(), &payload[mid..]);
    }

    /// Regression: rapidgzip path open with a poisoned SQLite gzip blob must rebuild
    /// (no panic) and still serve members. Uses `.tar.gz` so cold open seeds a real index.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn plain_gzip_rapidgzip_invalid_index_blob_falls_back_no_panic() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_gz(dir.path());
        let index = dir.path().join("tiny-rgz.index.sqlite");
        // Seed on-disk index via G3 cold open (tarstats + gzipindex side table).
        {
            let opts = OpenOptions {
                index_file_path: Some(index.clone()),
                gzip_seek_point_spacing: 4 * 1024,
                ..Default::default()
            };
            let src = open_path(&archive, &opts, true).expect("G3 cold open seeds index");
            drop(src);
        }
        {
            let idx = SqliteIndex::open_writable(&index).expect("writable index");
            idx.set_gzip_index_blob(b"not-a-valid-gzidx-or-rgzi-blob")
                .expect("poison gzip blob");
        }

        // Prefer rapidgzip: import of garbage must fail open (no panic); cold rebuild.
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 4 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            ..Default::default()
        };
        let src = open_path(&archive, &opts, false).expect("rapidgzip open after invalid blob");
        assert_eq!(
            read_all(src.as_ref(), "/hello.txt"),
            b"hello world\n".as_slice()
        );
        drop(src);

        // Rebuild rewrites a valid GZIDX blob for warm remount.
        let idx = SqliteIndex::open_read_only(&index).expect("ro index");
        let blobs = idx.get_gzip_index_blobs().expect("blobs");
        assert!(!blobs.is_empty());
        assert!(
            blobs[0].starts_with(b"GZIDX"),
            "expected GZIDX after rapidgzip rebuild, got {:?}",
            blobs[0].get(..8)
        );
    }

    /// Regression: prefer rapidgzip + write_index stores GZIDX; second open imports it
    /// (skips full keep_index rebuild) and still serves members.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn plain_gzip_rapidgzip_gzidx_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_tiny_tar_gz(dir.path());
        let index = dir.path().join("tiny-rgz-gzidx.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 4 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            write_index: true,
            ..Default::default()
        };

        // Cold open: build rapidgzip index + TAR, then persist GZIDX side blob.
        let src = open_path(&archive, &opts, true).expect("cold rapidgzip open");
        assert_eq!(
            read_all(src.as_ref(), "/hello.txt"),
            b"hello world\n".as_slice()
        );
        drop(src);

        let idx = SqliteIndex::open_read_only(&index).expect("open index");
        let blobs = idx.get_gzip_index_blobs().expect("get blobs");
        assert_eq!(blobs.len(), 1, "expected single gzipindex blob");
        assert!(
            blobs[0].starts_with(b"GZIDX"),
            "blob should be GZIDX magic, got {:?}",
            blobs[0].get(..8)
        );
        let stored = blobs[0].clone();
        drop(idx);

        // Warm open: import blob (no full keep_index rebuild required).
        let src2 = open_path(&archive, &opts, false).expect("warm open with GZIDX import");
        assert_eq!(
            read_all(src2.as_ref(), "/hello.txt"),
            b"hello world\n".as_slice()
        );
        drop(src2);

        let idx2 = SqliteIndex::open_read_only(&index).expect("reopen index");
        let blobs2 = idx2.get_gzip_index_blobs().expect("blobs again");
        assert_eq!(blobs2, vec![stored]);
    }

    /// Regression: plain (non-TAR) `.gz` + prefer rapidgzip + write_index creates an
    /// index shell and stores GZIDX even when no TAR `files` table is built; warm open
    /// imports the blob. Mirrors G3-B plain RGZI shell create.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn plain_gzip_rapidgzip_plain_gzidx_shell_persisted_and_reimported() {
        let dir = tempfile::tempdir().unwrap();
        // Large enough for multiple checkpoints at 4 KiB spacing.
        let mut payload = Vec::new();
        for i in 0..80u32 {
            payload.extend(format!("rgz-plain-{i:04}-").repeat(128).into_bytes());
            payload.push(b'\n');
        }
        let plain = dir.path().join("blob.bin");
        std::fs::write(&plain, &payload).expect("write plain");
        let gz = dir.path().join("blob.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let index = dir.path().join("plain.rgz.gzidx.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 4 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            write_index: true,
            ..Default::default()
        };

        // Cold open: no TAR index — must still create SQLite shell + GZIDX side blob.
        let src = open_path(&gz, &opts, true).expect("cold plain .gz rapidgzip");
        assert_eq!(read_all(src.as_ref(), "/blob.bin"), payload);
        drop(src);

        assert!(
            index.exists(),
            "plain .gz rapidgzip cold open with write_index must create index path for GZIDX"
        );
        let stored = {
            let idx = SqliteIndex::open_read_only(&index).expect("open index");
            let blobs = idx.get_gzip_index_blobs().expect("get blobs");
            assert_eq!(blobs.len(), 1, "expected single gzipindex blob");
            assert!(
                blobs[0].starts_with(b"GZIDX"),
                "blob should be GZIDX magic, got {:?}",
                blobs[0].get(..8)
            );
            assert!(
                !blobs[0].is_empty(),
                "GZIDX blob must be non-empty after cold"
            );
            blobs[0].clone()
        };

        let loaded = try_load_gzip_index_blob(Some(&index), Some(&gz), false)
            .expect("try_load GZIDX after plain rapidgzip cold open");
        assert_eq!(loaded, stored);
        assert_eq!(gzip_seek_index_format_label(&loaded), "GZIDX");

        // Warm open via factory: import + serve full payload + mid seek.
        let src2 = open_path(&gz, &opts, false).expect("warm plain .gz with GZIDX import");
        assert_eq!(read_all(src2.as_ref(), "/blob.bin"), payload);
        let mid = payload.len() / 2;
        assert_eq!(
            read_seek_mid(src2.as_ref(), "/blob.bin", mid as u64).as_slice(),
            &payload[mid..]
        );
        drop(src2);

        let blobs2 = SqliteIndex::open_read_only(&index)
            .expect("reopen")
            .get_gzip_index_blobs()
            .expect("blobs");
        assert_eq!(blobs2, vec![stored], "warm remount must keep GZIDX blob");
    }

    /// Regression: write_index=false must not leave a rapidgzip GZIDX side table on disk
    /// for plain `.gz` (no shell create / no side blob).
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn plain_gzip_rapidgzip_gzidx_skipped_when_write_index_false() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"no-gzidx-when-write-index-false\n";
        let plain = dir.path().join("n.txt");
        std::fs::write(&plain, payload).expect("write");
        let gz = dir.path().join("n.txt.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let index = dir.path().join("n.rgz.gzidx.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 4 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            write_index: false,
            ..Default::default()
        };
        let src = open_path(&gz, &opts, true).expect("open with write_index=false");
        assert_eq!(read_all(src.as_ref(), "/n.txt"), payload.as_slice());
        drop(src);

        if index.exists() {
            let blobs = SqliteIndex::open_read_only(&index)
                .expect("ro")
                .get_gzip_index_blobs()
                .unwrap_or_default();
            assert!(
                blobs.is_empty(),
                "write_index=false must not store GZIDX, got {} blob(s)",
                blobs.len()
            );
        }
    }

    /// Regression: plain rapidgzip path with poisoned GZIDX blob rebuilds and rewrites
    /// a valid GZIDX (shell already exists from cold open).
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn plain_gzip_rapidgzip_plain_invalid_blob_falls_back_rewrites_gzidx() {
        let dir = tempfile::tempdir().unwrap();
        let mut payload = Vec::new();
        for i in 0..40u32 {
            payload.extend(format!("poison-{i:03}-").repeat(64).into_bytes());
            payload.push(b'\n');
        }
        let plain = dir.path().join("blob.bin");
        std::fs::write(&plain, &payload).expect("write plain");
        let gz = dir.path().join("blob.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let index = dir.path().join("plain-poison.rgz.index.sqlite");
        let opts = OpenOptions {
            index_file_path: Some(index.clone()),
            gzip_seek_point_spacing: 4 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            write_index: true,
            ..Default::default()
        };

        let src = open_path(&gz, &opts, true).expect("cold plain rapidgzip seeds shell+GZIDX");
        drop(src);
        assert!(index.exists(), "shell must exist before poison");

        {
            let idx = SqliteIndex::open_writable(&index).expect("writable");
            idx.set_gzip_index_blob(b"not-a-valid-gzidx-or-rgzi-blob")
                .expect("poison");
        }

        let src2 = open_path(&gz, &opts, false).expect("open after invalid blob");
        assert_eq!(read_all(src2.as_ref(), "/blob.bin"), payload);
        drop(src2);

        let blobs = SqliteIndex::open_read_only(&index)
            .expect("ro")
            .get_gzip_index_blobs()
            .expect("blobs");
        assert!(!blobs.is_empty());
        assert!(
            blobs[0].starts_with(b"GZIDX"),
            "expected GZIDX after rapidgzip plain rebuild, got {:?}",
            blobs[0].get(..8)
        );
    }

    /// Nested plain `.gz` with prefer_rapidgzip uses rapidgzip `from_reader` (no G3 residual).
    ///
    /// Compress `from_reader` reports `RAPIDGZIP_BODY_KIND`; factory must open the same
    /// corpus via nested cursor without falling back to the residual G3-only log path.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn nested_plain_gzip_prefer_rapidgzip_from_cursor_still_opens() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"nested-rgz-prefer-RANDOM-seek-xyz\n";
        let plain = dir.path().join("nested.bin");
        std::fs::write(&plain, payload).expect("write");
        let gz = dir.path().join("nested.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let bytes = std::fs::read(&gz).expect("read gz");

        // Prove compress from_reader takes the rapidgzip body path for this corpus.
        let body = ratarmount_compress::open_seekable_gzip_rapidgzip_from_reader(
            std::io::Cursor::new(bytes.clone()),
            16 * 1024,
            2,
            Path::new("nested.bin.gz"),
        )
        .expect("rapidgzip from_reader must succeed for this corpus");
        assert_eq!(
            body.kind(),
            ratarmount_compress::RAPIDGZIP_BODY_KIND,
            "nested prefer path must use rapidgzip SeekableBody kind"
        );

        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 16 * 1024,
            use_backends: vec!["rapidgzip".into()],
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:2").unwrap(),
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(std::io::Cursor::new(bytes));
        let inner = opener(
            boxed,
            Path::new("nested.bin.gz"),
            NestedOpenContext::default(),
        )
        .expect("nested plain gzip with prefer_rapidgzip must open via from_reader");
        assert_eq!(read_all(inner.as_ref(), "/nested.bin"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/nested.bin", 8);
        assert_eq!(mid.as_slice(), &payload[8..]);
    }

    /// Unit: rewind helper resets cursor to 0 for G3 fall-through.
    #[test]
    fn rewind_nested_gzip_reader_for_g3_resets_position() {
        use std::io::{Cursor, Read, Seek, SeekFrom};
        let mut cur = Cursor::new(vec![10u8, 20, 30, 40]);
        cur.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(cur.stream_position().unwrap(), 4);
        rewind_nested_gzip_reader_for_g3(&mut cur).expect("rewind");
        assert_eq!(cur.stream_position().unwrap(), 0);
        let mut b = [0u8; 2];
        cur.read_exact(&mut b).unwrap();
        assert_eq!(b, [10, 20]);
    }

    /// Regression: nested prefer rapidgzip fails → rewind → G3 still opens valid gzip.
    ///
    /// `open_nested_reader_fn` sniffs magic with the first `Read`; the second `Read`
    /// (rapidgzip keep_index / ReadAt) is poisoned once so prefer fails; later reads
    /// succeed for G3 after factory rewind. Single rapidgzip worker avoids parallel
    /// ReadAt racing past the one-shot poison.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn nested_plain_gzip_prefer_rapidgzip_fail_rewinds_to_g3() {
        use std::io::{Read, Seek, SeekFrom};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FailSecondReadThenOk {
            data: Vec<u8>,
            pos: u64,
            /// Number of `read` calls so far (magic sniff is #1).
            read_calls: AtomicUsize,
        }

        impl Read for FailSecondReadThenOk {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.read_calls.fetch_add(1, Ordering::SeqCst) + 1;
                // 1 = nested magic sniff (must succeed for gzip probe).
                // 2 = first rapidgzip compressed ReadAt (poison → G3 fallback).
                if n == 2 {
                    return Err(std::io::Error::other(
                        "simulated rapidgzip decode failure before factory rewind",
                    ));
                }
                let start = self.pos as usize;
                if start >= self.data.len() {
                    return Ok(0);
                }
                let nread = buf.len().min(self.data.len() - start);
                buf[..nread].copy_from_slice(&self.data[start..start + nread]);
                self.pos += nread as u64;
                Ok(nread)
            }
        }

        impl Seek for FailSecondReadThenOk {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                let len = self.data.len() as u64;
                let next = match pos {
                    SeekFrom::Start(o) => o,
                    SeekFrom::End(o) => {
                        if o >= 0 {
                            len.saturating_add(o as u64)
                        } else {
                            len.saturating_sub((-o) as u64)
                        }
                    }
                    SeekFrom::Current(o) => {
                        if o >= 0 {
                            self.pos.saturating_add(o as u64)
                        } else {
                            self.pos.saturating_sub((-o) as u64)
                        }
                    }
                };
                if next > len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "seek past end",
                    ));
                }
                self.pos = next;
                Ok(self.pos)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let payload = b"nested-rgz-fail-then-G3-payload\n";
        let plain = dir.path().join("nested.bin");
        std::fs::write(&plain, payload).expect("write");
        let gz = dir.path().join("nested.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");
        let bytes = std::fs::read(&gz).expect("read gz");

        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 16 * 1024,
            use_backends: vec!["rapidgzip".into()],
            // Single worker: one poisoned Read must abort rapidgzip before G3.
            parallelization: ratarmount_core::ParallelizationSpec::parse("gzip:1,rapidgzip-gzip:1")
                .unwrap(),
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(FailSecondReadThenOk {
            data: bytes,
            pos: 0,
            read_calls: AtomicUsize::new(0),
        });
        let inner = opener(
            boxed,
            Path::new("nested.bin.gz"),
            NestedOpenContext::default(),
        )
        .expect(
            "nested prefer rapidgzip fail must rewind and open via G3 when stream is recoverable",
        );
        assert_eq!(read_all(inner.as_ref(), "/nested.bin"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/nested.bin", 7);
        assert_eq!(mid.as_slice(), &payload[7..]);
    }

    /// Unit: take_and_rewind recovers Arc-held reader and seeks to 0.
    #[cfg(feature = "gzip-rapidgzip")]
    #[test]
    fn take_and_rewind_nested_gzip_reader_recovers_cursor() {
        use std::io::{Cursor, Read, Seek, SeekFrom};
        let held: NestedGzipReaderHeld =
            Arc::new(std::sync::Mutex::new(Box::new(Cursor::new(vec![
                1u8, 2, 3, 4, 5,
            ]))));
        {
            let mut g = held.lock().unwrap();
            g.seek(SeekFrom::Start(3)).unwrap();
        }
        let mut recovered = take_and_rewind_nested_gzip_reader(held).expect("recover+rewind");
        assert_eq!(recovered.stream_position().unwrap(), 0);
        let mut b = [0u8; 3];
        recovered.read_exact(&mut b).unwrap();
        assert_eq!(b, [1, 2, 3]);
    }

    /// Plain `.zst` / `.bz2` via seekable body (same no-materialize path as gzip).
    #[test]
    fn plain_zstd_and_bzip2_open_path_no_materialize() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"plain-zstd-bz2-SEEK-payload-zzzz\n";
        let plain = dir.path().join("data.bin");
        std::fs::write(&plain, payload).unwrap();

        let zst = dir.path().join("data.bin.zst");
        let st = Command::new("zstd")
            .args(["-q", "-f", "-o"])
            .arg(&zst)
            .arg(&plain)
            .status();
        if let Ok(st) = st {
            if st.success() {
                let opts = OpenOptions {
                    index_in_memory: true,
                    ..Default::default()
                };
                let src = open_path(&zst, &opts, false).expect("open plain .zst");
                assert_eq!(read_all(src.as_ref(), "/data.bin"), payload);
                let mid = read_seek_mid(src.as_ref(), "/data.bin", 6);
                assert_eq!(mid.as_slice(), &payload[6..]);
            } else {
                eprintln!("skip: zstd CLI failed");
            }
        } else {
            eprintln!("skip: zstd not available");
        }

        let bz2 = dir.path().join("data.bin.bz2");
        let st = Command::new("bzip2")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&bz2).unwrap())
            .status();
        if let Ok(st) = st {
            if st.success() {
                let opts = OpenOptions {
                    index_in_memory: true,
                    ..Default::default()
                };
                let src = open_path(&bz2, &opts, false).expect("open plain .bz2");
                assert_eq!(read_all(src.as_ref(), "/data.bin"), payload);
                let mid = read_seek_mid(src.as_ref(), "/data.bin", 6);
                assert_eq!(mid.as_slice(), &payload[6..]);
            } else {
                eprintln!("skip: bzip2 CLI failed");
            }
        } else {
            eprintln!("skip: bzip2 not available");
        }
    }

    /// Nested plain `.gz` via `open_nested_reader_fn` Cursor — single-file over seekable body (no spool).
    #[test]
    fn nested_plain_gzip_from_cursor_single_file_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"nested-plain-gz-RANDOM-seek-abcdef\n";
        let plain = dir.path().join("data.bin");
        std::fs::write(&plain, payload).expect("write");
        let gz = dir.path().join("data.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).expect("create gz"))
            .status()
            .expect("spawn gzip");
        assert!(status.success(), "gzip CLI failed");

        let bytes = std::fs::read(&gz).expect("read gz");
        let reader = std::io::Cursor::new(bytes);
        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 16 * 1024,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(reader);
        let inner = opener(
            boxed,
            Path::new("data.bin.gz"),
            NestedOpenContext::default(),
        )
        .expect("nested plain gzip must open as single-file without temp spool");
        assert_eq!(read_all(inner.as_ref(), "/data.bin"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/data.bin", 7);
        assert_eq!(mid.as_slice(), &payload[7..]);
    }

    /// Large nested plain `.gz` must deliver the full payload under FUSE-style
    /// seek+read chunks (short inflate windows must not truncate).
    #[test]
    fn nested_large_plain_gzip_fuse_style_full_payload() {
        use std::io::{Read, Seek, SeekFrom, Write};
        let dir = tempfile::tempdir().unwrap();
        let mut payload = Vec::new();
        for i in 0..4000 {
            writeln!(&mut payload, "nested-large {i:05} {}", "q".repeat(48)).unwrap();
        }
        assert!(
            payload.len() > 80_000,
            "need larger than one typical inflate window"
        );
        let plain = dir.path().join("blob.bin");
        std::fs::write(&plain, &payload).unwrap();
        let gz = dir.path().join("blob.bin.gz");
        let status = Command::new("gzip")
            .args(["-c"])
            .arg(&plain)
            .stdout(std::fs::File::create(&gz).unwrap())
            .status()
            .expect("gzip");
        assert!(status.success());

        let bytes = std::fs::read(&gz).unwrap();
        let opts = OpenOptions {
            index_in_memory: true,
            gzip_seek_point_spacing: 16 * 1024,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("blob.bin.gz"),
            NestedOpenContext::default(),
        )
        .expect("nested large gzip open");
        let fi = inner.lookup("/blob.bin", 0).expect("lookup");
        assert_eq!(fi.size, payload.len() as u64);
        let mut reader = inner.open(&fi, 0).expect("open");
        let mut out = Vec::new();
        let mut off = 0u64;
        loop {
            reader.seek(SeekFrom::Start(off)).unwrap();
            let mut buf = [0u8; 4096];
            let n = reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            off += n as u64;
            assert!(
                off <= payload.len() as u64 + 1,
                "read past end (got offset {off})"
            );
        }
        assert_eq!(
            out.len(),
            payload.len(),
            "short read under FUSE-style loop (got {} want {})",
            out.len(),
            payload.len()
        );
        assert_eq!(out, payload);
    }

    /// `.tar` embedded in ZIP: parent open + nested TAR from_reader — no temp spool.
    #[test]
    fn nested_tar_inside_zip_reader_random_read_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("tar-data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("hi.txt"), b"hello from tar in zip\n").unwrap();
        std::fs::write(data.join("pad.txt"), b"0123456789ABCDEF_mid_seek\n").unwrap();
        let inner_tar = dir.path().join("inner.tar");
        let status = Command::new("tar")
            .args(["-cf"])
            .arg(&inner_tar)
            .arg("-C")
            .arg(&data)
            .args(["hi.txt", "pad.txt"])
            .status()
            .expect("spawn tar");
        assert!(status.success());
        let outer_zip = dir.path().join("outer.zip");
        // Default zip compresses (deflate); still no /tmp — inflate to RAM then TAR from_reader.
        let status = Command::new("zip")
            .args(["-q", "-j"])
            .arg(&outer_zip)
            .arg(&inner_tar)
            .status()
            .expect("spawn zip");
        assert!(status.success());

        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let outer = ZipMountSource::open(&outer_zip, None, &opts, VERSION, true).expect("zip open");
        let nested_fi = outer
            .lookup("/inner.tar", 0)
            .expect("lookup /inner.tar in zip");
        let nested_reader = outer
            .open(&nested_fi, 0)
            .expect("open tar member from zip (store region or inflated buffer)");

        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            nested_reader,
            Path::new("inner.tar"),
            NestedOpenContext::default(),
        )
        .expect("nested TAR inside ZIP must open without temp spool");

        assert_eq!(
            read_all(inner.as_ref(), "/hi.txt"),
            b"hello from tar in zip\n"
        );
        let pad = read_all(inner.as_ref(), "/pad.txt");
        assert_eq!(pad, b"0123456789ABCDEF_mid_seek\n");
        assert_eq!(
            read_seek_mid(inner.as_ref(), "/pad.txt", 10).as_slice(),
            &pad[10..]
        );
    }

    /// Minimal newc CPIO with one regular file and TRAILER (mirrors formats-cpio tests).
    #[cfg(feature = "cpio")]
    pub(super) fn build_newc_cpio(name: &str, data: &[u8], mode: u32) -> Vec<u8> {
        fn push_entry(out: &mut Vec<u8>, name: &str, data: &[u8], mode: u32) {
            let namesize = name.len() + 1;
            let filesize = data.len() as u32;
            out.extend_from_slice(b"070701");
            for val in [
                1u32, // ino
                mode,
                0, // uid
                0, // gid
                1, // nlink
                0, // mtime
                filesize,
                0, // devmajor
                0, // devminor
                0, // rdevmajor
                0, // rdevminor
                namesize as u32,
                0, // check
            ] {
                out.extend_from_slice(format!("{val:08X}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            let header_and_name = 110 + namesize;
            let name_pad = (4 - (header_and_name % 4)) % 4;
            out.extend(std::iter::repeat_n(0u8, name_pad));
            out.extend_from_slice(data);
            let data_pad = (4 - (data.len() % 4)) % 4;
            out.extend(std::iter::repeat_n(0u8, data_pad));
        }

        let mut out = Vec::new();
        push_entry(&mut out, name, data, mode);
        push_entry(&mut out, "TRAILER!!!", &[], 0);
        out
    }

    /// Minimal SVR4/GNU `ar` with one regular member (name ends with `/`).
    #[cfg(feature = "ar")]
    pub(super) fn synthetic_ar(name: &str, payload: &[u8]) -> Vec<u8> {
        const HEADER_SIZE: usize = 60;
        let mut out = Vec::new();
        out.extend_from_slice(b"!<arch>\n");
        let mut hdr = [b' '; HEADER_SIZE];
        let name_field = format!("{name}/");
        let nb = name_field.as_bytes();
        assert!(nb.len() <= 16, "name too long for short AR header");
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[16] = b'0'; // mtime
        hdr[28] = b'0'; // uid
        hdr[34] = b'0'; // gid
        let mode = b"100644";
        hdr[40..40 + mode.len()].copy_from_slice(mode);
        let size_s = payload.len().to_string();
        hdr[48..48 + size_s.len()].copy_from_slice(size_s.as_bytes());
        hdr[58..60].copy_from_slice(b"`\n");
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    /// Minimal WARC/1.0 with one `response` record.
    #[cfg(feature = "warc")]
    fn synthetic_response_warc(uri: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"WARC/1.0\r\n");
        out.extend_from_slice(b"WARC-Type: response\r\n");
        out.extend_from_slice(format!("WARC-Target-URI: {uri}\r\n").as_bytes());
        out.extend_from_slice(b"WARC-Date: 2020-01-01T00:00:00Z\r\n");
        out.extend_from_slice(
            b"WARC-Record-ID: <urn:uuid:00000000-0000-0000-0000-000000000001>\r\n",
        );
        out.extend_from_slice(format!("Content-Length: {}\r\n", payload.len()).as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(payload);
        out
    }

    /// Minimal Electron ASAR with flat files (concatenated payload; no serde_json dep).
    #[cfg(feature = "asar")]
    fn build_minimal_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut entries = Vec::new();
        let mut offset: u64 = 0;
        let mut payload = Vec::new();
        for (name, data) in files {
            entries.push(format!(
                r#""{name}":{{"size":{},"offset":"{offset}"}}"#,
                data.len()
            ));
            payload.extend_from_slice(data);
            offset += data.len() as u64;
        }
        let header_bytes = format!(r#"{{"files":{{{}}}}}"#, entries.join(",")).into_bytes();
        let size_of_pickled_header = header_bytes.len() as u32;
        let padding = (4 - (size_of_pickled_header % 4)) % 4;
        let size_of_pickled_pickled_header = size_of_pickled_header + padding + 4;
        let size_of_pickled_pickled_pickled_header = size_of_pickled_pickled_header + 4;

        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&size_of_pickled_pickled_pickled_header.to_le_bytes());
        out.extend_from_slice(&size_of_pickled_pickled_header.to_le_bytes());
        out.extend_from_slice(&size_of_pickled_header.to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend(std::iter::repeat_n(0u8, padding as usize));
        out.extend_from_slice(&payload);
        out
    }

    #[cfg(feature = "cpio")]
    #[test]
    fn nested_cpio_from_cursor_via_opener() {
        // S_IFREG | 0644
        let mode = ratarmount_core::S_IFREG | 0o644;
        let payload = b"cpio-SEEK-ME-payload-xyz";
        let bytes = build_newc_cpio("hello.txt", payload, mode);
        let reader = std::io::Cursor::new(bytes);
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(reader);
        let inner = opener(boxed, Path::new("inner.cpio"), NestedOpenContext::default())
            .expect("nested CPIO open_from_reader without temp spool");

        assert_eq!(read_all(inner.as_ref(), "/hello.txt"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/hello.txt", 5);
        assert_eq!(mid.as_slice(), &payload[5..]);
    }

    /// Regression: shared TAR cursors corrupted parallel nested AR opens and triggered spooling.
    #[cfg(feature = "ar")]
    #[test]
    fn regression_parallel_nested_ar_correct_bytes_without_spool() {
        use ratarmount_formats_tar::{
            write_tar_eof, write_ustar_members, UstarMember, UstarPayload,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let members: Vec<_> = (0..4)
            .map(|i| {
                let payload = vec![b'A' + i; 4096];
                let bytes = synthetic_ar("payload", &payload);
                (format!("inner-{i}.ar"), bytes, payload)
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer.tar");
        let tar_members: Vec<_> = members
            .iter()
            .map(|(name, bytes, _)| UstarMember {
                path: name,
                payload: UstarPayload::File { bytes },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: &[],
            })
            .collect();
        let mut file = std::fs::File::create(&outer).unwrap();
        write_ustar_members(&mut file, &tar_members).unwrap();
        write_tar_eof(&mut file).unwrap();
        drop(file);

        for _ in 0..32 {
            let options = OpenOptions {
                index_in_memory: true,
                ..OpenOptions::default()
            };
            let source = open_path(&outer, &options, false).unwrap();
            let opener = open_nested_reader_fn(options);
            let calls = Arc::new(AtomicUsize::new(0));
            let reader_calls = Arc::clone(&calls);
            let barrier = std::sync::Barrier::new(members.len());
            let checked_reader: OpenNestedReaderFn = Arc::new(move |reader, label, context| {
                // Align the real dispatcher's probes on four different TAR members.
                barrier.wait();
                let source = opener(reader, label, context)?;
                reader_calls.fetch_add(1, Ordering::SeqCst);
                Ok(source)
            });
            let forbidden_path: OpenNestedFn =
                Arc::new(|path| panic!("parallel nested open spooled to {}", path.display()));
            let layer = AutoMountLayer::new_with_openers(
                source,
                1,
                forbidden_path,
                Some(checked_reader),
                AutoMountOptions {
                    recursive_extensions: parse_recursive_extensions(".ar"),
                    parallel_nested_threads: members.len() as u32,
                    ..AutoMountOptions::default()
                },
            );
            assert_eq!(calls.load(Ordering::SeqCst), members.len());
            std::thread::scope(|scope| {
                for (name, _, expected) in &members {
                    let layer = &layer;
                    scope.spawn(move || {
                        for _ in 0..32 {
                            assert_eq!(read_all(layer, &format!("/{name}/payload")), *expected);
                        }
                    });
                }
            });
        }
    }

    #[cfg(feature = "ar")]
    #[test]
    fn nested_ar_from_cursor_via_opener() {
        let payload = b"ar-RANDOM-seek-target-0123456789";
        let bytes = synthetic_ar("member.txt", payload);
        let reader = std::io::Cursor::new(bytes);
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(reader);
        let inner = opener(boxed, Path::new("inner.a"), NestedOpenContext::default())
            .expect("nested AR open_from_reader without temp spool");

        assert_eq!(read_all(inner.as_ref(), "/member.txt"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/member.txt", 3);
        assert_eq!(mid.as_slice(), &payload[3..]);
    }

    #[cfg(feature = "warc")]
    #[test]
    fn nested_warc_from_cursor_via_opener() {
        let payload = b"warc-Hello-World-seek-mid";
        let bytes = synthetic_response_warc("http://example.com/hello.txt", payload);
        let reader = std::io::Cursor::new(bytes);
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(reader);
        let inner = opener(boxed, Path::new("inner.warc"), NestedOpenContext::default())
            .expect("nested WARC open_from_reader without temp spool");

        assert_eq!(read_all(inner.as_ref(), "/example.com/hello.txt"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/example.com/hello.txt", 5);
        assert_eq!(mid.as_slice(), &payload[5..]);
    }

    #[cfg(feature = "asar")]
    #[test]
    fn nested_asar_from_cursor_via_opener() {
        // ASAR nested open is name-triggered (no early magic); label must end in .asar.
        let pad = b"asar-SEEK-ME-abcdef012345";
        let bytes = build_minimal_asar(&[("hello.txt", b"world\n"), ("pad.txt", pad)]);
        let reader = std::io::Cursor::new(bytes);
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let boxed: Box<dyn ratarmount_core::ArchiveRead> = Box::new(reader);
        let inner = opener(boxed, Path::new("inner.asar"), NestedOpenContext::default())
            .expect("nested ASAR open_from_reader without temp spool");

        assert_eq!(read_all(inner.as_ref(), "/hello.txt"), b"world\n");
        assert_eq!(read_all(inner.as_ref(), "/pad.txt"), pad);
        let mid = read_seek_mid(inner.as_ref(), "/pad.txt", 5);
        assert_eq!(mid.as_slice(), &pad[5..]);
    }

    /// Minimal store (uncompressed) CAB for factory magic detection (`MSCF`).
    #[cfg(feature = "cab")]
    fn synthetic_store_cab(name: &str, payload: &[u8]) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let coff_files = 36u32 + 8;
        let coff_cab_start = coff_files + 16 + name_bytes.len() as u32 + 1;
        let total = coff_cab_start as usize + 8 + payload.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&coff_files.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(3);
        out.push(1);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&coff_cab_start.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // TCOMP_TYPE_NONE
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x20u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Factory nested CAB (MSCF magic) — no-tmp open_from_reader wiring.
    #[cfg(feature = "cab")]
    #[test]
    fn nested_cab_from_cursor_via_opener() {
        let payload = b"cab-store-SEEK-payload-xyz";
        let bytes = synthetic_store_cab("member.txt", payload);
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("inner.cab"),
            NestedOpenContext::default(),
        )
        .expect("nested CAB open without temp spool");
        assert_eq!(read_all(inner.as_ref(), "/member.txt"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/member.txt", 4);
        assert_eq!(mid.as_slice(), &payload[4..]);
    }

    /// Factory nested EXT4 — no-tmp open_from_reader wiring (pure ext4-view).
    #[cfg(feature = "ext4")]
    #[test]
    fn nested_ext4_from_cursor_via_opener() {
        use std::process::Command;
        // Prefer Python fixture; else mke2fs -d seed (same as formats-ext4 tests).
        let bytes = (|| -> Option<Vec<u8>> {
            let root = std::env::var("RATARMOUNT_PY_ROOT")
                .unwrap_or_else(|_| "/home/mbrewer/projects/ratarmount".into());
            let bz2 = PathBuf::from(root).join("tests/nested-tar-1M.ext4.bz2");
            if bz2.is_file() {
                let dir = tempfile::tempdir().ok()?;
                let img = dir.path().join("x.ext4");
                let status = Command::new("bzip2")
                    .args(["-dc"])
                    .arg(&bz2)
                    .stdout(std::fs::File::create(&img).ok()?)
                    .status()
                    .ok()?;
                if status.success() {
                    return std::fs::read(&img).ok();
                }
            }
            let mke2fs = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p)
                    .map(|d| d.join("mke2fs"))
                    .find(|p| p.is_file())
                    .or_else(|| {
                        let p = PathBuf::from("/usr/sbin/mke2fs");
                        p.is_file().then_some(p)
                    })
            })?;
            let dir = tempfile::tempdir().ok()?;
            let seed = dir.path().join("seed");
            std::fs::create_dir_all(seed.join("foo/fighter")).ok()?;
            std::fs::write(seed.join("foo/fighter/ufo"), b"iriya\n").ok()?;
            let img = dir.path().join("min.ext4");
            {
                let f = std::fs::File::create(&img).ok()?;
                f.set_len(1024 * 1024).ok()?;
            }
            let status = Command::new(&mke2fs)
                .args(["-t", "ext4", "-F", "-q", "-d"])
                .arg(&seed)
                .arg(&img)
                .status()
                .ok()?;
            if !status.success() {
                return None;
            }
            std::fs::read(&img).ok()
        })();
        let Some(bytes) = bytes else {
            eprintln!("skip: no EXT4 fixture and mke2fs unavailable");
            return;
        };
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("inner.ext4"),
            NestedOpenContext::default(),
        )
        .expect("nested EXT4 open without temp spool");
        // Fixture / mke2fs seed both place payload at /foo/fighter/ufo.
        assert_eq!(read_all(inner.as_ref(), "/foo/fighter/ufo"), b"iriya\n");
        let mid = read_seek_mid(inner.as_ref(), "/foo/fighter/ufo", 2);
        assert_eq!(mid.as_slice(), b"iya\n");
    }

    #[cfg(any(feature = "ntfs", feature = "udf"))]
    fn which_cmd(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(name))
                .find(|p| p.is_file())
        })
    }

    /// Always-on synthetic superfloppy exFAT (OEM `"EXFAT   "` + hello.txt).
    #[cfg(feature = "exfat")]
    pub(super) fn synthetic_exfat_image() -> Vec<u8> {
        const BPS: u32 = 512;
        const FAT_OFFSET: u32 = 24;
        const FAT_LENGTH: u32 = 16;
        const HEAP_OFFSET: u32 = 40;
        const CLUSTER_COUNT: u32 = 2008;
        const ROOT: u32 = 4;
        const EOC: u32 = 0xFFFF_FFFF;
        let volume_sectors = 2048u32;
        let mut img = vec![0u8; (volume_sectors * BPS) as usize];
        let mut boot = [0u8; 512];
        boot[0] = 0xEB;
        boot[1] = 0x76;
        boot[2] = 0x90;
        boot[3..11].copy_from_slice(b"EXFAT   ");
        boot[0x48..0x50].copy_from_slice(&u64::from(volume_sectors).to_le_bytes());
        boot[0x50..0x54].copy_from_slice(&FAT_OFFSET.to_le_bytes());
        boot[0x54..0x58].copy_from_slice(&FAT_LENGTH.to_le_bytes());
        boot[0x58..0x5C].copy_from_slice(&HEAP_OFFSET.to_le_bytes());
        boot[0x5C..0x60].copy_from_slice(&CLUSTER_COUNT.to_le_bytes());
        boot[0x60..0x64].copy_from_slice(&ROOT.to_le_bytes());
        boot[0x64..0x68].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        boot[0x6C] = 9;
        boot[0x6D] = 0;
        boot[0x6E] = 1;
        boot[0x6F] = 0x80;
        boot[510] = 0x55;
        boot[511] = 0xAA;
        img[..512].copy_from_slice(&boot);
        img[12 * 512..13 * 512].copy_from_slice(&boot);

        let fat_off = (FAT_OFFSET * BPS) as usize;
        let put_fat = |img: &mut [u8], cluster: u32, val: u32| {
            let o = fat_off + cluster as usize * 4;
            img[o..o + 4].copy_from_slice(&val.to_le_bytes());
        };
        put_fat(&mut img, 0, 0xFFFF_FFF8);
        put_fat(&mut img, 1, EOC);
        for c in 2..=7u32 {
            put_fat(&mut img, c, EOC);
        }

        let cluster_off = |c: u32| (HEAP_OFFSET * BPS) as usize + (c as usize - 2) * BPS as usize;
        img[cluster_off(2)] = 0xFF;
        let hello = b"hello-exfat\n";
        let ufo = b"iriya\n";

        let file_set = |name: &str, is_dir: bool, first: u32, data_len: u64| -> Vec<[u8; 32]> {
            let utf16: Vec<u16> = name.encode_utf16().collect();
            let mut name_ents = Vec::new();
            for chunk in utf16.chunks(15) {
                let mut e = [0u8; 32];
                e[0] = 0xC1;
                for (i, &cu) in chunk.iter().enumerate() {
                    e[2 + i * 2..4 + i * 2].copy_from_slice(&cu.to_le_bytes());
                }
                name_ents.push(e);
            }
            let mut file = [0u8; 32];
            file[0] = 0x85;
            file[1] = (1 + name_ents.len()) as u8;
            let attr: u16 = if is_dir { 0x10 } else { 0x20 };
            file[4..6].copy_from_slice(&attr.to_le_bytes());
            let mut stream = [0u8; 32];
            stream[0] = 0xC0;
            stream[1] = 0x01 | 0x02; // in-use + NoFatChain
            stream[3] = utf16.len() as u8;
            stream[8..16].copy_from_slice(&data_len.to_le_bytes());
            stream[20..24].copy_from_slice(&first.to_le_bytes());
            stream[24..32].copy_from_slice(&data_len.to_le_bytes());
            let mut out = vec![file, stream];
            out.extend(name_ents);
            out
        };

        let mut root = Vec::new();
        root.extend(file_set("hello.txt", false, 6, hello.len() as u64));
        root.extend(file_set("foo", true, 5, u64::from(BPS)));
        let mut off = cluster_off(4);
        for e in &root {
            img[off..off + 32].copy_from_slice(e);
            off += 32;
        }
        let foo = file_set("ufo", false, 7, ufo.len() as u64);
        off = cluster_off(5);
        for e in &foo {
            img[off..off + 32].copy_from_slice(e);
            off += 32;
        }
        img[cluster_off(6)..cluster_off(6) + hello.len()].copy_from_slice(hello);
        img[cluster_off(7)..cluster_off(7) + ufo.len()].copy_from_slice(ufo);
        img
    }

    /// Factory nested exFAT — no-tmp open_from_reader wiring (always-on synthetic).
    #[cfg(feature = "exfat")]
    #[test]
    fn nested_exfat_from_cursor_via_opener() {
        let bytes = synthetic_exfat_image();
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("inner.exfat"),
            NestedOpenContext::default(),
        )
        .expect("nested exFAT open without temp spool");
        assert_eq!(read_all(inner.as_ref(), "/hello.txt"), b"hello-exfat\n");
        assert_eq!(read_all(inner.as_ref(), "/foo/ufo"), b"iriya\n");
        let mid = read_seek_mid(inner.as_ref(), "/foo/ufo", 2);
        assert_eq!(mid.as_slice(), b"iya\n");
    }

    /// Factory nested NTFS — skip when mkfs.ntfs is missing (no tiny always-on volume).
    #[cfg(feature = "ntfs")]
    #[test]
    fn nested_ntfs_from_cursor_via_opener() {
        let mkfs = which_cmd("mkfs.ntfs").or_else(|| which_cmd("mkntfs"));
        let Some(mkfs) = mkfs else {
            eprintln!("skip: mkfs.ntfs not available");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("inner.ntfs");
        {
            let f = std::fs::File::create(&img).expect("create ntfs image");
            f.set_len(2 * 1024 * 1024).expect("truncate ntfs image");
        }
        let status = std::process::Command::new(&mkfs)
            .args(["-F", "-Q", "-L", "Ratar", "-s", "512"])
            .arg(&img)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let Ok(status) = status else {
            eprintln!("skip: mkfs.ntfs spawn failed");
            return;
        };
        if !status.success() {
            eprintln!("skip: mkfs.ntfs failed ({})", mkfs.display());
            return;
        }
        let bytes = std::fs::read(&img).expect("read ntfs image");
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("inner.ntfs"),
            NestedOpenContext::default(),
        )
        .expect("nested NTFS open without temp spool");
        assert!(
            inner.lookup("/", 0).is_some(),
            "NTFS nested mount must list root"
        );
    }

    /// Mixed ISO+UDF VRS: NSR02 present → nested/seekable helpers try UDF first
    /// and fail closed (no ISO fall-through) when UDF open rejects the image.
    #[cfg(all(feature = "udf", feature = "iso9660"))]
    #[test]
    fn nested_udf_before_iso_mixed_disc() {
        let mut img = vec![0u8; 22 * 2048];
        let pvd = 16 * 2048;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        img[pvd + 6] = 1;
        let iso_td = 17 * 2048;
        img[iso_td] = 255;
        img[iso_td + 1..iso_td + 6].copy_from_slice(b"CD001");
        let put_vsd = |img: &mut [u8], sector: u32, ident: &[u8; 5]| {
            let off = sector as usize * 2048;
            img[off] = 0;
            img[off + 1..off + 6].copy_from_slice(ident);
            img[off + 6] = 1;
        };
        put_vsd(&mut img, 18, b"BEA01");
        put_vsd(&mut img, 19, b"NSR02");
        put_vsd(&mut img, 20, b"TEA01");

        let dir = tempfile::tempdir().unwrap();
        let mixed = dir.path().join("mixed.iso");
        std::fs::write(&mixed, &img).expect("write mixed disc");

        assert!(looks_like_udf(&mixed), "NSR02 must match UDF on mixed VRS");
        assert!(
            looks_like_iso(&mixed),
            "CD001 at sector 16 must match ISO on mixed VRS"
        );

        fn assert_udf_fail_closed(msg: &str, where_: &str) {
            let lower = msg.to_ascii_lowercase();
            assert!(
                lower.contains("udf") || lower.contains("avdp"),
                "{where_}: UDF must be tried first (fail closed); got {msg}"
            );
            assert!(
                !lower.contains("iso9660"),
                "{where_}: must not fall through to ISO; got {msg}"
            );
        }

        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts.clone());
        let nested_err = opener(
            Box::new(std::io::Cursor::new(img.clone())),
            Path::new("mixed.iso"),
            NestedOpenContext::default(),
        )
        .err()
        .expect("mixed NSR+CD001 without AVDP must not mount as ISO");
        assert_udf_fail_closed(&nested_err.to_string(), "open_nested_reader_fn");

        let body =
            ratarmount_compress::DecodedBody::from_bytes(Path::new("mixed.iso"), "test", img)
                .unwrap();
        let seekable_err =
            try_open_formats_from_seekable_body(Path::new("mixed.iso"), body, None, &opts, true)
                .err()
                .expect("seekable-body mixed disc must fail closed, not return ISO");
        assert_udf_fail_closed(&seekable_err, "try_open_formats_from_seekable_body");

        let iso_only = dir.path().join("cd001-only.iso");
        let mut only = vec![0u8; 18 * 2048];
        only[pvd] = 1;
        only[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        only[pvd + 6] = 1;
        std::fs::write(&iso_only, &only).expect("write iso-only");
        assert!(!looks_like_udf(&iso_only));
        assert!(looks_like_iso(&iso_only));
    }

    /// Factory nested UDF — skip when mkudffs/mkisofs/xorriso is missing.
    #[cfg(feature = "udf")]
    #[test]
    fn nested_udf_from_cursor_via_opener() {
        let bytes = (|| -> Option<Vec<u8>> {
            let dir = tempfile::tempdir().ok()?;
            let src = dir.path().join("src");
            std::fs::create_dir_all(&src).ok()?;
            std::fs::write(src.join("hello.txt"), b"hello-udf\n").ok()?;
            let img = dir.path().join("inner.udf");
            if let Some(mk) = which_cmd("mkudffs") {
                {
                    let f = std::fs::File::create(&img).ok()?;
                    f.set_len(4 * 1024 * 1024).ok()?;
                }
                let status = std::process::Command::new(&mk)
                    .args(["--utf8", "--label=Ratar"])
                    .arg(&img)
                    .status()
                    .ok()?;
                if status.success() {
                    return std::fs::read(&img).ok();
                }
                eprintln!("skip: mkudffs failed ({})", mk.display());
            }
            for bin in ["mkisofs", "genisoimage"] {
                if let Some(cmd) = which_cmd(bin) {
                    let status = std::process::Command::new(&cmd)
                        .args(["-udf", "-o"])
                        .arg(&img)
                        .arg(&src)
                        .status()
                        .ok()?;
                    if status.success() {
                        return std::fs::read(&img).ok();
                    }
                    eprintln!("skip: {bin} failed ({})", cmd.display());
                }
            }
            // xorriso cannot make UDF images: `xorriso -as mkisofs` rejects `-udf`,
            // so this probe skips. mkudffs (udftools) is what makes the test run.
            if let Some(xorriso) = which_cmd("xorriso") {
                let status = std::process::Command::new(&xorriso)
                    .args(["-as", "mkisofs", "-udf", "-o"])
                    .arg(&img)
                    .arg(&src)
                    .status()
                    .ok()?;
                if status.success() {
                    return std::fs::read(&img).ok();
                }
                eprintln!("skip: xorriso failed ({})", xorriso.display());
            }
            None
        })();
        let Some(bytes) = bytes else {
            eprintln!("skip: mkudffs/mkisofs/xorriso not available");
            return;
        };
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("inner.udf"),
            NestedOpenContext::default(),
        )
        .expect("nested UDF open without temp spool");
        assert!(
            inner.lookup("/", 0).is_some(),
            "UDF nested mount must list root"
        );
    }

    /// Factory nested SquashFS (hsqs magic) — no-tmp open_from_reader wiring (gzip image).
    #[cfg(feature = "squashfs")]
    #[test]
    fn nested_squashfs_from_cursor_via_opener() {
        use std::process::Command;
        let which = || {
            std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p)
                    .map(|d| d.join("mksquashfs"))
                    .find(|p| p.is_file())
            })
        };
        let Some(mks) = which() else {
            eprintln!("skip: mksquashfs not available");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let payload = b"sqfs-nested-SEEK-payload";
        std::fs::write(root.join("ufo"), payload).unwrap();
        let img = dir.path().join("inner.squashfs");
        let status = Command::new(mks)
            .args([
                root.to_str().unwrap(),
                img.to_str().unwrap(),
                "-comp",
                "gzip",
                "-noappend",
            ])
            .status()
            .expect("spawn mksquashfs");
        if !status.success() {
            eprintln!("skip: mksquashfs failed");
            return;
        }
        let bytes = std::fs::read(&img).expect("read squashfs image");
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            Box::new(std::io::Cursor::new(bytes)),
            Path::new("inner.squashfs"),
            NestedOpenContext::default(),
        )
        .expect("nested SquashFS open without temp spool");
        assert_eq!(read_all(inner.as_ref(), "/ufo"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/ufo", 4);
        assert_eq!(mid.as_slice(), &payload[4..]);
    }

    /// CPIO embedded in store 7z: parent open + nested CPIO from_reader — no temp spool.
    #[cfg(feature = "cpio")]
    #[test]
    fn nested_cpio_inside_store_7z_reader_random_read_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let mode = ratarmount_core::S_IFREG | 0o644;
        let payload = b"cpio-in-7z-SEEK-payload";
        let cpio_bytes = build_newc_cpio("nested.txt", payload, mode);
        let cpio_path = dir.path().join("inner.cpio");
        std::fs::write(&cpio_path, &cpio_bytes).expect("write cpio");
        let Some(outer) = make_store_7z_with_member(dir.path(), &cpio_path, "outer-cpio.7z") else {
            eprintln!("skip: 7z/7za not available");
            return;
        };

        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let outer_ms = SevenZipMountSource::open(&outer, None, &opts, VERSION, true)
            .expect("open store 7z outer");
        let nested_name = cpio_path.file_name().unwrap().to_str().unwrap();
        let nested_fi = outer_ms
            .lookup(&format!("/{nested_name}"), 0)
            .expect("lookup inner.cpio");
        let nested_reader = outer_ms
            .open(&nested_fi, 0)
            .expect("open cpio member stream");

        let opener = open_nested_reader_fn(opts);
        let inner = opener(
            nested_reader,
            Path::new(nested_name),
            NestedOpenContext::default(),
        )
        .expect("nested CPIO inside 7z must open without temp spool");

        assert_eq!(read_all(inner.as_ref(), "/nested.txt"), payload);
        let mid = read_seek_mid(inner.as_ref(), "/nested.txt", 5);
        assert_eq!(mid.as_slice(), &payload[5..]);
    }

    /// Build a multi-file store ZIP as bytes for durable nested tests.
    fn make_nested_zip_bytes(dir: &Path) -> Vec<u8> {
        let data = dir.join("zip-data-durable");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::write(data.join("hello.txt"), b"durable-nested-hello\n").expect("write");
        std::fs::write(data.join("seek.bin"), b"ABCDEFGHIJKLMNOP").expect("write");
        let zip_path = dir.join("inner-durable.zip");
        let status = std::process::Command::new("zip")
            .args(["-q", "-0", "-j"])
            .arg(&zip_path)
            .arg(data.join("hello.txt"))
            .arg(data.join("seek.bin"))
            .status()
            .expect("spawn zip");
        assert!(status.success(), "zip CLI failed");
        std::fs::read(&zip_path).expect("read zip")
    }

    /// Regression: progressive nested bodies fingerprint head+size only (no mid/tail).
    #[test]
    fn regression_progressive_nested_fingerprint_skips_mid_tail() {
        struct SeekLog {
            data: Vec<u8>,
            pos: u64,
            seeks: Vec<u64>,
        }
        impl Read for SeekLog {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let start = self.pos as usize;
                if start >= self.data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(self.data.len() - start);
                buf[..n].copy_from_slice(&self.data[start..start + n]);
                self.pos += n as u64;
                Ok(n)
            }
        }
        impl Seek for SeekLog {
            fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
                let new = match from {
                    SeekFrom::Start(o) => o as i64,
                    SeekFrom::End(o) => self.data.len() as i64 + o,
                    SeekFrom::Current(o) => self.pos as i64 + o,
                };
                self.pos = new.max(0) as u64;
                self.seeks.push(self.pos);
                Ok(self.pos)
            }
        }

        let body = vec![3u8; 512 * 1024];
        let sample = ratarmount_index::NESTED_FINGERPRINT_SAMPLE as u64;
        let mut expensive = SeekLog {
            data: body.clone(),
            pos: 0,
            seeks: Vec::new(),
        };
        let fp = fingerprint_nested_body(&mut expensive, body.len() as u64, false).unwrap();
        assert!(fp.suffix_sha256.is_empty());
        assert!(fp.mid_sha256.is_empty());
        assert!(
            expensive.seeks.iter().all(|&p| p == 0 || p <= sample),
            "progressive fingerprint sought mid/tail: {:?}",
            expensive.seeks
        );

        let mut cheap = SeekLog {
            data: body,
            pos: 0,
            seeks: Vec::new(),
        };
        let _ = fingerprint_nested_body(&mut cheap, 512 * 1024, true).unwrap();
        assert!(
            cheap.seeks.iter().any(|&p| p > sample * 2),
            "cheap fingerprint should still sample mid/tail: {:?}",
            cheap.seeks
        );
    }

    /// Regression: nested ZIP durable warm remount via shipped `open_nested_reader_fn`.
    /// First open persists into outer `nestedindexes`; second open imports compact-only.
    #[test]
    fn nested_durable_zip_warm_remount_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let zip_bytes = make_nested_zip_bytes(dir.path());
        let body_size = zip_bytes.len() as u64;
        let outer_idx = dir.path().join("outer-for-nested.index.sqlite");
        // Shell outer index (no outer files table required for nestedindexes).
        {
            let mut idx =
                SqliteIndex::create_writable(Some(&outer_idx)).expect("create outer index");
            idx.ensure_nested_indexes_table()
                .expect("nestedindexes DDL");
            idx.publish_tmp().expect("publish outer index");
            drop(idx);
        }

        let opener = open_nested_reader_fn(OpenOptions {
            index_compact_only: true,
            ..Default::default()
        });
        let ctx_write = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(512),
            member_path: "inner-durable.zip".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let cold = opener(
            Box::new(std::io::Cursor::new(zip_bytes.clone())),
            Path::new("inner-durable.zip"),
            ctx_write.clone(),
        )
        .expect("cold nested ZIP open");
        assert_eq!(
            read_all(cold.as_ref(), "/hello.txt"),
            b"durable-nested-hello\n"
        );
        drop(cold);

        // Structural: outer index holds nestedindexes row.
        let key = NestedMemberKey {
            member_path: "inner-durable.zip".into(),
            offsetheader: Some(512),
            body_size,
        };
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).expect("reopen outer");
            assert!(
                idx.has_nested_index_key(&key).expect("has key"),
                "first open must persist nested durable index"
            );
            let mut c = std::io::Cursor::new(zip_bytes.clone());
            let fp = NestedBodyFingerprint::from_seekable_body(&mut c, body_size).unwrap();
            let blob = idx
                .get_nested_index(&key, &fp, NESTED_FORMAT_ZIP)
                .expect("get")
                .expect("fingerprint must match stored nested index");
            assert_eq!(blob.format, NESTED_FORMAT_ZIP);
            assert!(!blob.rows.is_empty());
            // Import path produces compact-only live store.
            let warm_idx =
                SqliteIndex::create_compact_from_nested_blob(&blob).expect("import blob");
            assert!(warm_idx.is_compact_only());
            assert!(warm_idx.lookup("/hello.txt", 0).ok().flatten().is_some());
        }

        // Second open via shipped opener must load durable (import hit) and list correctly.
        let ctx_read = NestedOpenContext {
            write_nested_index: false,
            ..ctx_write
        };
        let warm = opener(
            Box::new(std::io::Cursor::new(zip_bytes.clone())),
            Path::new("inner-durable.zip"),
            ctx_read,
        )
        .expect("warm nested ZIP open");
        assert_eq!(
            read_all(warm.as_ref(), "/hello.txt"),
            b"durable-nested-hello\n"
        );
        let mid = read_seek_mid(warm.as_ref(), "/seek.bin", 4);
        assert_eq!(mid.as_slice(), b"EFGHIJKLMNOP");
    }

    /// Regression: nested TAR durable warm remount via shipped opener.
    #[test]
    fn nested_durable_tar_warm_remount_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("tar-data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("payload.txt"), b"tar-durable-payload\n").unwrap();
        let tar_path = dir.path().join("inner-durable.tar");
        assert!(std::process::Command::new("tar")
            .args(["-cf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&data)
            .arg("payload.txt")
            .status()
            .unwrap()
            .success());
        let tar_bytes = std::fs::read(&tar_path).unwrap();
        let body_size = tar_bytes.len() as u64;
        let outer_idx = dir.path().join("outer-tar-nested.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }

        let opener = open_nested_reader_fn(OpenOptions::default());
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(0),
            member_path: "inner-durable.tar".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let cold = opener(
            Box::new(std::io::Cursor::new(tar_bytes.clone())),
            Path::new("inner-durable.tar"),
            ctx.clone(),
        )
        .expect("cold nested TAR");
        assert_eq!(
            read_all(cold.as_ref(), "/payload.txt"),
            b"tar-durable-payload\n"
        );
        drop(cold);

        let key = NestedMemberKey {
            member_path: "inner-durable.tar".into(),
            offsetheader: Some(0),
            body_size,
        };
        let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
        assert!(idx.has_nested_index_key(&key).unwrap());

        let warm = opener(
            Box::new(std::io::Cursor::new(tar_bytes)),
            Path::new("inner-durable.tar"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        )
        .expect("warm nested TAR");
        assert_eq!(
            read_all(warm.as_ref(), "/payload.txt"),
            b"tar-durable-payload\n"
        );
    }

    /// Regression (R6-K8, r11 review nit 6): the warm load of a nested file
    /// table opened the outer index with `open_read_only`, which made SQLite
    /// create `-wal` / `-shm` beside a WAL sidecar it was only asked to read.
    #[test]
    fn nested_durable_warm_load_creates_no_side_files() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("tar-data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("payload.txt"), b"tar-durable-payload\n").unwrap();
        let tar_path = dir.path().join("inner-durable.tar");
        assert!(std::process::Command::new("tar")
            .args(["-cf"])
            .arg(&tar_path)
            .arg("-C")
            .arg(&data)
            .arg("payload.txt")
            .status()
            .unwrap()
            .success());
        let tar_bytes = std::fs::read(&tar_path).unwrap();
        let body_size = tar_bytes.len() as u64;
        let outer_idx = dir.path().join("outer-tar-nested.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(0),
            member_path: "inner-durable.tar".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        drop(
            opener(
                Box::new(std::io::Cursor::new(tar_bytes.clone())),
                Path::new("inner-durable.tar"),
                ctx.clone(),
            )
            .expect("cold nested TAR"),
        );
        for suffix in ["-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", outer_idx.display()));
        }
        let names = || {
            let mut all: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            all.sort();
            all
        };
        let (listing, bytes) = (names(), std::fs::read(&outer_idx).unwrap());
        let warm = opener(
            Box::new(std::io::Cursor::new(tar_bytes)),
            Path::new("inner-durable.tar"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        )
        .expect("warm nested TAR");
        assert_eq!(
            read_all(warm.as_ref(), "/payload.txt"),
            b"tar-durable-payload\n"
        );
        drop(warm);
        assert_eq!(names(), listing, "the warm load created files");
        assert!(
            std::fs::read(&outer_idx).unwrap() == bytes,
            "sidecar rewritten"
        );
    }

    /// Regression: fingerprint mismatch must not reuse stale nested index.
    #[test]
    fn nested_durable_zip_invalidates_on_body_change() {
        let dir = tempfile::tempdir().unwrap();
        let zip_a = make_nested_zip_bytes(dir.path());
        let body_size = zip_a.len() as u64;
        // Same size, different content: rewrite a payload and re-zip with fixed-size padding.
        let data = dir.path().join("zip-b-data");
        std::fs::create_dir_all(&data).unwrap();
        // Keep total archive size equal by matching store layout carefully is hard;
        // instead mutate one byte of zip_a in place after copy (same size).
        let mut zip_b = zip_a.clone();
        // Flip a non-header-ish byte in the middle of the body when possible.
        let mid = zip_b.len() / 2;
        zip_b[mid] ^= 0xff;
        assert_eq!(zip_a.len(), zip_b.len());

        let outer_idx = dir.path().join("outer-inv.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(100),
            member_path: "inner.zip".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let _ = opener(
            Box::new(std::io::Cursor::new(zip_a.clone())),
            Path::new("inner.zip"),
            ctx.clone(),
        )
        .expect("store A");

        let key = NestedMemberKey {
            member_path: "inner.zip".into(),
            offsetheader: Some(100),
            body_size,
        };
        let mut ca = std::io::Cursor::new(zip_a);
        let fp_a = NestedBodyFingerprint::from_seekable_body(&mut ca, body_size).unwrap();
        let mut cb = std::io::Cursor::new(zip_b.clone());
        let fp_b = NestedBodyFingerprint::from_seekable_body(&mut cb, body_size).unwrap();
        assert!(
            !fp_a.matches(&fp_b),
            "mutated body must change nested fingerprint"
        );

        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(idx.has_nested_index_key(&key).unwrap());
            assert!(
                idx.get_nested_index(&key, &fp_b, NESTED_FORMAT_ZIP)
                    .unwrap()
                    .is_none(),
                "stale nested index must not match new fingerprint"
            );
        }

        // Opening mutated body: may fail as ZIP if we corrupted structure, or succeed cold.
        // Either way, must not silently serve A's file table as success with wrong fp.
        let open_b = opener(
            Box::new(std::io::Cursor::new(zip_b)),
            Path::new("inner.zip"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        );
        match open_b {
            Ok(ms) => {
                // Cold rebuild of a still-valid ZIP would be OK; ensure we can list.
                // If mutation broke CD, open would have failed.
                let _ = ms.list("/");
            }
            Err(_) => {
                // Corrupt ZIP after flip — acceptable; critical is no wrong durable hit.
            }
        }
    }

    /// Regression: no durable nested write when outer index is :memory: / write disabled.
    #[test]
    fn nested_durable_zip_policy_no_write_memory_or_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let zip_bytes = make_nested_zip_bytes(dir.path());
        let body_size = zip_bytes.len() as u64;
        let outer_idx = dir.path().join("policy.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());

        // write_nested_index=false → no store
        let _ = opener(
            Box::new(std::io::Cursor::new(zip_bytes.clone())),
            Path::new("inner.zip"),
            NestedOpenContext {
                member_size: body_size,
                offsetheader: Some(1),
                member_path: "inner.zip".into(),
                outer_index_path: Some(outer_idx.clone()),
                write_nested_index: false,
                parent_is_root: false,
                body_seek_is_cheap: true,
            },
        )
        .expect("open without write");
        let key = NestedMemberKey {
            member_path: "inner.zip".into(),
            offsetheader: Some(1),
            body_size,
        };
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(
                !idx.has_nested_index_key(&key).unwrap(),
                "write_nested_index=false must not persist nestedindexes"
            );
        }

        // No outer path → no store
        let _ = opener(
            Box::new(std::io::Cursor::new(zip_bytes)),
            Path::new("inner.zip"),
            NestedOpenContext {
                member_size: body_size,
                offsetheader: Some(2),
                member_path: "inner.zip".into(),
                outer_index_path: None,
                write_nested_index: true,
                parent_is_root: false,
                body_seek_is_cheap: true,
            },
        )
        .expect("open without outer path");
        // Outer file unchanged for key with oh=2
        let key2 = NestedMemberKey {
            member_path: "inner.zip".into(),
            offsetheader: Some(2),
            body_size,
        };
        let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
        assert!(!idx.has_nested_index_key(&key2).unwrap());
    }

    /// End-to-end: outer TAR + nested ZIP via AutoMount + recursive build, durable side table.
    #[test]
    fn nested_durable_zip_via_automount_outer_index() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let zip_bytes = make_nested_zip_bytes(dir.path());
        let zip_path = dir.path().join("inner-durable.zip");
        std::fs::write(&zip_path, &zip_bytes).unwrap();
        let outer_tar = dir.path().join("outer.tar");
        assert!(Command::new("tar")
            .args(["-cf"])
            .arg(&outer_tar)
            .arg("-C")
            .arg(dir.path())
            .arg("inner-durable.zip")
            .status()
            .unwrap()
            .success());
        let index_path = dir.path().join("outer.tar.index.sqlite");

        let mut opts = OpenOptions {
            index_file_path: Some(index_path.clone()),
            write_index: true,
            recursion_depth: Some(2),
            ..Default::default()
        };
        let comp = CompositingOptions {
            recursive: true,
            lazy: false,
            file_versions: false,
            prefix: None,
            strip_recursive_extension: false,
            transform_recursive: None,
            transform: None,
            disable_union_mount: false,
            recursive_extensions: None,
            union_cache: Default::default(),
            parallel_nested_threads: 1,
        };
        let bundle = build_mount_source_ex(
            std::slice::from_ref(&outer_tar),
            &mut opts,
            true,
            comp.clone(),
        )
        .expect("first mount with recursive nested");
        // Touch nested content (eager scan should have opened inner.zip).
        let fi = bundle
            .source
            .lookup("/inner-durable.zip/hello.txt", 0)
            .or_else(|| bundle.source.lookup("/inner-durable/hello.txt", 0));
        assert!(
            fi.is_some(),
            "nested ZIP member must be visible via AutoMount"
        );
        let fi = fi.unwrap();
        let mut r = bundle.source.open(&fi, 0).unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
        assert_eq!(buf, b"durable-nested-hello\n");
        drop(bundle);

        assert!(
            index_path.is_file(),
            "outer index must exist after first mount"
        );
        // nestedindexes row: key uses AutoMount member path + parent offsetheader + size.
        let body_size = zip_bytes.len() as u64;
        let idx = SqliteIndex::open_read_only(&index_path).expect("open outer index");
        let oh = idx.list("/").ok().flatten().and_then(|m| {
            m.iter().find_map(|(name, fi)| {
                if name == "inner-durable.zip" {
                    fi.userdata.iter().rev().find_map(|u| match u {
                        ratarmount_core::UserData::Tar(t) => t.offsetheader.map(|v| v as i64),
                        _ => None,
                    })
                } else {
                    None
                }
            })
        });
        let key = NestedMemberKey {
            member_path: "inner-durable.zip".into(),
            offsetheader: oh,
            body_size,
        };
        assert!(
            idx.has_nested_index_key(&key).unwrap_or(false)
                || idx
                    .has_nested_index_key(&NestedMemberKey {
                        member_path: "inner-durable.zip".into(),
                        offsetheader: None,
                        body_size,
                    })
                    .unwrap_or(false),
            "AutoMount nested ZIP open must store nestedindexes for inner-durable.zip \
             (body_size={body_size}, oh={oh:?})"
        );
        drop(idx);

        // Second mount: warm nested load; still serves content.
        let bundle2 =
            build_mount_source_ex(&[outer_tar], &mut opts, false, comp).expect("second warm mount");
        let fi2 = bundle2
            .source
            .lookup("/inner-durable.zip/hello.txt", 0)
            .or_else(|| bundle2.source.lookup("/inner-durable/hello.txt", 0))
            .expect("warm nested lookup");
        let mut r2 = bundle2.source.open(&fi2, 0).unwrap();
        let mut buf2 = Vec::new();
        std::io::Read::read_to_end(&mut r2, &mut buf2).unwrap();
        assert_eq!(buf2, b"durable-nested-hello\n");
    }

    /// Regression: nested 7z durable warm remount via shipped `open_nested_reader_fn`.
    #[test]
    fn nested_durable_7z_warm_remount_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"sevenzip-durable-payload\n";
        let data = dir.path().join("hello.txt");
        std::fs::write(&data, payload).unwrap();
        let Some(sz_path) = (|| {
            let out = dir.path().join("inner-durable.7z");
            for bin in ["7z", "7za"] {
                let status = std::process::Command::new(bin)
                    .args(["a", "-t7z", "-mx0", "-y"])
                    .arg(&out)
                    .arg(&data)
                    .status();
                if matches!(status, Ok(s) if s.success()) && out.exists() {
                    return Some(out);
                }
            }
            None
        })() else {
            eprintln!("skip: 7z/7za not available");
            return;
        };
        let sz_bytes = std::fs::read(&sz_path).unwrap();
        let body_size = sz_bytes.len() as u64;
        let outer_idx = dir.path().join("outer-7z-nested.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(0),
            member_path: "inner-durable.7z".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let cold = opener(
            Box::new(std::io::Cursor::new(sz_bytes.clone())),
            Path::new("inner-durable.7z"),
            ctx.clone(),
        )
        .expect("cold nested 7z");
        assert_eq!(read_all(cold.as_ref(), "/hello.txt"), payload);
        drop(cold);

        let key = NestedMemberKey {
            member_path: "inner-durable.7z".into(),
            offsetheader: Some(0),
            body_size,
        };
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(
                idx.has_nested_index_key(&key).unwrap(),
                "first open must persist nested 7z durable index"
            );
            let mut c = std::io::Cursor::new(sz_bytes.clone());
            let fp = NestedBodyFingerprint::from_seekable_body(&mut c, body_size).unwrap();
            let blob = idx
                .get_nested_index(&key, &fp, NESTED_FORMAT_SEVENZIP)
                .unwrap()
                .expect("fingerprint must match stored 7z nested index");
            assert_eq!(blob.format, NESTED_FORMAT_SEVENZIP);
            assert!(
                blob.has_sevenzip_structure(),
                "stored nested 7z blob must include structure sidecars"
            );
            let warm_idx = SqliteIndex::create_compact_from_nested_blob(&blob).unwrap();
            assert!(warm_idx.is_compact_only());
            // Direct durable import (shipped open path used by factory warm hit).
            let direct = SevenZipMountSource::open_from_reader_with_durable(
                std::io::Cursor::new(sz_bytes.clone()),
                "inner-durable.7z",
                &blob,
                &OpenOptions {
                    index_compact_only: true,
                    ..OpenOptions::default()
                },
            )
            .expect("structure warm open");
            assert!(
                direct.opened_from_durable_structure(),
                "import must rebuild structure without header re-parse"
            );
            assert_eq!(read_all(&direct, "/hello.txt"), payload);
        }

        let warm = opener(
            Box::new(std::io::Cursor::new(sz_bytes)),
            Path::new("inner-durable.7z"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        )
        .expect("warm nested 7z");
        assert_eq!(read_all(warm.as_ref(), "/hello.txt"), payload);
    }

    /// Regression: nested CPIO durable warm remount via shipped opener.
    #[cfg(feature = "cpio")]
    #[test]
    fn nested_durable_cpio_warm_remount_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"cpio-durable-SEEK-payload";
        let mode = ratarmount_core::S_IFREG | 0o644;
        let cpio_bytes = build_newc_cpio("nested.txt", payload, mode);
        let body_size = cpio_bytes.len() as u64;
        let outer_idx = dir.path().join("outer-cpio-nested.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(0),
            member_path: "inner.cpio".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let cold = opener(
            Box::new(std::io::Cursor::new(cpio_bytes.clone())),
            Path::new("inner.cpio"),
            ctx.clone(),
        )
        .expect("cold nested CPIO");
        assert_eq!(read_all(cold.as_ref(), "/nested.txt"), payload);
        drop(cold);

        let key = NestedMemberKey {
            member_path: "inner.cpio".into(),
            offsetheader: Some(0),
            body_size,
        };
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(idx.has_nested_index_key(&key).unwrap());
            let mut c = std::io::Cursor::new(cpio_bytes.clone());
            let fp = NestedBodyFingerprint::from_seekable_body(&mut c, body_size).unwrap();
            let blob = idx
                .get_nested_index(&key, &fp, NESTED_FORMAT_CPIO)
                .unwrap()
                .expect("stored CPIO nested index");
            assert!(SqliteIndex::create_compact_from_nested_blob(&blob)
                .unwrap()
                .is_compact_only());
        }

        let warm = opener(
            Box::new(std::io::Cursor::new(cpio_bytes)),
            Path::new("inner.cpio"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        )
        .expect("warm nested CPIO");
        assert_eq!(read_all(warm.as_ref(), "/nested.txt"), payload);
        let mid = read_seek_mid(warm.as_ref(), "/nested.txt", 5);
        assert_eq!(mid.as_slice(), &payload[5..]);
    }

    /// Regression: nested AR durable warm remount via shipped opener.
    #[cfg(feature = "ar")]
    #[test]
    fn nested_durable_ar_warm_remount_via_opener() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"ar-durable-SEEK-payload-xyz";
        let ar_bytes = synthetic_ar("member.txt", payload);
        let body_size = ar_bytes.len() as u64;
        let outer_idx = dir.path().join("outer-ar-nested.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(0),
            member_path: "inner.a".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let cold = opener(
            Box::new(std::io::Cursor::new(ar_bytes.clone())),
            Path::new("inner.a"),
            ctx.clone(),
        )
        .expect("cold nested AR");
        assert_eq!(read_all(cold.as_ref(), "/member.txt"), payload);
        drop(cold);

        let key = NestedMemberKey {
            member_path: "inner.a".into(),
            offsetheader: Some(0),
            body_size,
        };
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(idx.has_nested_index_key(&key).unwrap());
            let mut c = std::io::Cursor::new(ar_bytes.clone());
            let fp = NestedBodyFingerprint::from_seekable_body(&mut c, body_size).unwrap();
            let blob = idx
                .get_nested_index(&key, &fp, NESTED_FORMAT_AR)
                .unwrap()
                .expect("stored AR nested index");
            assert_eq!(blob.format, NESTED_FORMAT_AR);
        }

        let warm = opener(
            Box::new(std::io::Cursor::new(ar_bytes)),
            Path::new("inner.a"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        )
        .expect("warm nested AR");
        assert_eq!(read_all(warm.as_ref(), "/member.txt"), payload);
        let mid = read_seek_mid(warm.as_ref(), "/member.txt", 3);
        assert_eq!(mid.as_slice(), &payload[3..]);
    }

    /// Regression: nested 7z fingerprint mismatch rejects stale blob; policy skips write.
    #[test]
    fn nested_durable_7z_invalidates_and_policy() {
        let dir = tempfile::tempdir().unwrap();
        let data_a = dir.path().join("a.txt");
        std::fs::write(&data_a, b"payload-A-same-size!!\n").unwrap();
        let data_b = dir.path().join("b.txt");
        std::fs::write(&data_b, b"payload-B-same-size!!\n").unwrap();
        let mk7z = |name: &str, member: &Path| -> Option<PathBuf> {
            let out = dir.path().join(name);
            for bin in ["7z", "7za"] {
                let status = std::process::Command::new(bin)
                    .args(["a", "-t7z", "-mx0", "-y"])
                    .arg(&out)
                    .arg(member)
                    .status();
                if matches!(status, Ok(s) if s.success()) && out.exists() {
                    return Some(out);
                }
            }
            None
        };
        let Some(path_a) = mk7z("a.7z", &data_a) else {
            eprintln!("skip: 7z/7za not available");
            return;
        };
        let Some(path_b) = mk7z("b.7z", &data_b) else {
            eprintln!("skip: 7z/7za not available");
            return;
        };
        let bytes_a = std::fs::read(&path_a).unwrap();
        let mut bytes_b = std::fs::read(&path_b).unwrap();
        // Prefer same-size bodies for fingerprint-only invalidation when possible.
        if bytes_a.len() != bytes_b.len() {
            // Fall back: mutate mid byte of A for size-stable mismatch.
            bytes_b = bytes_a.clone();
            let mid = bytes_b.len() / 2;
            bytes_b[mid] ^= 0xff;
        }
        let body_size = bytes_a.len() as u64;
        assert_eq!(bytes_a.len(), bytes_b.len());

        let outer_idx = dir.path().join("outer-7z-pol.index.sqlite");
        {
            let mut idx = SqliteIndex::create_writable(Some(&outer_idx)).unwrap();
            idx.ensure_nested_indexes_table().unwrap();
            idx.publish_tmp().unwrap();
        }
        let opener = open_nested_reader_fn(OpenOptions::default());

        // Policy: write_nested_index=false → no store
        let _ = opener(
            Box::new(std::io::Cursor::new(bytes_a.clone())),
            Path::new("inner.7z"),
            NestedOpenContext {
                member_size: body_size,
                offsetheader: Some(1),
                member_path: "inner.7z".into(),
                outer_index_path: Some(outer_idx.clone()),
                write_nested_index: false,
                parent_is_root: false,
                body_seek_is_cheap: true,
            },
        )
        .expect("7z open without write");
        let key_pol = NestedMemberKey {
            member_path: "inner.7z".into(),
            offsetheader: Some(1),
            body_size,
        };
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(!idx.has_nested_index_key(&key_pol).unwrap());
        }

        // Store then invalidate on body change
        let ctx = NestedOpenContext {
            member_size: body_size,
            offsetheader: Some(2),
            member_path: "inner.7z".into(),
            outer_index_path: Some(outer_idx.clone()),
            write_nested_index: true,
            parent_is_root: false,
            body_seek_is_cheap: true,
        };
        let _ = opener(
            Box::new(std::io::Cursor::new(bytes_a.clone())),
            Path::new("inner.7z"),
            ctx.clone(),
        )
        .expect("store 7z durable");
        let key = NestedMemberKey {
            member_path: "inner.7z".into(),
            offsetheader: Some(2),
            body_size,
        };
        let mut ca = std::io::Cursor::new(bytes_a);
        let fp_a = NestedBodyFingerprint::from_seekable_body(&mut ca, body_size).unwrap();
        let mut cb = std::io::Cursor::new(bytes_b.clone());
        let fp_b = NestedBodyFingerprint::from_seekable_body(&mut cb, body_size).unwrap();
        assert!(!fp_a.matches(&fp_b));
        {
            let idx = SqliteIndex::open_read_only(&outer_idx).unwrap();
            assert!(idx.has_nested_index_key(&key).unwrap());
            assert!(idx
                .get_nested_index(&key, &fp_b, NESTED_FORMAT_SEVENZIP)
                .unwrap()
                .is_none());
        }
        // Opening B must not import A's table (cold open or error if mutation broke archive).
        let _ = opener(
            Box::new(std::io::Cursor::new(bytes_b)),
            Path::new("inner.7z"),
            NestedOpenContext {
                write_nested_index: false,
                ..ctx
            },
        );
    }

    /// Regression: (R11-S7, #151; live callers of the SQLAR byte probes,
    /// factory `FormatBackend::Sqlar`: `looks_like_sqlar` and
    /// `SqlarMountSource::open`): the factory's SQLAR probe read the file raw
    /// and released the lock of a connection of this process on it.
    ///
    /// #196: the rule for the rest of the chain is the residual one. This test
    /// calls only `FormatBackend::Sqlar`. Earlier backends' `looks_like_*`
    /// (7z, zip, and the others ahead of SQLAR) still use `File::open`, one
    /// open and close each, and are not covered here.
    #[cfg(all(unix, feature = "sqlar"))]
    #[test]
    fn regression_sqlar_header_probes_keep_sqlar_lock_factory() {
        use ratarmount_index::managed_read::lock_probe::other_process_sees_lock;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("a.sqlar");
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE sqlar(name TEXT PRIMARY KEY, mode INT, mtime INT, sz INT, data BLOB);
             INSERT INTO sqlar VALUES ('hello.txt', 33188, 0, 5, 'hello');",
        )
        .unwrap();
        drop(c);
        let h = rusqlite::Connection::open(&path).unwrap();
        h.execute_batch("BEGIN").unwrap();
        let _: i64 = h
            .query_row("SELECT count(*) FROM sqlar", [], |r| r.get(0))
            .unwrap();
        assert!(other_process_sees_lock(&path));
        let src = try_open_format_backend(
            &path,
            FormatBackend::Sqlar,
            &mut || Ok(None),
            &OpenOptions::default(),
            false,
        )
        .unwrap()
        .expect("SQLAR backend");
        assert!(src.lookup("/hello.txt", 0).is_some());
        drop(src);
        assert!(
            other_process_sees_lock(&path),
            "factory probes kept the lock"
        );
        assert!(!ratarmount_formats_sqlar::looks_like_encrypted_sqlar(&path));
        assert!(other_process_sees_lock(&path));
        drop(h);
    }

    /// Regression (Keystone follow-up): secondary formats opened over a
    /// [`SeekableBody`] (e.g. `.cpio.gz`, `.cpio.xz`, remote `.cpio.zst`) must
    /// inherit the body's `is_immutable()` guarantee rather than hard-coding
    /// `true`, while local plain `.cpio`, `.tar`, `.tar.zst`, and fd-pinned
    /// `.cpio.zst` keep `true`.
    #[cfg(feature = "cpio")]
    #[test]
    fn regression_factory_compressed_secondary_formats_inherit_body_immutability() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let mode = ratarmount_core::S_IFREG | 0o644;
        let cpio_v1 = build_newc_cpio("a.txt", b"hello", mode);
        let cpio_v2 = build_newc_cpio("a.txt", b"world", mode);
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };

        // 1. Keystone's exact repro: local `.cpio.gz` via `SharedSeekableGzip` +
        //    `try_open_formats_from_seekable_body` AND `open_path` -> `is_immutable() == false`,
        //    and replacing the `.cpio.gz` on disk is observed on subsequent reads.
        let encode_gz = |data: &[u8]| {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let gz_path = dir.path().join("x.cpio.gz");
        std::fs::write(&gz_path, encode_gz(&cpio_v1)).unwrap();
        let body: Arc<dyn SeekableBody> =
            ratarmount_compress::SharedSeekableGzip::open_with_threads(&gz_path, 4096, 1).unwrap();
        assert!(!body.is_immutable());
        let src = try_open_formats_from_seekable_body(
            Path::new("x.cpio.gz"),
            Arc::clone(&body),
            None,
            &opts,
            true,
        )
        .unwrap()
        .expect("cpio.gz body must open as CPIO");
        assert!(
            !src.is_immutable(),
            "cpio-from-gzip-body source must inherit body.is_immutable() == false"
        );
        assert_eq!(read_all(src.as_ref(), "/a.txt"), b"hello");

        let opened_gz = open_path(&gz_path, &opts, true).unwrap();
        assert!(
            !opened_gz.is_immutable(),
            "open_path on local .cpio.gz must report is_immutable() == false"
        );
        assert_eq!(read_all(opened_gz.as_ref(), "/a.txt"), b"hello");

        // Replace `x.cpio.gz` on disk via rename: `SharedSeekableGzip::open_reader`
        // reopens the host path and serves v2 (proving the body is not fd-pinned).
        let gz_next = dir.path().join("x.cpio.gz.next");
        std::fs::write(&gz_next, encode_gz(&cpio_v2)).unwrap();
        std::fs::rename(&gz_next, &gz_path).unwrap();
        let src_after =
            try_open_formats_from_seekable_body(Path::new("x.cpio.gz"), body, None, &opts, true)
                .unwrap()
                .expect("cpio.gz body after rename");
        assert!(!src_after.is_immutable());
        assert_eq!(read_all(src_after.as_ref(), "/a.txt"), b"world");

        // 2. Local `.cpio.xz` (`SeekableXz` reopens path) -> `is_immutable() == false`.
        if let Ok(mut child) = std::process::Command::new("xz")
            .args(["-1", "-c"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            child.stdin.take().unwrap().write_all(&cpio_v1).unwrap();
            let out = child.wait_with_output().unwrap();
            if out.status.success() {
                let xz_path = dir.path().join("x.cpio.xz");
                std::fs::write(&xz_path, &out.stdout).unwrap();
                let opened_xz = open_path(&xz_path, &opts, true).unwrap();
                assert!(
                    !opened_xz.is_immutable(),
                    "open_path on local .cpio.xz must report is_immutable() == false"
                );
            }
        }

        // 3. Multi-frame `.cpio.zst`: local fd-pinned `ZstdBackend::File` -> `true`,
        //    shared/remote reader `ZstdBackend::Shared` -> `false`.
        let mut zst_bytes = Vec::new();
        for chunk in cpio_v1.chunks(cpio_v1.len() / 2) {
            zst_bytes.extend_from_slice(&ratarmount_compress::encode_zstd_frame(chunk, 1).unwrap());
        }
        let zst_path = dir.path().join("x.cpio.zst");
        std::fs::write(&zst_path, &zst_bytes).unwrap();
        let opened_zst = open_path(&zst_path, &opts, true).unwrap();
        assert!(
            opened_zst.is_immutable(),
            "local fd-pinned multi-frame .cpio.zst must report is_immutable() == true"
        );
        let remote_zst_body = ratarmount_compress::open_seekable_zstd_from_reader(
            std::io::Cursor::new(zst_bytes),
            "https://example.invalid/x.cpio.zst",
        )
        .unwrap();
        assert!(!remote_zst_body.is_immutable());
        let remote_cpio_zst = try_open_formats_from_seekable_body(
            Path::new("https://example.invalid/x.cpio.zst"),
            remote_zst_body,
            None,
            &opts,
            true,
        )
        .unwrap()
        .expect("remote cpio.zst");
        assert!(
            !remote_cpio_zst.is_immutable(),
            "remote/shared .cpio.zst must report is_immutable() == false"
        );

        // 4. Local plain `.cpio`, local plain `.tar`, and local `.tar.zst` stay `true`.
        let cpio_path = dir.path().join("plain.cpio");
        std::fs::write(&cpio_path, &cpio_v1).unwrap();
        let plain_cpio = open_path(&cpio_path, &opts, true).unwrap();
        assert!(plain_cpio.is_immutable());

        let tar_path = make_tiny_plain_tar(dir.path());
        let tar_bytes = std::fs::read(&tar_path).unwrap();
        let plain_tar = open_path(&tar_path, &opts, true).unwrap();
        assert!(plain_tar.is_immutable());

        let mut tarzst_bytes = Vec::new();
        for chunk in tar_bytes.chunks(tar_bytes.len() / 2) {
            tarzst_bytes
                .extend_from_slice(&ratarmount_compress::encode_zstd_frame(chunk, 1).unwrap());
        }
        let tarzst_path = dir.path().join("plain.tar.zst");
        std::fs::write(&tarzst_path, &tarzst_bytes).unwrap();
        let plain_tarzst = open_path(&tarzst_path, &opts, true).unwrap();
        assert!(plain_tarzst.is_immutable());
    }

    /// Regression (Keystone follow-up): secondary formats opened through the
    /// `open_nested_reader_fn` reader choke point (cpio, iso9660, squashfs, ar)
    /// must report `is_immutable() == false` while preserving full `MountSource`
    /// delegation.
    #[test]
    fn regression_factory_reader_choke_point_is_not_immutable() {
        let opts = OpenOptions {
            index_in_memory: true,
            ..Default::default()
        };
        let opener = open_nested_reader_fn(opts);

        #[cfg(feature = "cpio")]
        {
            let mode = ratarmount_core::S_IFREG | 0o644;
            let bytes = build_newc_cpio("a.txt", b"reader-cpio", mode);
            let src = opener(
                Box::new(std::io::Cursor::new(bytes)),
                Path::new("inner.cpio"),
                NestedOpenContext::default(),
            )
            .expect("reader cpio");
            assert!(!src.is_immutable(), "reader-backed cpio must be mutable");
            assert!(src.exists("/a.txt"));
            assert!(!src.is_dir("/a.txt"));
            assert!(src.is_dir("/"));
            assert_eq!(src.versions("/a.txt"), 1);
            assert!(src.list_mode("/").is_some());
            assert!(src.list_dirents("/").is_some());
            assert_eq!(read_all(src.as_ref(), "/a.txt"), b"reader-cpio");
        }

        #[cfg(feature = "iso9660")]
        {
            // Minimal valid ISO 9660 (PVD at sector 16 + root dir + one data extent).
            const SECTOR: usize = 2048;
            let payload = b"reader-iso";
            let mut img = vec![0u8; 20 * SECTOR];
            let dir_rec = |extent: u32, size: u32, is_dir: bool, name: &[u8]| {
                let mut len = 33 + name.len();
                if len % 2 == 1 {
                    len += 1;
                }
                let mut rec = vec![0u8; len];
                rec[0] = len as u8;
                rec[2..6].copy_from_slice(&extent.to_le_bytes());
                rec[6..10].copy_from_slice(&extent.to_be_bytes());
                rec[10..14].copy_from_slice(&size.to_le_bytes());
                rec[14..18].copy_from_slice(&size.to_be_bytes());
                rec[25] = if is_dir { 0x02 } else { 0 };
                rec[28..30].copy_from_slice(&1u16.to_le_bytes());
                rec[30..32].copy_from_slice(&1u16.to_be_bytes());
                rec[32] = name.len() as u8;
                rec[33..33 + name.len()].copy_from_slice(name);
                rec
            };
            let pvd = 16 * SECTOR;
            img[pvd] = 1;
            img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
            img[pvd + 6] = 1;
            let root_rec = dir_rec(18, SECTOR as u32, true, &[0]);
            img[pvd + 156..pvd + 156 + root_rec.len()].copy_from_slice(&root_rec);
            let mut off = 18 * SECTOR;
            for r in [
                dir_rec(18, SECTOR as u32, true, &[0]),
                dir_rec(18, SECTOR as u32, true, &[1]),
                dir_rec(19, payload.len() as u32, false, b"A.TXT;1"),
            ] {
                img[off..off + r.len()].copy_from_slice(&r);
                off += r.len();
            }
            img[19 * SECTOR..19 * SECTOR + payload.len()].copy_from_slice(payload);

            let src = opener(
                Box::new(std::io::Cursor::new(img)),
                Path::new("remote.iso"),
                NestedOpenContext::default(),
            )
            .expect("reader iso");
            assert!(!src.is_immutable(), "reader-backed iso must be mutable");
            assert_eq!(read_all(src.as_ref(), "/A.TXT"), payload);
        }

        #[cfg(feature = "ar")]
        {
            let bytes = synthetic_ar("member.txt", b"reader-ar");
            let src = opener(
                Box::new(std::io::Cursor::new(bytes)),
                Path::new("inner.a"),
                NestedOpenContext::default(),
            )
            .expect("reader ar");
            assert!(!src.is_immutable(), "reader-backed ar must be mutable");
        }

        #[cfg(feature = "squashfs")]
        {
            let which = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p)
                    .map(|d| d.join("mksquashfs"))
                    .find(|p| p.is_file())
            });
            if let Some(mks) = which {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path().join("root");
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("f"), b"reader-sqfs").unwrap();
                let img = dir.path().join("inner.squashfs");
                let status = std::process::Command::new(mks)
                    .args([
                        root.to_str().unwrap(),
                        img.to_str().unwrap(),
                        "-comp",
                        "gzip",
                        "-noappend",
                    ])
                    .status()
                    .unwrap();
                if status.success() {
                    let bytes = std::fs::read(&img).unwrap();
                    let src = opener(
                        Box::new(std::io::Cursor::new(bytes)),
                        Path::new("inner.squashfs"),
                        NestedOpenContext::default(),
                    )
                    .expect("reader squashfs");
                    assert!(
                        !src.is_immutable(),
                        "reader-backed squashfs must be mutable"
                    );
                    assert_eq!(read_all(src.as_ref(), "/f"), b"reader-sqfs");
                } else {
                    eprintln!("skip: mksquashfs failed");
                }
            } else {
                eprintln!("skip: mksquashfs not available");
            }
        }
    }
}

#[cfg(all(test, feature = "tensors"))]
#[path = "factory_tensors_tests.rs"]
mod tensors_tests;

#[cfg(test)]
#[path = "factory_served_tests.rs"]
mod served_tests;

#[cfg(all(test, feature = "git", unix))]
mod git_tests {
    use super::*;

    /// Regression: local Git URL aliases must force Git mode throughout composition.
    #[test]
    fn regression_git_url_alias_forces_pinned_local_tree() {
        let temp = tempfile::tempdir().unwrap();
        for bare in [false, true] {
            let path = temp.path().join(if bare {
                "bare @repo.git"
            } else {
                "working @repo"
            });
            let repo = if bare {
                git2::Repository::init_bare(&path)
            } else {
                git2::Repository::init(&path)
            }
            .unwrap();
            let signature = git2::Signature::now("Test", "test@example.com").unwrap();
            let mut builder = repo.treebuilder(None).unwrap();
            builder
                .insert("file", repo.blob(b"original").unwrap(), 0o100644)
                .unwrap();
            let tree = repo.find_tree(builder.write().unwrap()).unwrap();
            let first = repo
                .commit(Some("HEAD"), &signature, &signature, "first", &tree, &[])
                .unwrap();
            builder
                .insert("file", repo.blob(b"later").unwrap(), 0o100644)
                .unwrap();
            let tree = repo.find_tree(builder.write().unwrap()).unwrap();
            repo.commit(
                Some("HEAD"),
                &signature,
                &signature,
                "later",
                &tree,
                &[&repo.find_commit(first).unwrap()],
            )
            .unwrap();
            for path in [&path, &repo.path().to_owned()] {
                let encoded = path
                    .to_str()
                    .unwrap()
                    .replace('%', "%25")
                    .replace(' ', "%20")
                    .replace('@', "%40");
                let url = PathBuf::from(format!("git://{encoded}#{first}"));
                assert!(input_is_git(&url, &OpenOptions::default()));
                let bundle = build_mount_source_ex(
                    std::slice::from_ref(&url),
                    &mut OpenOptions::default(),
                    false,
                    CompositingOptions::default(),
                )
                .unwrap();
                let info = bundle.source.lookup("/file", 0).unwrap();
                assert_eq!(bundle.source.read(&info, 99, 0).unwrap(), b"original");
                assert!(bundle.source.lookup("/.git", 0).is_none());
                assert!(open_path(
                    &url,
                    &OpenOptions {
                        git_ref: Some("HEAD".into()),
                        ..Default::default()
                    },
                    false
                )
                .is_err());
                let head = open_path(
                    Path::new(&format!("git://{encoded}")),
                    &OpenOptions::default(),
                    false,
                )
                .unwrap();
                assert_eq!(
                    head.read(&head.lookup("file", 0).unwrap(), 99, 0).unwrap(),
                    b"later"
                );
                let explicit = open_path(
                    Path::new(&format!("git://{encoded}")),
                    &OpenOptions {
                        git_ref: Some(first.to_string()),
                        ..Default::default()
                    },
                    false,
                )
                .unwrap();
                assert_eq!(
                    explicit
                        .read(&explicit.lookup("file", 0).unwrap(), 99, 0)
                        .unwrap(),
                    b"original"
                );
            }
            repo.reference("refs/heads/master", first, true, "fixture fallback")
                .unwrap();
            repo.set_head("refs/heads/missing").unwrap();
            let head_url = format!("git://{}", path.display());
            assert!(
                open_path(Path::new(&head_url), &OpenOptions::default(), false)
                    .err()
                    .unwrap()
                    .contains("cannot resolve git ref \"HEAD\"")
            );
        }
        assert!(
            open_path(Path::new("git://host/repo"), &OpenOptions::default(), false)
                .err()
                .unwrap()
                .contains("network git URLs are not supported; clone locally")
        );
    }

    /// Regression: the factory ignored explicit refs and mounted the future fix at HEAD.
    #[test]
    fn regression_git_ref_inline_and_options_select_same_commit() {
        if std::env::var_os("RATARMOUNT_GIT_CACHE_TEST_CHILD").is_none() {
            let cache = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "factory::git_tests::regression_git_ref_inline_and_options_select_same_commit",
                    "--exact",
                    "--nocapture",
                ])
                .env("RATARMOUNT_GIT_CACHE_TEST_CHILD", "1")
                .env("XDG_CACHE_HOME", cache.path().canonicalize().unwrap())
                .env_remove("RATARMOUNT_FORCE_GIT")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(cache.path().join("ratarmount/git-synthetic-v1").is_dir());
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("repo");
        let repo = git2::Repository::init(&path).unwrap();
        let sig = git2::Signature::now("test", "test@example.test").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder
            .insert("before", repo.blob(b"base").unwrap(), 0o100644)
            .unwrap();
        let tree = repo.find_tree(builder.write().unwrap()).unwrap();
        let first = repo
            .commit(Some("HEAD"), &sig, &sig, "base", &tree, &[])
            .unwrap();
        builder
            .insert("fix", repo.blob(b"future").unwrap(), 0o100644)
            .unwrap();
        let tree = repo.find_tree(builder.write().unwrap()).unwrap();
        repo.commit(
            Some("HEAD"),
            &sig,
            &sig,
            "fix",
            &tree,
            &[&repo.find_commit(first).unwrap()],
        )
        .unwrap();
        // Plain worktrees retain their original live-folder behavior.
        let plain = open_path(&path, &OpenOptions::default(), false).unwrap();
        assert!(plain.lookup("/.git/HEAD", 0).is_some());
        assert!(plain.lookup("/before", 0).is_none());
        let options = OpenOptions {
            git_ref: Some(first.to_string()),
            ..Default::default()
        };
        let selected = open_path(&path, &options, false).unwrap();
        for input in [
            format!("{}@{first}", path.display()),
            format!("{}@{first}", repo.path().display()),
        ] {
            let inline = open_path(Path::new(&input), &OpenOptions::default(), false).unwrap();
            assert!(inline.lookup("/fix", 0).is_none());
            assert_eq!(
                inline
                    .read(&inline.lookup("/before", 0).unwrap(), 4, 0)
                    .unwrap(),
                b"base"
            );
            assert_eq!(
                selected.list_dirents("/").unwrap().len(),
                inline.list_dirents("/").unwrap().len()
            );
        }
        assert!(selected.lookup("/fix", 0).is_none());
        let ambiguous = PathBuf::from(format!("{}@{first}", path.display()));
        assert!(open_path(&ambiguous, &options, false)
            .err()
            .unwrap()
            .contains("either repo@REV or --git-ref"));
        let bad = OpenOptions {
            git_ref: Some("does-not-exist".into()),
            ..Default::default()
        };
        assert!(open_path(&path, &bad, false)
            .err()
            .unwrap()
            .contains("cannot resolve git ref"));
        let bad_inline = format!("{}@does-not-exist", repo.path().display());
        assert!(
            open_path(Path::new(&bad_inline), &OpenOptions::default(), false)
                .err()
                .unwrap()
                .contains("cannot resolve git ref")
        );
        let explicit = OpenOptions {
            git: true,
            ..Default::default()
        };
        assert!(open_path(&path, &explicit, false)
            .unwrap()
            .lookup("/fix", 0)
            .is_some());
        let synthetic = OpenOptions {
            git_synthetic_head: true,
            index_file_path: Some(dir.path().join("index.sqlite")),
            ..options
        };
        let mounted = open_path(&path, &synthetic, false).unwrap();
        assert!(mounted.lookup("/.git/index", 0).is_some());
        assert!(mounted.lookup("/fix", 0).is_none());
        assert!(!dir.path().join("git-synthetic-v1").exists());
        let without_mode = OpenOptions {
            git_synthetic_head: true,
            ..Default::default()
        };
        assert!(open_path(dir.path(), &without_mode, false)
            .err()
            .unwrap()
            .contains("require Git mode"));
        let invalid_prefix = OpenOptions {
            git: true,
            git_prefix: Some("missing".into()),
            ..Default::default()
        };
        assert!(open_path(&path, &invalid_prefix, false)
            .err()
            .unwrap()
            .contains("git prefix"));
        let mut remote_options = without_mode;
        assert!(build_mount_source(
            &[PathBuf::from("https://example.invalid/repo.tar")],
            &mut remote_options,
            false,
            false,
        )
        .err()
        .unwrap()
        .contains("local Git repository"));
    }

    fn git_env_child(name: &str, force: bool, no_home: bool) -> bool {
        if std::env::var("RATARMOUNT_GIT_REVIEW_CHILD").ok().as_deref() == Some(name) {
            return false;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                format!("factory::git_tests::{name}"),
                "--exact".into(),
                "--nocapture".into(),
            ])
            .env("RATARMOUNT_GIT_REVIEW_CHILD", name)
            .current_dir(dir.path())
            .env_remove("RATARMOUNT_FORCE_GIT")
            .env("XDG_CACHE_HOME", dir.path().canonicalize().unwrap());
        if force {
            command.env("RATARMOUNT_FORCE_GIT", "1");
        }
        if no_home {
            for key in ["HOME", "XDG_CACHE_HOME", "LOCALAPPDATA"] {
                command.env_remove(key);
            }
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
        true
    }

    /// Regression: the ambient Git override broke archive inputs and Session::open.
    #[test]
    fn regression_force_git_environment_keeps_archives_and_session_working() {
        if git_env_child(
            "regression_force_git_environment_keeps_archives_and_session_working",
            true,
            false,
        ) {
            return;
        }
        use ratarmount_formats_tar::{
            write_tar_eof, write_ustar_members, UstarMember, UstarPayload,
        };
        let dir = tempfile::tempdir().unwrap();
        let tar = dir.path().join("data.tar");
        let mut file = std::fs::File::create(&tar).unwrap();
        write_ustar_members(
            &mut file,
            &[UstarMember {
                xattrs: &[],
                path: "before",
                payload: UstarPayload::File { bytes: b"base" },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
            }],
        )
        .unwrap();
        write_tar_eof(&mut file).unwrap();
        drop(file);
        let zip = dir.path().join("empty.zip");
        std::fs::write(&zip, b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();
        let options = OpenOptions {
            index_file_path: Some(PathBuf::from(":memory:")),
            ..Default::default()
        };
        for path in [&tar, &zip] {
            assert!(
                open_path(path, &options, false).is_ok(),
                "{}",
                path.display()
            );
            let explicit = OpenOptions {
                git: true,
                ..options.clone()
            };
            assert!(open_path(path, &explicit, false)
                .err()
                .unwrap()
                .contains("not a git repository"));
        }
        let session = crate::Session::open(crate::OpenRequest {
            source: crate::SourceSpec::Path(tar.clone()),
            index: crate::IndexPolicy::Memory,
            explicit_index: None,
            extra_dirs: Vec::new(),
            password: None,
            recursive: false,
            recursion_depth: None,
            recreate: crate::Recreate::IfInvalid,
            parallelization: ratarmount_core::ParallelizationSpec::default(),
        });
        assert!(session.is_ok(), "{}", session.err().unwrap());
        let mut remotes = Vec::new();
        let source = remote_open::materialize_remote_input(
            url::Url::from_file_path(tar).unwrap().as_str(),
            &options,
            false,
            &mut remotes,
        )
        .unwrap()
        .source;
        assert!(source.lookup("/before", 0).is_some());
    }

    /// Regression: HEAD plus objects without refs was mistaken for a bare repository.
    #[test]
    fn regression_git_incomplete_directory_remains_folder_without_explicit_git() {
        if git_env_child(
            "regression_git_incomplete_directory_remains_folder_without_explicit_git",
            true,
            false,
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        let folder = open_path(dir.path(), &OpenOptions::default(), false).unwrap();
        assert!(folder.lookup("/HEAD", 0).is_some());
        assert!(folder.lookup("/objects", 0).is_some());
        let explicit = OpenOptions {
            git: true,
            ..Default::default()
        };
        assert!(open_path(dir.path(), &explicit, false)
            .err()
            .unwrap()
            .contains("not a git repository"));
    }

    /// Regression: missing HOME/XDG silently put synthetic Git data in the cwd.
    #[test]
    fn regression_synthetic_git_missing_platform_cache_fails_without_cwd_fallback() {
        if git_env_child(
            "regression_synthetic_git_missing_platform_cache_fails_without_cwd_fallback",
            false,
            true,
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init(dir.path()).unwrap();
        let tree_id = repo.treebuilder(None).unwrap().write().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("test", "test@example.test").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "base", &tree, &[])
            .unwrap();
        let options = OpenOptions {
            git: true,
            git_synthetic_head: true,
            index_file_path: Some(dir.path().join("index")),
            ..Default::default()
        };
        let error = open_path(dir.path(), &options, false).err().unwrap();
        assert!(error.contains("absolute platform cache root"), "{error}");
        assert!(!Path::new("ratarmount").exists());
        assert!(!dir.path().join("git-synthetic-v1").exists());
    }

    /// Regression: unions merged synthetic .git trees and made pristine status dirty.
    #[test]
    fn regression_synthetic_git_rejects_multiple_git_sources_before_opening() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        git2::Repository::init(&repo).unwrap();
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        let mut options = OpenOptions {
            git: true,
            git_synthetic_head: true,
            ..Default::default()
        };
        for paths in [
            vec![],
            vec![repo.clone(), repo],
            vec![folder, dir.path().join("missing.tar")],
        ] {
            assert!(build_mount_source(&paths, &mut options, false, false)
                .err()
                .unwrap()
                .contains("requires exactly one Git source"));
        }
    }
}

#[cfg(test)]
mod source_bind_tests {
    use super::*;
    use ratarmount_formats_tar::{write_ustar_members, UstarMember, UstarPayload};

    fn tar(path: &Path, entries: &[(&str, &[u8])]) {
        let members: Vec<_> = entries
            .iter()
            .map(|(name, bytes)| UstarMember {
                path: name,
                payload: UstarPayload::File { bytes },
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattrs: &[],
            })
            .collect();
        write_ustar_members(&mut std::fs::File::create(path).unwrap(), &members).unwrap();
    }

    fn options() -> OpenOptions {
        OpenOptions {
            index_in_memory: true,
            ..Default::default()
        }
    }

    /// Regression: a second input could only overlay /, not populate /repo.
    #[test]
    fn regression_source_bind_keeps_image_root_and_merges_repo_directory() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let repo = dir.path().join("repo.tar");
        tar(
            &image,
            &[
                ("etc/os-release", b"image"),
                ("repo/shared", b"base"),
                ("repo/keep", b"keep"),
            ],
        );
        tar(&repo, &[("shared", b"repo"), ("src/main.rs", b"code")]);
        let bind = SourceBind {
            mount_path: "/repo".into(),
            source: repo.to_string_lossy().into(),
        };
        let bundle = build_mount_source_with_bindings(
            &[image],
            &mut options(),
            false,
            CompositingOptions {
                file_versions: true,
                ..Default::default()
            },
            SourceBindings {
                binds: vec![bind.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let root = bundle.source.list_dirents("/").unwrap();
        assert!(root.iter().any(|d| d.name == "etc"));
        assert!(root.iter().any(|d| d.name == "repo"));
        for (path, expected) in [
            ("/etc/os-release", b"image".as_slice()),
            ("/repo/shared", b"repo"),
            ("/repo/keep", b"keep"),
            ("/repo/src/main.rs", b"code"),
        ] {
            let fi = bundle.source.lookup(path, 0).unwrap();
            assert_eq!(bundle.source.read(&fi, 100, 0).unwrap(), expected);
        }
        assert!(bundle.source.lookup("/src", 0).is_none());
        // Later binds win at the same path; earlier directory children remain.
        let later = dir.path().join("later.tar");
        tar(&later, &[("shared", b"later")]);
        let ordered = build_mount_source_with_bindings(
            &[],
            &mut options(),
            false,
            CompositingOptions::default(),
            SourceBindings {
                binds: vec![
                    bind.clone(),
                    SourceBind {
                        mount_path: "/repo".into(),
                        source: later.to_string_lossy().into(),
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let shared = ordered.source.lookup("/repo/shared", 0).unwrap();
        assert_eq!(ordered.source.read(&shared, 100, 0).unwrap(), b"later");
        assert!(ordered.source.lookup("/repo/src/main.rs", 0).is_some());
        // Explicit paths win over inferred basename prefixes, and global -p
        // wraps the complete result. Use a different path than the basename
        // so the positional source cannot mask an incorrectly prefixed bind.
        let nested = build_mount_source_with_bindings(
            &[repo],
            &mut options(),
            false,
            CompositingOptions {
                prefix: Some("global".into()),
                disable_union_mount: true,
                ..Default::default()
            },
            SourceBindings {
                binds: vec![SourceBind {
                    mount_path: "/org/bound".into(),
                    ..bind.clone()
                }],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(nested
            .source
            .lookup("/global/repo/src/main.rs", 0)
            .is_some());
        assert!(nested
            .source
            .lookup("/global/org/bound/src/main.rs", 0)
            .is_some());
        assert!(nested.source.lookup("/global/org/bound/repo", 0).is_none());
        let root_bind = build_mount_source_with_bindings(
            &[],
            &mut options(),
            false,
            CompositingOptions::default(),
            SourceBindings {
                binds: vec![SourceBind {
                    mount_path: "/".into(),
                    ..bind
                }],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(root_bind.source.lookup("/src/main.rs", 0).is_some());
    }

    /// Regression: invalid API bindings must fail before attempting to open any source.
    #[test]
    fn regression_source_bind_validation_precedes_open() {
        for path in ["relative", "/a/../b", "/a/./b"] {
            let error = build_mount_source_with_bindings(
                &[PathBuf::from("missing.tar")],
                &mut options(),
                false,
                CompositingOptions::default(),
                SourceBindings {
                    binds: vec![SourceBind {
                        mount_path: path.into(),
                        source: "missing-too.tar".into(),
                    }],
                    ..Default::default()
                },
            )
            .err()
            .unwrap();
            assert!(error.contains("invalid mount path"), "{error}");
        }
    }

    /// Regression: mixed-source handling must not silently ignore Git selectors without any Git input.
    #[test]
    fn regression_source_bind_git_flags_require_git_source() {
        let error = build_mount_source_with_bindings(
            &[PathBuf::from("missing.tar")],
            &mut OpenOptions {
                git: true,
                ..options()
            },
            false,
            CompositingOptions::default(),
            SourceBindings {
                binds: vec![SourceBind {
                    mount_path: "/repo".into(),
                    source: "also-missing.tar".into(),
                }],
                ..Default::default()
            },
        )
        .err()
        .unwrap();
        assert!(
            error.contains("Git options require a local Git repository"),
            "{error}"
        );
    }

    /// Regression: OCI whiteouts must not delete files in a separately bound repo.
    #[test]
    fn regression_source_bind_oci_whiteouts_stay_inside_image() {
        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lower.tar");
        let upper = dir.path().join("upper.tar");
        let repo = dir.path().join("repo.tar");
        tar(
            &lower,
            &[
                ("etc/os-release", b"image"),
                ("repo/deleted", b"old"),
                ("repo/base", b"base"),
            ],
        );
        tar(
            &upper,
            &[("repo/.wh.deleted", b""), ("repo/.wh.hidden", b"")],
        );
        tar(&repo, &[("deleted", b"repo"), ("hidden", b"visible")]);
        let layers = [lower, upper]
            .iter()
            .map(|p| open_path(p, &options(), false).unwrap())
            .collect();
        let image = Arc::new(ratarmount_compositing::OciImageMountSource::new(layers));
        assert!(image.lookup("/repo/deleted", 0).is_none());
        let bundle = build_mount_source_with_bindings(
            &[],
            &mut options(),
            false,
            CompositingOptions::default(),
            SourceBindings {
                sources: vec![DeclaredSource {
                    src: image,
                    kind: ServedKind::Folder,
                    location: None,
                    label: "image".into(),
                }],
                binds: vec![SourceBind {
                    mount_path: "/repo".into(),
                    source: repo.to_string_lossy().into(),
                }],
            },
        )
        .unwrap();
        for (path, expected) in [
            ("/repo/deleted", b"repo".as_slice()),
            ("/repo/hidden", b"visible"),
            ("/repo/base", b"base"),
        ] {
            let fi = bundle.source.lookup(path, 0).unwrap();
            assert_eq!(bundle.source.read(&fi, 100, 0).unwrap(), expected);
        }
        assert!(!bundle
            .source
            .list_dirents("/repo")
            .unwrap()
            .iter()
            .any(|d| d.name.starts_with(".wh.")));
    }

    /// Regression: synthetic HEAD rejected an image plus one bound repository;
    /// macOS /var temp aliases must not trip the cache's no-follow protection.
    #[cfg(all(feature = "git", unix))]
    #[test]
    fn regression_source_bind_synthetic_head_appears_under_repo() {
        const CHILD: &str = "RATARMOUNT_BOUND_GIT_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let cache = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["factory::source_bind_tests::regression_source_bind_synthetic_head_appears_under_repo", "--exact", "--nocapture"])
                .env(CHILD, "1").env("XDG_CACHE_HOME", cache.path().canonicalize().unwrap())
                .env_remove("RATARMOUNT_FORCE_GIT").output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo_path = dir.path().join("repo.git");
        let repo = git2::Repository::init_bare(&repo_path).unwrap();
        let signature = git2::Signature::now("test", "test@example.test").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder
            .insert("code", repo.blob(b"source").unwrap(), 0o100644)
            .unwrap();
        let tree = repo.find_tree(builder.write().unwrap()).unwrap();
        let sha = repo
            .commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])
            .unwrap();
        let image = dir.path().join("image.tar");
        tar(&image, &[("etc/os-release", b"image")]);
        let bindings = SourceBindings {
            binds: vec![SourceBind {
                mount_path: "/repo".into(),
                source: format!("{}@{sha}", repo_path.display()),
            }],
            ..Default::default()
        };
        let bundle = build_mount_source_with_bindings(
            &[image],
            &mut OpenOptions {
                git_synthetic_head: true,
                ..options()
            },
            false,
            CompositingOptions::default(),
            bindings,
        )
        .unwrap();
        assert!(bundle.source.lookup("/repo/.git/HEAD", 0).is_some());
        assert!(bundle.source.lookup("/.git", 0).is_none());
        assert!(bundle.source.lookup("/etc/os-release", 0).is_some());
        let copy = dir.path().join("copy");
        materialize(bundle.source.as_ref(), "/repo", &copy);
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skip: git CLI unavailable; synthetic tree checked through MountSource");
            return;
        }
        let output = std::process::Command::new("git")
            .args(["--no-optional-locks", "status", "--porcelain"])
            .current_dir(&copy)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[cfg(all(feature = "git", unix))]
    fn materialize(source: &dyn MountSource, path: &str, dest: &Path) {
        std::fs::create_dir_all(dest).unwrap();
        for entry in source.list_dirents(path).unwrap() {
            let child = format!("{path}/{}", entry.name);
            let output = dest.join(&entry.name);
            let fi = source.lookup(&child, 0).unwrap();
            if ratarmount_core::is_dir_mode(fi.mode) {
                materialize(source, &child, &output);
            } else {
                std::fs::write(output, source.read(&fi, fi.size as usize, 0).unwrap()).unwrap();
            }
        }
    }
}

#[cfg(test)]
#[path = "factory_prepared_tests.rs"]
mod prepared_index_tests;
