use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) fn safetensors(header: Value, data: &[u8]) -> Vec<u8> {
    let header = serde_json::to_vec(&header).unwrap();
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend(header);
    bytes.extend(data);
    bytes
}

pub(crate) fn tensor(dtype: &str, shape: &[u64], begin: u64, end: u64) -> Value {
    json!({"dtype":dtype,"shape":shape,"data_offsets":[begin,end]})
}

fn mount(bytes: Vec<u8>) -> Result<TensorsMountSource> {
    TensorsMountSource::open_from_reader(
        Cursor::new(bytes),
        "virtual/weights",
        None,
        &OpenOptions {
            index_in_memory: true,
            ..OpenOptions::default()
        },
        "test",
    )
}

fn read(src: &TensorsMountSource, path: &str) -> Vec<u8> {
    let info = src
        .lookup(path, 0)
        .unwrap_or_else(|| panic!("missing {path}"));
    let mut bytes = Vec::new();
    MountSource::open(src, &info, 0)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.len() as u64, info.size);
    bytes
}

fn sidecar(src: &TensorsMountSource, path: &str) -> Value {
    serde_json::from_slice(&read(src, path)).unwrap()
}

fn assert_error(bytes: Vec<u8>, message: &str) {
    let err = mount(bytes).err().expect("must reject fixture").to_string();
    assert!(err.contains(message), "expected {message:?}: {err}");
}

/// Regression: tensors must expose their original bytes and correct absolute offsets.
#[test]
fn safetensors_list_read_sidecars_metadata() {
    let header = json!({"__metadata__":{"training":"finetune"},
        "model.layers.12.mlp.down_proj.weight":tensor("F32",&[2],0,8),
        "bias":tensor("U8",&[3],8,11), "empty":tensor("F32",&[0,u64::MAX],11,11),
        "scalar":tensor("I8",&[],11,12)});
    let bytes = safetensors(header.clone(), b"abcdefghijkl");
    let start = 8 + u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let src = mount(bytes).unwrap();
    assert_eq!(
        read(&src, "/model/layers/12/mlp/down_proj/weight"),
        b"abcdefgh"
    );
    assert_eq!(read(&src, "/bias"), b"ijk");
    assert_eq!(read(&src, "/empty"), b"");
    assert_eq!(read(&src, "/scalar"), b"l");
    assert_eq!(sidecar(&src, "/__metadata__.json"), header["__metadata__"]);
    assert_eq!(sidecar(&src, "/__header__.json"), header);
    let s = sidecar(&src, "/model/layers/12/mlp/down_proj/weight.json");
    assert_eq!(s["dtype"], "F32");
    assert_eq!(s["shape"], json!([2]));
    assert_eq!(s["data_offsets"], json!([0, 8]));
    assert_eq!(s["byte_length"], 8);
    assert_eq!(s["absolute_file_offset"], start);
    assert_eq!(s["size_check"], "validated");
    assert_eq!(s["overlapping"], false);
    assert!(
        matches!(src.list("/model/layers/12/mlp/down_proj"), Some(ListResult::Infos(m)) if m.len() == 2)
    );
}

/// Regression: a tensor leaf/prefix, sidecar-like name or escaped slash must not hide another tensor.
#[test]
fn collision_naming_preserves_every_tensor_and_sidecar() {
    let names = [
        "a.b",
        "a.b.c",
        "a.b.tensor",
        "a.b.json",
        "a/b",
        "a%2Fb",
        ".",
        "",
        "%EMPTY",
        "__metadata__.json",
        "__header__.json",
        "雪.\0",
    ];
    let mut header = serde_json::Map::new();
    for (i, name) in names.iter().enumerate() {
        header.insert(name.to_string(), tensor("U8", &[1], i as u64, i as u64 + 1));
    }
    let src = mount(safetensors(
        Value::Object(header),
        &(0..names.len() as u8).collect::<Vec<_>>(),
    ))
    .unwrap();
    let paths = [
        "a/b.tensor",
        "a/b/c",
        "a/b/tensor",
        "a/b/json",
        "a%2Fb",
        "a%252Fb",
        "%EMPTY/%EMPTY",
        "%EMPTY.tensor",
        "%25EMPTY",
        "%5F_metadata__/json",
        "%5F_header__/json",
        "%E9%9B%AA/%00",
    ];
    for (i, path) in paths.iter().enumerate() {
        assert_eq!(read(&src, &format!("/{path}")), vec![i as u8]);
        assert_eq!(sidecar(&src, &format!("/{path}.json"))["name"], names[i]);
    }
    assert_eq!(sidecar(&src, "/__metadata__.json"), json!({}));
}

/// Regression: malformed lengths, UTF-8, ranges and shape arithmetic must fail closed.
#[test]
fn safetensors_rejects_oversized_truncated_and_invalid_ranges() {
    assert_error(
        (MAX_HEADER_SIZE + 1).to_le_bytes().to_vec(),
        "header too large",
    );
    assert!(mount(vec![0; 3]).is_err());
    assert_error(
        [100u64.to_le_bytes().as_slice(), b"{}"].concat(),
        "truncated",
    );
    assert!(mount([2u64.to_le_bytes().as_slice(), &[b'{', 255]].concat()).is_err());
    assert!(mount([2u64.to_le_bytes().as_slice(), b"[]"].concat()).is_err());
    for (begin, end) in [(2, 1), (0, 3), (u64::MAX, u64::MAX)] {
        assert_error(
            safetensors(json!({"bad":tensor("U8",&[1],begin,end)}), b"ab"),
            "offsets out of range",
        );
    }
    assert_error(
        safetensors(json!({"bad":tensor("F32",&[2],0,4)}), b"abcd"),
        "size mismatch",
    );
    assert_error(
        safetensors(json!({"bad":tensor("F32",&[u64::MAX,2],0,0)}), b""),
        "overflow",
    );
    assert_error(
        safetensors(json!({"bad":tensor("F64",&[u64::MAX],0,0)}), b""),
        "overflow",
    );
    assert_error(
        safetensors(json!({"__metadata__":{"bad":7}}), b""),
        "expected a string",
    );
    let good = safetensors(json!({"a":tensor("U8",&[2],0,2)}), b"ab");
    for len in 0..good.len() {
        assert!(
            mount(good[..len].to_vec()).is_err(),
            "accepted truncated length {len}"
        );
    }
}

/// Regression: future dtypes and overlapping ranges remain readable and explicitly annotated.
#[test]
fn safetensors_unknown_dtype_and_overlap_noted() {
    let src = mount(safetensors(
        json!({"a":tensor("FUTURE",&[200],0,4),
        "b":tensor("U8",&[2],1,3),"c":tensor("U8",&[1],2,3),"empty":tensor("U8",&[0],2,2)}),
        b"abcd",
    ))
    .unwrap();
    assert_eq!(read(&src, "/a"), b"abcd");
    assert_eq!(
        sidecar(&src, "/a.json")["size_check"],
        "skipped_unknown_dtype"
    );
    for p in ["a", "b", "c"] {
        assert_eq!(sidecar(&src, &format!("/{p}.json"))["overlapping"], true);
    }
    assert_eq!(sidecar(&src, "/empty.json")["overlapping"], false);
}

/// Regression: packed and newly specified safetensors dtypes need bit-accurate sizes.
#[test]
fn safetensors_all_known_dtype_sizes() {
    let types = [
        ("BOOL", 8),
        ("F4", 4),
        ("F6_E2M3", 6),
        ("F6_E3M2", 6),
        ("U8", 8),
        ("I8", 8),
        ("F8_E5M2", 8),
        ("F8_E4M3", 8),
        ("F8_E8M0", 8),
        ("F8_E4M3FNUZ", 8),
        ("F8_E5M2FNUZ", 8),
        ("I16", 16),
        ("U16", 16),
        ("F16", 16),
        ("BF16", 16),
        ("I32", 32),
        ("U32", 32),
        ("F32", 32),
        ("I64", 64),
        ("U64", 64),
        ("F64", 64),
        ("C64", 64),
    ];
    for (dtype, bits) in types {
        assert_eq!(safetensors::dtype_bits(dtype), Some(bits));
        let data = vec![7; bits as usize];
        let src = mount(safetensors(json!({"a":tensor(dtype,&[8],0,bits)}), &data)).unwrap();
        assert_eq!(read(&src, "/a"), data);
    }
    assert_error(
        safetensors(json!({"a":tensor("F4",&[1],0,1)}), b"x"),
        "size mismatch",
    );
}

pub(crate) fn string(out: &mut Vec<u8>, value: &str) {
    out.extend((value.len() as u64).to_le_bytes());
    out.extend(value.as_bytes());
}
fn kv(name: &str, ty: u32, value: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    string(&mut out, name);
    out.extend(ty.to_le_bytes());
    out.extend(value);
    out
}
fn string_value(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    string(&mut out, value);
    out
}
fn array(ty: u32, count: u64, values: &[u8]) -> Vec<u8> {
    let mut out = ty.to_le_bytes().to_vec();
    out.extend(count.to_le_bytes());
    out.extend(values);
    out
}
pub(crate) struct GgTensor<'a> {
    pub(crate) name: &'a str,
    pub(crate) dims: &'a [u64],
    pub(crate) ty: u32,
    pub(crate) offset: u64,
    pub(crate) bytes: Vec<u8>,
}
pub(crate) fn gguf(
    version: u32,
    metadata: Vec<Vec<u8>>,
    alignment: usize,
    tensors: &[GgTensor<'_>],
) -> Vec<u8> {
    gguf_with_start(version, metadata, alignment, tensors).0
}

pub(crate) fn gguf_with_start(
    version: u32,
    metadata: Vec<Vec<u8>>,
    alignment: usize,
    tensors: &[GgTensor<'_>],
) -> (Vec<u8>, usize) {
    let mut out = b"GGUF".to_vec();
    out.extend(version.to_le_bytes());
    out.extend((tensors.len() as u64).to_le_bytes());
    out.extend((metadata.len() as u64).to_le_bytes());
    for kv in metadata {
        out.extend(kv);
    }
    for t in tensors {
        string(&mut out, t.name);
        out.extend((t.dims.len() as u32).to_le_bytes());
        for d in t.dims {
            out.extend(d.to_le_bytes());
        }
        out.extend(t.ty.to_le_bytes());
        out.extend(t.offset.to_le_bytes());
    }
    let start = out.len().next_multiple_of(alignment);
    out.resize(start, 0);
    for t in tensors {
        let begin = start + t.offset as usize;
        out.resize(out.len().max(begin + t.bytes.len()), 0);
        out[begin..begin + t.bytes.len()].copy_from_slice(&t.bytes);
    }
    (out, start)
}

/// Regression: every GGUF KV tag, arrays, alignment and both supported versions must round trip.
#[test]
fn gguf_v2_v3_kv_types_alignment_list_and_read() {
    let metadata = vec![
        kv("u8", 0, vec![255]),
        kv("i8", 1, vec![254]),
        kv("u16", 2, 65535u16.to_le_bytes().to_vec()),
        kv("i16", 3, (-300i16).to_le_bytes().to_vec()),
        kv("u32", 4, u32::MAX.to_le_bytes().to_vec()),
        kv("i32", 5, (-70000i32).to_le_bytes().to_vec()),
        kv("f32", 6, 1.5f32.to_le_bytes().to_vec()),
        kv("bool", 7, vec![1]),
        kv("string", 8, string_value("hello 雪")),
        kv(
            "array",
            9,
            array(8, 2, &[string_value("one"), string_value("two")].concat()),
        ),
        kv("u64", 10, u64::MAX.to_le_bytes().to_vec()),
        kv("i64", 11, i64::MIN.to_le_bytes().to_vec()),
        kv("f64", 12, (-2.5f64).to_le_bytes().to_vec()),
        kv("general.alignment", 4, 64u32.to_le_bytes().to_vec()),
    ];
    let tensors = [
        GgTensor {
            name: "blk.12.ffn_down.weight",
            dims: &[2, 2],
            ty: 0,
            offset: 64,
            bytes: (0..16).collect(),
        },
        GgTensor {
            name: "bias",
            dims: &[2],
            ty: 1,
            offset: 0,
            bytes: vec![50, 51, 52, 53],
        },
    ];
    for version in [2, 3] {
        let bytes = gguf(version, metadata.clone(), 64, &tensors);
        let src = mount(bytes.clone()).unwrap();
        assert_eq!(read(&src, "/blk/12/ffn_down/weight"), tensors[0].bytes);
        assert_eq!(read(&src, "/bias"), tensors[1].bytes);
        let s = sidecar(&src, "/blk/12/ffn_down/weight.json");
        let absolute = s["absolute_file_offset"].as_u64().unwrap() as usize;
        assert_eq!(absolute % 64, 0);
        assert_eq!(s["data_offset"], 64);
        assert_eq!(s["byte_length"], 16);
        assert_eq!(s["ggml_type_name"], "F32");
        assert_eq!(s["dims"], json!([2, 2]));
        assert_eq!(s["version"], version);
        assert_eq!(bytes[absolute..absolute + 16], tensors[0].bytes);
        let m = sidecar(&src, "/__metadata__.json");
        assert_eq!(
            m,
            json!({"u8":255,"i8":-2,"u16":65535,"i16":-300,"u32":u32::MAX,"i32":-70000,
            "f32":1.5,"bool":true,"string":"hello 雪","array":["one","two"],"u64":u64::MAX,
            "i64":i64::MIN,"f64":-2.5,"general.alignment":64})
        );
    }
}

/// Regression: all known GGML block layouts must exclude alignment padding from tensor files.
#[test]
fn gguf_quantized_block_sizes_and_unknown_extent() {
    let layouts = [
        (0, 1, 4),
        (1, 1, 2),
        (2, 32, 18),
        (3, 32, 20),
        (6, 32, 22),
        (7, 32, 24),
        (8, 32, 34),
        (9, 32, 36),
        (10, 256, 84),
        (11, 256, 110),
        (12, 256, 144),
        (13, 256, 176),
        (14, 256, 210),
        (15, 256, 292),
        (16, 256, 66),
        (17, 256, 74),
        (18, 256, 98),
        (19, 256, 50),
        (20, 32, 18),
        (21, 256, 110),
        (22, 256, 82),
        (23, 256, 136),
        (24, 1, 1),
        (25, 1, 2),
        (26, 1, 4),
        (27, 1, 8),
        (28, 1, 8),
        (29, 256, 56),
        (30, 1, 2),
        (34, 256, 54),
        (35, 256, 66),
        (39, 32, 17),
        (40, 64, 36),
        (41, 128, 18),
        (42, 64, 18),
    ];
    for (ty, block, size) in layouts {
        let bytes: Vec<u8> = (0..size * 4).map(|i| i as u8).collect();
        let dims = [block * 2, 2];
        let fixture = gguf(
            3,
            vec![],
            32,
            &[GgTensor {
                name: "quant",
                dims: &dims,
                ty,
                offset: 0,
                bytes: bytes.clone(),
            }],
        );
        let src = mount(fixture).unwrap();
        assert_eq!(read(&src, "/quant"), bytes, "type {ty}");
        assert_eq!(sidecar(&src, "/quant.json")["byte_length"], size * 4);
    }
    // Tensor infos deliberately out of offset order; unknown last tensor uses EOF.
    let fixture = gguf(
        3,
        vec![],
        32,
        &[
            GgTensor {
                name: "last",
                dims: &[1],
                ty: 999,
                offset: 64,
                bytes: vec![9; 5],
            },
            GgTensor {
                name: "first",
                dims: &[1],
                ty: 998,
                offset: 0,
                bytes: vec![7; 32],
            },
            GgTensor {
                name: "middle",
                dims: &[1],
                ty: 0,
                offset: 32,
                bytes: vec![8; 4],
            },
        ],
    );
    let src = mount(fixture).unwrap();
    assert_eq!(read(&src, "/first"), vec![7; 32]);
    assert_eq!(read(&src, "/last"), vec![9; 5]);
    assert_eq!(
        sidecar(&src, "/first.json")["size_source"],
        "next_offset_or_data_end"
    );
}

/// Regression: hostile GGUF versions, counts, strings, alignment and truncated tensors fail closed.
#[test]
fn gguf_rejects_big_endian_truncated_and_malformed_headers() {
    assert_error(
        [b"GGUF".as_slice(), &3u32.to_be_bytes(), &[0; 16]].concat(),
        "big-endian",
    );
    assert_error([b"FUGG".as_slice(), &[0; 20]].concat(), "big-endian");
    assert_error(gguf(1, vec![], 32, &[]), "unsupported GGUF version");
    let good = gguf(
        3,
        vec![kv("x", 8, string_value("text"))],
        32,
        &[GgTensor {
            name: "x",
            dims: &[2],
            ty: 0,
            offset: 0,
            bytes: vec![3; 8],
        }],
    );
    for len in 0..good.len() {
        assert!(
            mount(good[..len].to_vec()).is_err(),
            "accepted truncated length {len}"
        );
    }
    let mut huge = b"GGUF".to_vec();
    huge.extend(3u32.to_le_bytes());
    huge.extend(u64::MAX.to_le_bytes());
    huge.extend(0u64.to_le_bytes());
    assert_error(huge, "counts exceed");
    assert_error(
        gguf(
            3,
            vec![kv("x", 8, u64::MAX.to_le_bytes().to_vec())],
            32,
            &[],
        ),
        "overflow",
    );
    assert_error(gguf(3, vec![kv("x", 7, vec![2])], 32, &[]), "boolean");
    assert_error(
        gguf(3, vec![kv("x", 13, vec![])], 32, &[]),
        "unknown GGUF metadata",
    );
    assert_error(
        gguf(3, vec![kv("x", 9, array(99, 0, &[]))], 32, &[]),
        "unknown GGUF array",
    );
    assert_error(
        gguf(3, vec![kv("x", 9, array(0, u64::MAX, &[]))], 32, &[]),
        "array length",
    );
    for alignment in [0u32, 3, u32::MAX] {
        assert_error(
            gguf(
                3,
                vec![kv("general.alignment", 4, alignment.to_le_bytes().to_vec())],
                32,
                &[],
            ),
            "alignment",
        );
    }
    for (dims, ty, offset, msg) in [
        (&[31][..], 2, 0, "quantization block"),
        (&[1][..], 0, 1, "alignment"),
        (&[][..], 0, 0, "n_dims"),
        (&[0][..], 0, 0, "positive"),
        (&[u64::MAX, 2][..], 0, 0, "overflow"),
    ] {
        assert_error(
            gguf(
                3,
                vec![],
                32,
                &[GgTensor {
                    name: "x",
                    dims,
                    ty,
                    offset,
                    bytes: vec![0; 32],
                }],
            ),
            msg,
        );
    }
    let mut offset_oob = good.clone();
    // Last u64 of tensor-info is the relative offset, before alignment padding.
    let offset_pos = 24 + 8 + 1 + 4 + 8 + 4 + 8 + 1 + 4 + 8 + 4;
    offset_oob[offset_pos..offset_pos + 8].copy_from_slice(&4096u64.to_le_bytes());
    assert_error(offset_oob, "offset out of range");
    let duplicate = gguf(3, vec![kv("x", 0, vec![1]), kv("x", 0, vec![2])], 32, &[]);
    assert_error(duplicate, "duplicate GGUF metadata");
}

/// Regression: large tokenizer arrays remain bounded, but malformed discarded entries still fail.
#[test]
fn gguf_large_arrays_summary_and_nonfinite_values() {
    let count = gguf::ARRAY_SUMMARY_THRESHOLD + 1;
    let values: Vec<_> = (0..count).flat_map(|i| (i as u32).to_le_bytes()).collect();
    let src = mount(gguf(
        3,
        vec![
            kv("tokens", 9, array(4, count, &values)),
            kv("nan", 12, f64::NAN.to_le_bytes().to_vec()),
            kv("inf", 6, f32::INFINITY.to_le_bytes().to_vec()),
            kv("negative_inf", 12, f64::NEG_INFINITY.to_le_bytes().to_vec()),
        ],
        32,
        &[],
    ))
    .unwrap();
    let m = sidecar(&src, "/__metadata__.json");
    assert_eq!(m["tokens"]["length"], count);
    assert_eq!(m["tokens"]["element_type"], 4);
    assert_eq!(m["tokens"]["preview"], json!((0..16).collect::<Vec<_>>()));
    assert_eq!(m["nan"], "NaN");
    assert_eq!(m["inf"], "Infinity");
    assert_eq!(m["negative_inf"], "-Infinity");
    let mut bools = vec![0; count as usize];
    bools[count as usize - 1] = 2;
    assert_error(
        gguf(3, vec![kv("invalid", 9, array(7, count, &bools))], 32, &[]),
        "boolean",
    );
    let mut nested = array(0, 0, &[]);
    for _ in 0..18 {
        nested = array(9, 1, &nested);
    }
    assert_error(
        gguf(3, vec![kv("nested", 9, nested)], 32, &[]),
        "nesting too deep",
    );
}

/// Regression: cheap readdir must carry tensor and generated JSON sizes in SQLite and compact mode.
#[test]
fn list_dirents_sizes_match_lookup_without_fat_list() {
    for compact in [false, true] {
        let src = TensorsMountSource::open_from_reader(
            Cursor::new(safetensors(
                json!({"layer.w":tensor("U8",&[4],0,4)}),
                b"abcd",
            )),
            "nested",
            None,
            &OpenOptions {
                index_compact_only: compact,
                index_in_memory: !compact,
                ..OpenOptions::default()
            },
            "test",
        )
        .unwrap();
        for path in ["/", "/layer"] {
            for entry in src.list_dirents(path).unwrap() {
                let full = format!("{}/{}", path.trim_end_matches('/'), entry.name);
                assert_eq!(entry.size, src.lookup(&full, 0).unwrap().size);
            }
        }
        assert_eq!(read(&src, "/layer/w"), b"abcd");
        assert_eq!(sidecar(&src, "/layer/w.json")["dtype"], "U8");
        assert!(src.search_cheap("*").is_some());
        assert!(src.search_cheap("fts:weight").is_none());
    }
}

struct CountedReader {
    inner: Cursor<Vec<u8>>,
    bytes: Arc<AtomicUsize>,
}
impl Read for CountedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
}
impl Seek for CountedReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Regression: indexing reads headers only; independent concurrent range handles must never share a cursor.
#[test]
fn nested_open_reads_no_payload_and_concurrent_handles_are_independent() {
    let data: Vec<_> = (0..65536).map(|i| i as u8).collect();
    let fixture = safetensors(
        json!({"a":tensor("U8",&[32768],0,32768),"b":tensor("U8",&[32768],32768,65536)}),
        &data,
    );
    let header_len = fixture.len() - data.len();
    let bytes = Arc::new(AtomicUsize::new(0));
    let src = Arc::new(
        TensorsMountSource::open_from_reader(
            CountedReader {
                inner: Cursor::new(fixture),
                bytes: bytes.clone(),
            },
            "missing-parent/nested.safetensors",
            None,
            &OpenOptions::default(),
            "test",
        )
        .unwrap(),
    );
    assert!(bytes.load(Ordering::Relaxed) <= header_len + 4);
    let threads: Vec<_> = ["/a", "/b"]
        .into_iter()
        .map(|path| {
            let src = Arc::clone(&src);
            std::thread::spawn(move || {
                let fi = src.lookup(path, 0).unwrap();
                let mut reader = MountSource::open(&*src, &fi, 0).unwrap();
                for i in (0..32768).step_by(127) {
                    reader.seek(SeekFrom::Start(i)).unwrap();
                    let mut byte = [0];
                    reader.read_exact(&mut byte).unwrap();
                    assert_eq!(byte[0], i as u8);
                }
                assert_eq!(reader.seek(SeekFrom::End(-1)).unwrap(), 32767);
                let mut byte = [0];
                reader.read_exact(&mut byte).unwrap();
                assert_eq!(byte[0], 255);
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

/// Regression: a warm index must retain generated files, reject tarstats changes, and rebuild after replacement.
#[test]
fn warm_index_tarstats_rebuilds_replaced_archive() {
    for gg in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join(if gg { "test.gguf" } else { "test.safetensors" });
        let index = dir.path().join("index.sqlite");
        let fixture = |data: &[u8]| {
            if gg {
                gguf(
                    3,
                    vec![],
                    32,
                    &[GgTensor {
                        name: "a",
                        dims: &[data.len() as u64],
                        ty: 24,
                        offset: 0,
                        bytes: data.to_vec(),
                    }],
                )
            } else {
                safetensors(
                    json!({"a":tensor("U8",&[data.len() as u64],0,data.len() as u64)}),
                    data,
                )
            }
        };
        std::fs::write(&path, fixture(b"abc")).unwrap();
        let opts = OpenOptions::default();
        let src = TensorsMountSource::open(&path, Some(&index), &opts, "test", true).unwrap();
        assert_eq!(read(&src, "/a"), b"abc");
        drop(src);
        let metadata_before = std::fs::read(&index).unwrap();
        let src = TensorsMountSource::open(&path, Some(&index), &opts, "test", false).unwrap();
        assert_eq!(read(&src, "/a"), b"abc");
        assert_eq!(sidecar(&src, "/a.json")["byte_length"], 3);
        drop(src);
        assert_eq!(std::fs::read(&index).unwrap(), metadata_before);
        std::fs::write(&path, fixture(b"longer")).unwrap();
        assert!(TensorsMountSource::existing(&index, &opts)
            .unwrap()
            .check_tarstats_matches_archive(&path)
            .is_err());
        let src = TensorsMountSource::open(&path, Some(&index), &opts, "test", false).unwrap();
        assert_eq!(read(&src, "/a"), b"longer");
        assert_eq!(sidecar(&src, "/a.json")["byte_length"], 6);
    }
}

/// Regression: a virtual label must not be treated as a host path; explicit nested indexes must reuse and revalidate.
#[test]
fn nested_reader_index_path_reuses_and_rebuilds_after_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("nested.sqlite");
    let fixture = |data: &[u8]| {
        safetensors(
            json!({"a":tensor("U8",&[data.len() as u64],0,data.len() as u64)}),
            data,
        )
    };
    let open = |data: &[u8]| {
        TensorsMountSource::open_from_reader(
            Cursor::new(fixture(data)),
            "/not/a/host/path",
            Some(&index),
            &OpenOptions::default(),
            "test",
        )
        .unwrap()
    };
    let src = open(b"abc");
    assert_eq!(read(&src, "/a"), b"abc");
    drop(src);
    let before = std::fs::read(&index).unwrap();
    let src = open(b"abc");
    assert_eq!(read(&src, "/a"), b"abc");
    drop(src);
    assert_eq!(std::fs::read(&index).unwrap(), before);
    let src = open(b"xyz");
    assert_ne!(std::fs::read(&index).unwrap(), before);
    assert_eq!(read(&src, "/a"), b"xyz");
    assert_eq!(sidecar(&src, "/a.json")["byte_length"], 3);
}

/// Regression: magic probes must detect extensionless files and rewind nested readers.
#[test]
fn probes_detect_formats_and_rewind_reader() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let bytes = safetensors(json!({"a":tensor("U8",&[1],0,1)}), b"x");
    file.write_all(&bytes).unwrap();
    assert!(looks_like_safetensors(file.path()));
    assert!(!looks_like_gguf(file.path()));
    let mut reader = Cursor::new(bytes);
    reader.set_position(13);
    assert!(looks_like_safetensors_reader(&mut reader));
    assert_eq!(reader.position(), 0);
    let mut bad = Cursor::new(vec![0; 8]);
    assert!(!looks_like_safetensors_reader(&mut bad));
    assert_eq!(bad.position(), 0);
    std::fs::write(file.path(), gguf(3, vec![], 32, &[])).unwrap();
    assert!(looks_like_gguf(file.path()));
    assert!(!looks_like_safetensors(file.path()));
}

/// Regression: duplicate safetensors names and descriptor fields must not be silently overwritten.
#[test]
fn safetensors_duplicate_names_and_descriptor_fields_rejected() {
    for header in [
        r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}"#,
        r#"{"a":{"dtype":"U8","dtype":"I8","shape":[1],"data_offsets":[0,1]}}"#,
        r#"{"__metadata__":{},"__metadata__":{}}"#,
    ] {
        let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
        bytes.extend(header.as_bytes());
        bytes.push(7);
        assert_error(bytes, "duplicate");
    }
}

/// Regression: GGUF arrays of each scalar type, empty arrays and nested arrays must retain values.
#[test]
fn gguf_array_value_types_round_trip() {
    let entries = [
        (0, vec![9], json!(9)),
        (1, vec![255], json!(-1)),
        (2, 1234u16.to_le_bytes().to_vec(), json!(1234)),
        (3, (-1234i16).to_le_bytes().to_vec(), json!(-1234)),
        (4, 123456u32.to_le_bytes().to_vec(), json!(123456)),
        (5, (-123456i32).to_le_bytes().to_vec(), json!(-123456)),
        (6, 1.5f32.to_le_bytes().to_vec(), json!(1.5)),
        (7, vec![0], json!(false)),
        (8, string_value("value"), json!("value")),
        (10, u64::MAX.to_le_bytes().to_vec(), json!(u64::MAX)),
        (11, i64::MIN.to_le_bytes().to_vec(), json!(i64::MIN)),
        (12, (-1.5f64).to_le_bytes().to_vec(), json!(-1.5)),
        (9, array(0, 1, &[7]), json!([7])),
    ];
    for (ty, bytes, value) in entries {
        let src = mount(gguf(
            3,
            vec![
                kv("a", 9, array(ty, 1, &bytes)),
                kv("empty", 9, array(ty, 0, &[])),
            ],
            32,
            &[],
        ))
        .unwrap();
        let m = sidecar(&src, "/__metadata__.json");
        assert_eq!(m["a"], json!([value]));
        assert_eq!(m["empty"], json!([]));
    }
}

/// Regression: a declared GGUF string beyond the header budget must fail before allocating its bytes.
#[test]
fn gguf_oversized_header_rejected_before_string_allocation() {
    let mut file = tempfile::tempfile().unwrap();
    let mut prefix = b"GGUF".to_vec();
    prefix.extend(3u32.to_le_bytes());
    prefix.extend(0u64.to_le_bytes());
    prefix.extend(1u64.to_le_bytes());
    prefix.extend(MAX_HEADER_SIZE.to_le_bytes());
    file.write_all(&prefix).unwrap();
    file.set_len(MAX_HEADER_SIZE + 128).unwrap();
    let error = TensorsMountSource::open_from_reader(
        file,
        "large.gguf",
        None,
        &OpenOptions {
            index_in_memory: true,
            ..OpenOptions::default()
        },
        "test",
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("oversized GGUF header"), "{error}");
}

/// Regression: GGUF reserved tensor names must not replace generated root metadata with their sidecars.
#[test]
fn gguf_reserved_root_names_preserve_tensor_bytes_and_metadata() {
    let src = mount(gguf(
        3,
        vec![kv("general.name", 8, string_value("reserved-name model"))],
        32,
        &[
            GgTensor {
                name: "__metadata__",
                dims: &[4],
                ty: 24,
                offset: 0,
                bytes: b"meta".to_vec(),
            },
            GgTensor {
                name: "__header__",
                dims: &[4],
                ty: 24,
                offset: 32,
                bytes: b"head".to_vec(),
            },
        ],
    ))
    .unwrap();
    let names: BTreeSet<_> = src
        .list_dirents("/")
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(
        names,
        [
            "%5F_metadata__",
            "%5F_metadata__.json",
            "%5F_header__",
            "%5F_header__.json",
            "__metadata__.json",
        ]
        .map(String::from)
        .into_iter()
        .collect()
    );
    for (path, name, bytes) in [
        ("%5F_metadata__", "__metadata__", b"meta"),
        ("%5F_header__", "__header__", b"head"),
    ] {
        assert_eq!(read(&src, &format!("/{path}")), bytes);
        assert_eq!(sidecar(&src, &format!("/{path}.json"))["name"], name);
    }
    assert_eq!(
        sidecar(&src, "/__metadata__.json"),
        json!({"general.name": "reserved-name model"})
    );
}

/// Regression: a standalone safetensors or GGUF mount listed only the root JSON
/// files, and `ls mnt/layer` failed, because tensor parent directories had no
/// index rows (only `/layer/0/weight` existed). Listing and lookups of every
/// prefix must work in both the SQL and the compact index mode.
#[test]
fn regression_tensor_parent_directories_are_listed_and_looked_up() {
    for compact in [false, true] {
        let src = TensorsMountSource::open_from_reader(
            Cursor::new(safetensors(
                json!({"layer.0.weight":tensor("U8",&[4],0,4),
                    "layer.1.weight":tensor("U8",&[4],4,8),
                    "bias":tensor("U8",&[1],8,9)}),
                b"abcdefghi",
            )),
            "nested",
            None,
            &OpenOptions {
                index_compact_only: compact,
                index_in_memory: !compact,
                ..OpenOptions::default()
            },
            "test",
        )
        .unwrap();
        let names = |path: &str| -> BTreeSet<String> {
            src.list_dirents(path)
                .unwrap_or_else(|| panic!("no listing for {path} (compact={compact})"))
                .into_iter()
                .map(|entry| entry.name)
                .collect()
        };
        assert_eq!(
            names("/"),
            [
                "__header__.json",
                "__metadata__.json",
                "bias",
                "bias.json",
                "layer"
            ]
            .map(String::from)
            .into()
        );
        assert_eq!(names("/layer"), ["0", "1"].map(String::from).into());
        assert_eq!(
            names("/layer/0"),
            ["weight", "weight.json"].map(String::from).into()
        );
        for dir in ["/layer", "/layer/0", "/layer/1"] {
            let info = src
                .lookup(dir, 0)
                .unwrap_or_else(|| panic!("missing {dir} (compact={compact})"));
            assert!(
                ratarmount_core::is_dir_mode(info.mode),
                "{dir} must be a directory"
            );
        }
        let layer = src
            .list_dirents("/")
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == "layer")
            .unwrap();
        assert!(ratarmount_core::is_dir_mode(layer.mode));
        assert!(matches!(src.list("/layer"), Some(ListResult::Infos(m)) if m.len() == 2));
        assert_eq!(read(&src, "/layer/1/weight"), b"efgh");
        assert_eq!(read(&src, "/bias"), b"i");
    }
}

/// Regression: strict tensor warm opens preserve the prepared catalog and companions.
#[test]
fn regression_prepared_index_warm_open_is_immutable() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.safetensors");
    let index = dir.path().join("index.sqlite");
    std::fs::write(
        &archive,
        safetensors(json!({"a":tensor("U8",&[3],0,3)}), b"abc"),
    )
    .unwrap();
    drop(
        TensorsMountSource::open(
            &archive,
            Some(&index),
            &OpenOptions::default(),
            "test",
            true,
        )
        .unwrap(),
    );
    SqliteIndex::finalize_prepared(&index).unwrap();
    let snapshot = || -> std::collections::BTreeMap<_, _> {
        std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (p.clone(), std::fs::read(p).unwrap())
            })
            .collect()
    };
    let before = snapshot();
    let source = TensorsMountSource::open(
        &archive,
        Some(&index),
        &OpenOptions {
            read_only_index: true,
            write_index: false,
            ..Default::default()
        },
        "test",
        false,
    )
    .unwrap();
    assert_eq!(read(&source, "/a"), b"abc");
    assert_eq!(snapshot(), before);
    drop(source);
    assert_eq!(snapshot(), before);
    let reader_index = dir.path().join("reader.sqlite");
    let content = std::fs::read(&archive).unwrap();
    drop(
        TensorsMountSource::open_from_reader(
            Cursor::new(content.clone()),
            "nested.safetensors",
            Some(&reader_index),
            &OpenOptions::default(),
            "test",
        )
        .unwrap(),
    );
    SqliteIndex::finalize_prepared(&reader_index).unwrap();
    let before = snapshot();
    let strict = OpenOptions {
        read_only_index: true,
        write_index: false,
        ..Default::default()
    };
    let source = TensorsMountSource::open_from_reader(
        Cursor::new(content.clone()),
        "nested.safetensors",
        Some(&reader_index),
        &strict,
        "test",
    )
    .unwrap();
    assert_eq!(read(&source, "/a"), b"abc");
    assert_eq!(snapshot(), before);
    drop(source);
    assert_eq!(snapshot(), before);
    std::fs::write(&reader_index, b"invalid prepared reader catalog").unwrap();
    let before = snapshot();
    assert!(TensorsMountSource::open_from_reader(
        Cursor::new(content),
        "nested.safetensors",
        Some(&reader_index),
        &strict,
        "test"
    )
    .is_err());
    assert_eq!(snapshot(), before);
}

/// Regression: large GGUF arrays (5,000+ strings, f32s, bools) use the buffered
/// zero-alloc skip path identically in full and layout parses while still
/// failing closed on invalid UTF-8, invalid booleans, truncation, and header
/// budget overflow in skipped tails.
#[test]
fn regression_gguf_large_arrays_skip_path_and_validation() {
    let count: u64 = 5_123;
    let mut string_bytes = Vec::new();
    for i in 0..count {
        let token = if i % 100 == 0 {
            format!("tok_雪_{i}")
        } else {
            format!("tok_{i}")
        };
        string(&mut string_bytes, &token);
    }
    let f32_bytes: Vec<u8> = (0..count)
        .flat_map(|i| (i as f32 * 0.25).to_le_bytes())
        .collect();
    let bool_bytes: Vec<u8> = (0..count).map(|i| (i % 2) as u8).collect();
    let u64_bytes: Vec<u8> = (0..count).flat_map(|i| (i * 7).to_le_bytes()).collect();
    let payload: Vec<u8> = (0..32u8).collect();
    let fixture = gguf(
        3,
        vec![
            kv("tokenizer.ggml.tokens", 9, array(8, count, &string_bytes)),
            kv("tokenizer.ggml.scores", 9, array(6, count, &f32_bytes)),
            kv("tokenizer.ggml.flags", 9, array(7, count, &bool_bytes)),
            kv("tokenizer.ggml.ids", 9, array(10, count, &u64_bytes)),
            kv("general.alignment", 4, 64u32.to_le_bytes().to_vec()),
        ],
        64,
        &[GgTensor {
            name: "blk.0.weight",
            dims: &[8],
            ty: 0,
            offset: 0,
            bytes: payload.clone(),
        }],
    );

    let full = parse(&mut Cursor::new(&fixture), fixture.len() as u64).unwrap();
    let layout = parse_layout(&mut Cursor::new(&fixture), fixture.len() as u64).unwrap();
    assert_eq!(layout.metadata, Value::Null);
    assert_eq!(full.tensors.len(), 1);
    assert_eq!(layout.tensors.len(), 1);
    assert_eq!(full.tensors[0].name, layout.tensors[0].name);
    assert_eq!(full.tensors[0].offset, layout.tensors[0].offset);
    assert_eq!(full.tensors[0].size, layout.tensors[0].size);
    assert_eq!(layout.tensors[0].sidecar, Value::Null);

    let src = mount(fixture.clone()).unwrap();
    assert_eq!(read(&src, "/blk/0/weight"), payload);
    let meta = sidecar(&src, "/__metadata__.json");
    assert_eq!(meta["tokenizer.ggml.tokens"]["length"], count);
    assert_eq!(meta["tokenizer.ggml.tokens"]["preview"][0], "tok_雪_0");
    assert_eq!(meta["tokenizer.ggml.tokens"]["preview"][15], "tok_15");
    assert_eq!(meta["tokenizer.ggml.scores"]["length"], count);
    assert_eq!(meta["tokenizer.ggml.scores"]["preview"][4], 1.0);
    assert_eq!(meta["tokenizer.ggml.flags"]["length"], count);
    assert_eq!(meta["tokenizer.ggml.flags"]["preview"][1], true);

    // Invalid UTF-8 deep inside the skipped tail (> ARRAY_PREVIEW).
    let mut bad_strings = string_bytes.clone();
    let last_byte = bad_strings.len() - 1;
    bad_strings[last_byte] = 0xFF;
    let bad_utf8 = gguf(
        3,
        vec![kv(
            "tokenizer.ggml.tokens",
            9,
            array(8, count, &bad_strings),
        )],
        32,
        &[],
    );
    for res in [
        parse(&mut Cursor::new(&bad_utf8), bad_utf8.len() as u64),
        parse_layout(&mut Cursor::new(&bad_utf8), bad_utf8.len() as u64),
    ] {
        assert!(res.err().unwrap().to_string().contains("not UTF-8"));
    }

    // Invalid boolean past the first 4 KiB skip chunk.
    let mut bad_bools = bool_bytes;
    bad_bools[5000] = 2;
    let bad_bool_gguf = gguf(
        3,
        vec![kv("tokenizer.ggml.flags", 9, array(7, count, &bad_bools))],
        32,
        &[],
    );
    for res in [
        parse(&mut Cursor::new(&bad_bool_gguf), bad_bool_gguf.len() as u64),
        parse_layout(&mut Cursor::new(&bad_bool_gguf), bad_bool_gguf.len() as u64),
    ] {
        assert!(res
            .err()
            .unwrap()
            .to_string()
            .contains("invalid GGUF boolean"));
    }

    // Truncated f32 array fails closed in both full and layout parsers.
    let f32_only = gguf(
        3,
        vec![kv("scores", 9, array(6, count, &f32_bytes))],
        32,
        &[],
    );
    let trunc = &f32_only[..f32_only.len() - 1];
    assert!(parse(&mut Cursor::new(trunc), trunc.len() as u64).is_err());
    assert!(parse_layout(&mut Cursor::new(trunc), trunc.len() as u64).is_err());

    // Declared f32 array whose byte length exceeds MAX_HEADER_SIZE fails before reading.
    let mut oversized = tempfile::tempfile().unwrap();
    let huge_count = MAX_HEADER_SIZE / 4 + 100;
    let mut prefix = b"GGUF".to_vec();
    prefix.extend(3u32.to_le_bytes());
    prefix.extend(0u64.to_le_bytes());
    prefix.extend(1u64.to_le_bytes());
    string(&mut prefix, "scores");
    prefix.extend(9u32.to_le_bytes());
    prefix.extend(6u32.to_le_bytes());
    prefix.extend(huge_count.to_le_bytes());
    // Provide preview elements so the skip path triggers the budget failure.
    prefix.extend(vec![0u8; (16 * 4) as usize]);
    oversized.write_all(&prefix).unwrap();
    oversized.set_len(MAX_HEADER_SIZE + 1024).unwrap();
    let err = parse(&mut oversized, MAX_HEADER_SIZE + 1024)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("oversized GGUF header"), "{err}");
    let err_layout = parse_layout(&mut oversized, MAX_HEADER_SIZE + 1024)
        .err()
        .unwrap()
        .to_string();
    assert!(err_layout.contains("oversized GGUF header"), "{err_layout}");

    // Deeply nested arrays exceeding MAX_ARRAY_DEPTH must fail closed in both
    // full `gguf::parse` and `gguf::parse_layout`.
    let mut nested = array(0, 1, &[7]);
    for _ in 0..17 {
        nested = array(9, 1, &nested);
    }
    let deep_gguf = gguf(3, vec![kv("deep", 9, nested)], 32, &[]);
    for res in [
        gguf::parse(&mut Cursor::new(&deep_gguf), deep_gguf.len() as u64),
        gguf::parse_layout(&mut Cursor::new(&deep_gguf), deep_gguf.len() as u64),
    ] {
        assert!(res
            .err()
            .unwrap()
            .to_string()
            .contains("GGUF array nesting too deep"));
    }
}

/// Regression: file-backed TensorsMountSource exposes exact backing extents for
/// tensor slices (and None for sidecars/directories/reader backends), and serves
/// concurrent multi-threaded reads without sharing a seek cursor.
#[test]
fn regression_tensors_backing_extent_and_concurrent_path_reads() {
    let dir = tempfile::tempdir().unwrap();
    let st_data_a: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
    let st_data_b: Vec<u8> = (0..16_384).map(|i| ((i * 3 + 7) % 251) as u8).collect();
    let mut st_payload = Vec::new();
    st_payload.extend_from_slice(&st_data_a);
    st_payload.extend_from_slice(&st_data_b);
    let st_bytes = safetensors(
        json!({
            "layer.0.a": tensor("U8", &[16_384], 0, 16_384),
            "layer.0.b": tensor("U8", &[16_384], 16_384, 32_768),
        }),
        &st_payload,
    );
    let st_start = 8 + u64::from_le_bytes(st_bytes[..8].try_into().unwrap());
    let st_path = dir.path().join("model.safetensors");
    let st_index = dir.path().join("model.safetensors.index.sqlite");
    std::fs::write(&st_path, &st_bytes).unwrap();

    let (gg_bytes, gg_start) = gguf_with_start(
        3,
        vec![
            kv("general.name", 8, string_value("extent-test")),
            kv("general.alignment", 4, 64u32.to_le_bytes().to_vec()),
        ],
        64,
        &[
            GgTensor {
                name: "blk.0.a",
                dims: &[16_384],
                ty: 24,
                offset: 0,
                bytes: st_data_a.clone(),
            },
            GgTensor {
                name: "blk.0.b",
                dims: &[16_384],
                ty: 24,
                offset: 16_384,
                bytes: st_data_b.clone(),
            },
        ],
    );
    let gg_path = dir.path().join("model.gguf");
    let gg_index = dir.path().join("model.gguf.index.sqlite");
    std::fs::write(&gg_path, &gg_bytes).unwrap();

    // Reader-backed source must report no backing extents.
    let reader_src = mount(st_bytes.clone()).unwrap();
    assert!(!reader_src.supports_backing_extents());
    let reader_fi = reader_src.lookup("/layer/0/a", 0).unwrap();
    assert!(reader_src.backing_extent(&reader_fi).is_none());

    for (path, index, tensor_a, tensor_b, sidecar_a, dir_path, start) in [
        (
            &st_path,
            &st_index,
            "/layer/0/a",
            "/layer/0/b",
            "/layer/0/a.json",
            "/layer/0",
            st_start,
        ),
        (
            &gg_path,
            &gg_index,
            "/blk/0/a",
            "/blk/0/b",
            "/blk/0/a.json",
            "/blk/0",
            gg_start as u64,
        ),
    ] {
        // Test both cold build and warm index reuse.
        for recreate in [true, false] {
            let src = Arc::new(
                TensorsMountSource::open(
                    path,
                    Some(index),
                    &OpenOptions::default(),
                    "test",
                    recreate,
                )
                .unwrap(),
            );
            assert!(src.supports_backing_extents());

            let fi_a = src.lookup(tensor_a, 0).unwrap();
            let mut ext_a = src.backing_extent(&fi_a).expect("tensor a backing extent");
            assert_eq!(ext_a.offset, start);
            assert_eq!(ext_a.len, 16_384);
            ext_a.file.seek(SeekFrom::Start(ext_a.offset)).unwrap();
            let mut got = vec![0u8; ext_a.len as usize];
            ext_a.file.read_exact(&mut got).unwrap();
            assert_eq!(got, st_data_a);

            let fi_b = src.lookup(tensor_b, 0).unwrap();
            let ext_b = src.backing_extent(&fi_b).expect("tensor b backing extent");
            assert_eq!(ext_b.offset, start + 16_384);
            assert_eq!(ext_b.len, 16_384);

            // Sidecars, metadata, and directories must not expose backing extents.
            for virtual_path in [sidecar_a, "/__metadata__.json", dir_path] {
                let fi = src.lookup(virtual_path, 0).unwrap();
                assert!(
                    src.backing_extent(&fi).is_none(),
                    "{virtual_path} must not return a backing extent"
                );
            }

            // Concurrent reads across threads interleaved with continuous
            // `seek()+read()` on a `backing_extent()` fd (same kernel OFD) must
            // never corrupt any reader's cursor.
            let stop_extent = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut ext_mutator = src.backing_extent(&fi_a).expect("extent mutator");
            let ext_expected = st_data_a.clone();
            let stop_flag = Arc::clone(&stop_extent);
            let ext_thread = std::thread::spawn(move || {
                let mut pos = 0u64;
                let mut buf = [0u8; 32];
                while !stop_flag.load(Ordering::Relaxed) {
                    ext_mutator
                        .file
                        .seek(SeekFrom::Start(ext_mutator.offset + pos))
                        .unwrap();
                    let want = buf.len().min((16_384 - pos) as usize);
                    ext_mutator.file.read_exact(&mut buf[..want]).unwrap();
                    assert_eq!(
                        &buf[..want],
                        &ext_expected[pos as usize..pos as usize + want]
                    );
                    pos = (pos + 173) % 16_384;
                }
            });

            let mut handles = Vec::new();
            for tid in 0..8 {
                let src = Arc::clone(&src);
                let target = if tid % 2 == 0 {
                    tensor_a.to_string()
                } else {
                    tensor_b.to_string()
                };
                let expected = if tid % 2 == 0 {
                    st_data_a.clone()
                } else {
                    st_data_b.clone()
                };
                handles.push(std::thread::spawn(move || {
                    let fi = src.lookup(&target, 0).unwrap();
                    let mut reader = MountSource::open(&*src, &fi, 0).unwrap();
                    let mut buf = [0u8; 64];
                    for pos in (0..16_384u64).step_by(257) {
                        reader.seek(SeekFrom::Start(pos)).unwrap();
                        let want = buf.len().min((16_384 - pos) as usize);
                        reader.read_exact(&mut buf[..want]).unwrap();
                        assert_eq!(&buf[..want], &expected[pos as usize..pos as usize + want]);
                    }
                    assert_eq!(reader.seek(SeekFrom::End(-16)).unwrap(), 16_368);
                    let mut tail = [0u8; 16];
                    reader.read_exact(&mut tail).unwrap();
                    assert_eq!(&tail[..], &expected[16_368..]);
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            stop_extent.store(true, Ordering::Relaxed);
            ext_thread.join().unwrap();
        }
    }
}

/// Regression: batched SQLite index insertion across multiple flush windows
/// preserves every tensor, sidecar, and parent directory in both SQL and compact modes.
#[test]
fn regression_tensors_batched_index_across_flush_boundary() {
    let count = 2_500usize;
    let mut header = serde_json::Map::new();
    let mut payload = Vec::with_capacity(count);
    for i in 0..count {
        let name = format!("blocks.{}.w.{}", i / 50, i % 50);
        header.insert(name, tensor("U8", &[1], i as u64, i as u64 + 1));
        payload.push((i % 251) as u8);
    }
    let bytes = safetensors(Value::Object(header), &payload);
    for compact in [false, true] {
        let src = TensorsMountSource::open_from_reader(
            Cursor::new(bytes.clone()),
            "batched.safetensors",
            None,
            &OpenOptions {
                index_compact_only: compact,
                index_in_memory: !compact,
                ..OpenOptions::default()
            },
            "test",
        )
        .unwrap();
        for idx in [0, 1, 1024, 2048, count - 1] {
            let p = format!("/blocks/{}/w/{}", idx / 50, idx % 50);
            assert_eq!(read(&src, &p), vec![(idx % 251) as u8]);
            assert_eq!(sidecar(&src, &format!("{p}.json"))["byte_length"], 1);
        }
        assert_eq!(src.list_dirents("/blocks").unwrap().len(), 50);
    }
}
