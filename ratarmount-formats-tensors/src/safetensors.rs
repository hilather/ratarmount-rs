use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

use serde::de::{DeserializeSeed, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use crate::{checked_add, elements, invalid, Layout, Parsed, Result, Tensor, MAX_HEADER_SIZE};

#[derive(Deserialize)]
struct Descriptor {
    dtype: String,
    shape: Vec<u64>,
    data_offsets: [u64; 2],
}

struct Header {
    metadata: BTreeMap<String, String>,
    tensors: BTreeMap<String, Descriptor>,
}

/// Validates a JSON string value without allocating a `String`.
struct StrValidator;

impl<'de> Deserialize<'de> for StrValidator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StrVisitor;
        impl Visitor<'_> for StrVisitor {
            type Value = StrValidator;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(
                self,
                _value: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(StrValidator)
            }
        }
        deserializer.deserialize_str(StrVisitor)
    }
}

/// Validates that `__metadata__` is a JSON object with string values without
/// allocating a `BTreeMap<String, String>` or per-entry `String`s when metadata
/// is not retained.
struct StringMapValidator;

impl<'de> Deserialize<'de> for StringMapValidator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct MapVisitor;
        impl<'de> Visitor<'de> for MapVisitor {
            type Value = StringMapValidator;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string-to-string metadata map")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while map.next_entry::<StrValidator, StrValidator>()?.is_some() {}
                Ok(StringMapValidator)
            }
        }
        deserializer.deserialize_map(MapVisitor)
    }
}

struct HeaderSeed {
    include_metadata: bool,
}

impl<'de> DeserializeSeed<'de> for HeaderSeed {
    type Value = Header;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct HeaderVisitor {
            include_metadata: bool,
        }
        impl<'de> Visitor<'de> for HeaderVisitor {
            type Value = Header;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a safetensors header object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Header, A::Error> {
                let mut seen_metadata = false;
                let mut metadata = BTreeMap::new();
                let mut tensors = BTreeMap::new();
                while let Some(name) = map.next_key::<String>()? {
                    if name == "__metadata__" {
                        if seen_metadata {
                            return Err(serde::de::Error::custom("duplicate metadata key"));
                        }
                        seen_metadata = true;
                        if self.include_metadata {
                            metadata = map.next_value()?;
                        } else {
                            let _: StringMapValidator = map.next_value()?;
                        }
                    } else {
                        let descriptor = map.next_value()?;
                        if tensors.insert(name, descriptor).is_some() {
                            return Err(serde::de::Error::custom("duplicate tensor name"));
                        }
                    }
                }
                Ok(Header { metadata, tensors })
            }
        }
        deserializer.deserialize_map(HeaderVisitor {
            include_metadata: self.include_metadata,
        })
    }
}

pub(crate) fn parse<R: Read + Seek>(reader: &mut R, size: u64) -> Result<Parsed> {
    parse_inner(reader, size, true)
}

pub(crate) fn parse_layout<R: Read + Seek>(reader: &mut R, size: u64) -> Result<Parsed> {
    parse_inner(reader, size, false)
}

fn parse_inner<R: Read + Seek>(
    reader: &mut R,
    size: u64,
    include_metadata: bool,
) -> Result<Parsed> {
    reader.seek(SeekFrom::Start(0))?;
    let mut length = [0; 8];
    reader.read_exact(&mut length)?;
    let length = u64::from_le_bytes(length);
    if length > MAX_HEADER_SIZE {
        return Err(invalid("safetensors header too large (limit 100 MiB)"));
    }
    let start = checked_add(8, length)?;
    if start > size {
        return Err(invalid("truncated safetensors header"));
    }
    let mut bytes = vec![0; length as usize];
    reader.read_exact(&mut bytes)?;
    if bytes.first() != Some(&b'{') {
        return Err(invalid("safetensors header must start with '{'"));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(&bytes);
    let header = HeaderSeed { include_metadata }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    let metadata = if include_metadata {
        json!(header.metadata)
    } else {
        Value::Null
    };
    let mut tensors = Vec::with_capacity(header.tensors.len());
    for (name, info) in header.tensors {
        let Descriptor {
            dtype,
            shape,
            data_offsets: [begin, end],
        } = info;
        if begin > end || end > size - start {
            return Err(invalid(format!("tensor {name:?} offsets out of range")));
        }
        let len = end - begin;
        let bits = dtype_bits(&dtype);
        if let Some(bits) = bits {
            let expected = elements(&shape)?
                .checked_mul(bits)
                .ok_or_else(|| invalid("tensor byte size overflow"))?;
            if expected % 8 != 0 || expected / 8 != len {
                return Err(invalid(format!(
                    "tensor {name:?} shape/dtype size mismatch"
                )));
            }
        }
        let offset = checked_add(start, begin)?;
        let sidecar = if include_metadata {
            json!({
                "format": "safetensors",
                "dtype": dtype,
                "shape": shape,
                "data_offsets": [begin, end],
                "byte_length": len,
                "absolute_file_offset": offset,
                "size_check": if bits.is_some() { "validated" } else { "skipped_unknown_dtype" }
            })
        } else {
            Value::Null
        };
        tensors.push(Tensor {
            name,
            offset,
            size: len,
            layout: Layout::Safetensors {
                dtype,
                shape,
                size_checked: bits.is_some(),
            },
            sidecar,
        });
    }
    Ok(Parsed {
        tensors,
        metadata,
        raw_header: Some((8, length)),
    })
}

// Upstream safetensors Dtype::bitsize, including packed sub-byte formats.
pub(crate) fn dtype_bits(dtype: &str) -> Option<u64> {
    Some(match dtype {
        "F4" => 4,
        "F6_E2M3" | "F6_E3M2" => 6,
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" | "F8_E8M0" | "F8_E4M3FNUZ"
        | "F8_E5M2FNUZ" => 8,
        "F16" | "BF16" | "I16" | "U16" => 16,
        "F32" | "I32" | "U32" => 32,
        "F64" | "I64" | "U64" | "C64" => 64,
        _ => return None,
    })
}
