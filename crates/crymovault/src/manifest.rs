//! The block manifest (docs/FORMAT.md): a CBOR array at the end of every
//! block's plaintext, saying whose bytes each run is and, after a partial write, the complete
//! layout of the version it produced. Files are rebuilt from it when metadata is lost.

use ciborium::Value;

use crate::block::{Layout, Manifest, Owner, Record};
use crate::error::{Error, Result};
use crate::id::Id;
use crate::meta::Versions;

fn uint(n: u64) -> Value {
    Value::Integer(n.into())
}

fn bytes(id: Id) -> Value {
    Value::Bytes(id.0.to_vec())
}

fn corrupt(what: &str) -> Error {
    Error::Corrupt(format!("block manifest {what}"))
}

fn to_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("manifest serializes");
    out
}

fn valid_segment(offset: u32, len: u32) -> Result<()> {
    if len == 0 || offset as u64 + len as u64 > crate::block::CAPACITY as u64 {
        return Err(corrupt("segment bounds"));
    }
    Ok(())
}

fn from_bytes(cbor: &[u8]) -> Result<Value> {
    crate::cbor::value(cbor)
}

fn as_u64(value: Value, what: &str) -> Result<u64> {
    match value {
        Value::Integer(n) => u64::try_from(n).map_err(|_| corrupt(what)),
        _ => Err(corrupt(what)),
    }
}

fn as_u32(value: Value, what: &str) -> Result<u32> {
    u32::try_from(as_u64(value, what)?).map_err(|_| corrupt(what))
}

fn as_id(value: Value, what: &str) -> Result<Id> {
    match value {
        Value::Bytes(b) => Ok(Id(b.try_into().map_err(|_| corrupt(what))?)),
        _ => Err(corrupt(what)),
    }
}

fn as_array(value: Value, what: &str) -> Result<Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(corrupt(what)),
    }
}

/// `[a, b, c]` with exactly `N` items.
fn as_tuple<const N: usize>(value: Value, what: &str) -> Result<[Value; N]> {
    as_array(value, what)?.try_into().map_err(|_| corrupt(what))
}

/// Upper bound of the CBOR array header in front of a manifest's records.
pub const MANIFEST_HEADER_BOUND: usize = 9;

const OWNER_FILE: u64 = 0;
const LAYOUT: u64 = 2;
/// A run of a thumbnail: `[3, entry, [[device, n], …], size, offset, block_offset, len,
/// written_ms]`.
const OWNER_THUMBNAIL: u64 = 3;

/// `[0, entry, path, [[device, n], …], size, offset, block_offset, len, written_ms]`. Kind 1
/// is not part of the format and is refused.
fn record(r: &Record) -> Value {
    let mut items = match &r.owner {
        Owner::File { entry, path, versions, size } => {
            vec![uint(OWNER_FILE), bytes(*entry), Value::Text(path.clone()), raw_versions(versions), uint(*size)]
        }
        Owner::Thumbnail { entry, versions, size } => {
            vec![uint(OWNER_THUMBNAIL), bytes(*entry), raw_versions(versions), uint(*size)]
        }
    };
    items.extend([uint(r.offset), uint(r.block_offset as u64), uint(r.len as u64), uint(r.written_ms)]);
    Value::Array(items)
}

/// Encoded size of `owner`'s record with every number at its widest: what a writer reserves
/// in a block before adding a run.
pub fn record_bound(owner: &Owner) -> usize {
    let widest =
        Record { owner: owner.clone(), offset: u64::MAX, block_offset: u32::MAX, len: u32::MAX, written_ms: u64::MAX };
    let widest_versions = |versions: &Versions| versions.keys().map(|d| (*d, u64::MAX)).collect();
    let owner = match owner {
        Owner::File { entry, path, versions, .. } => {
            Owner::File { entry: *entry, path: path.clone(), versions: widest_versions(versions), size: u64::MAX }
        }
        Owner::Thumbnail { entry, versions, .. } => {
            Owner::Thumbnail { entry: *entry, versions: widest_versions(versions), size: u64::MAX }
        }
    };
    to_bytes(&record(&Record { owner, ..widest })).len()
}

/// Version vector with device IDs inline (a manifest has no device table).
fn raw_versions(versions: &Versions) -> Value {
    Value::Array(versions.iter().map(|(d, n)| Value::Array(vec![bytes(*d), uint(*n)])).collect())
}

/// `[2, entry, path, [[device, n], …], size, [[block, block_offset, len], …], written_ms]`.
fn layout(l: &Layout) -> Value {
    let segments =
        l.segments.iter().map(|(b, o, n)| Value::Array(vec![bytes(*b), uint(*o as u64), uint(*n as u64)])).collect();
    Value::Array(vec![
        uint(LAYOUT),
        bytes(l.entry),
        Value::Text(l.path.clone()),
        raw_versions(&l.versions),
        uint(l.size),
        Value::Array(segments),
        uint(l.written_ms),
    ])
}

/// Encoded size of a layout.
pub fn layout_len(l: &Layout) -> usize {
    to_bytes(&layout(l)).len()
}

/// Encoded size of a layout with `segments` segments and every number at its widest: what a
/// writer keeps free before the layout is known.
pub fn layout_bound(entry: Id, path: &str, versions: &Versions, segments: usize) -> usize {
    let widest = Layout {
        entry,
        path: path.to_string(),
        versions: versions.keys().map(|d| (*d, u64::MAX)).collect(),
        size: u64::MAX,
        segments: vec![(Id::ROOT, u32::MAX, u32::MAX); segments],
        written_ms: u64::MAX,
    };
    layout_len(&widest)
}

pub fn encode_manifest(records: &[Record], layouts: &[Layout]) -> Vec<u8> {
    to_bytes(&Value::Array(records.iter().map(record).chain(layouts.iter().map(layout)).collect()))
}

fn decode_raw_versions(value: Value) -> Result<Versions> {
    let mut versions = Versions::new();
    for pair in as_array(value, "record versions")? {
        let [device, n] = as_tuple(pair, "record versions")?;
        if versions.insert(as_id(device, "record device")?, as_u64(n, "record count")?).is_some() {
            return Err(corrupt("duplicate record device"));
        }
    }
    Ok(versions)
}

pub fn decode_manifest(cbor: &[u8]) -> Result<Manifest> {
    let mut manifest = Manifest::default();
    for item in as_array(from_bytes(cbor)?, "block manifest")? {
        let mut items = as_array(item, "manifest record")?.into_iter();
        let mut next = |what: &str| items.next().ok_or_else(|| corrupt(what));
        let kind = as_u64(next("record kind")?, "record kind")?;
        if kind == LAYOUT {
            let entry = as_id(next("layout entry")?, "layout entry")?;
            let path = match next("layout path")? {
                Value::Text(path) => path,
                _ => return Err(corrupt("layout path")),
            };
            let versions = decode_raw_versions(next("layout versions")?)?;
            let size = as_u64(next("layout size")?, "layout size")?;
            let segments: Vec<_> = as_array(next("layout segments")?, "layout segments")?
                .into_iter()
                .map(|s| {
                    let [block, offset, len] = as_tuple(s, "layout segment")?;
                    let (offset, len) = (as_u32(offset, "layout offset")?, as_u32(len, "layout length")?);
                    valid_segment(offset, len)?;
                    Ok((as_id(block, "layout block")?, offset, len))
                })
                .collect::<Result<_>>()?;
            let written_ms = as_u64(next("layout time")?, "layout time")?;
            if items.next().is_some() || segments.iter().map(|(_, _, len)| *len as u64).sum::<u64>() != size {
                return Err(corrupt("layout fields"));
            }
            manifest.layouts.push(Layout { entry, path, versions, size, segments, written_ms });
            continue;
        }
        let record = {
            let owner = match kind {
                OWNER_FILE => Owner::File {
                    entry: as_id(next("record entry")?, "record entry")?,
                    path: match next("record path")? {
                        Value::Text(path) => path,
                        _ => return Err(corrupt("record path")),
                    },
                    versions: decode_raw_versions(next("record versions")?)?,
                    size: as_u64(next("record size")?, "record size")?,
                },
                OWNER_THUMBNAIL => Owner::Thumbnail {
                    entry: as_id(next("record entry")?, "record entry")?,
                    versions: decode_raw_versions(next("record versions")?)?,
                    size: as_u64(next("record size")?, "record size")?,
                },
                _ => return Err(corrupt("record kind")),
            };
            Record {
                owner,
                offset: as_u64(next("record offset")?, "record offset")?,
                block_offset: as_u32(next("record block offset")?, "record block offset")?,
                len: as_u32(next("record length")?, "record length")?,
                written_ms: as_u64(next("record time")?, "record time")?,
            }
        };
        valid_segment(record.block_offset, record.len)?;
        let size = record.owner.size();
        if items.next().is_some() || record.offset.checked_add(record.len as u64).is_none_or(|end| end > size) {
            return Err(corrupt("record fields"));
        }
        manifest.runs.push(record);
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_round_trip_within_their_bound_and_invalid_fields_fail() {
        let file = Owner::File {
            entry: Id([1; 16]),
            path: "/Photos/2026/IMG_0001.HEIC".into(),
            versions: Versions::from([(Id([2; 16]), 7), (Id([3; 16]), 1)]),
            size: 3_000_000,
        };
        let records = vec![Record {
            owner: file.clone(),
            offset: 1_000_000,
            block_offset: 0,
            len: 2_000_000,
            written_ms: 1_759_000_000_000,
        }];
        let versions = Versions::from([(Id([2; 16]), 7)]);
        let layouts = vec![Layout {
            entry: Id([1; 16]),
            path: "/a.txt".into(),
            versions: versions.clone(),
            size: 9,
            segments: vec![(Id([4; 16]), 0, 5), (Id([5; 16]), 100, 4)],
            written_ms: 1,
        }];
        let cbor = encode_manifest(&records, &layouts);
        let manifest = decode_manifest(&cbor).unwrap();
        assert_eq!(manifest, Manifest { runs: records, layouts: layouts.clone() });
        assert!(
            cbor.len()
                <= MANIFEST_HEADER_BOUND + record_bound(&file) + layout_bound(Id([1; 16]), "/a.txt", &versions, 2)
        );
        assert!(layout_len(&layouts[0]) <= layout_bound(Id([1; 16]), "/a.txt", &versions, 2));

        let mut invalid = manifest.clone();
        invalid.layouts[0].size += 1;
        assert!(decode_manifest(&encode_manifest(&invalid.runs, &invalid.layouts)).is_err());
        let mut invalid = manifest.clone();
        invalid.runs[0].offset = u64::MAX;
        assert!(decode_manifest(&encode_manifest(&invalid.runs, &invalid.layouts)).is_err());
        let mut invalid = manifest;
        invalid.runs[0].len = 0;
        assert!(decode_manifest(&encode_manifest(&invalid.runs, &invalid.layouts)).is_err());
        // Kind 1 is not part of the format.
        let spilled = to_bytes(&Value::Array(vec![Value::Array(vec![
            uint(1),
            bytes(Id([2; 16])),
            uint(40_000),
            uint(0),
            uint(0),
            uint(40_000),
            uint(1),
        ])]));
        assert!(decode_manifest(&spilled).is_err());
        let mut trailing = cbor;
        trailing.push(0);
        assert!(decode_manifest(&trailing).is_err());
    }
}
