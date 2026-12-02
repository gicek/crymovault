//! One complete CBOR value, bounded nesting, and unique keys at every map level.
use crate::{Error, Result};
use ciborium::Value;
use serde::de::DeserializeOwned;
use std::collections::HashSet;
use std::io::Cursor;

pub(crate) fn value(bytes: &[u8]) -> Result<Value> {
    let mut input = Cursor::new(bytes);
    let value: Value = ciborium::from_reader(&mut input).map_err(|_| Error::Corrupt("CBOR value".into()))?;
    if input.position() != bytes.len() as u64 {
        return Err(Error::Corrupt("CBOR trailing data".into()));
    }
    validate(&value, 0)?;
    Ok(value)
}

fn validate(value: &Value, depth: usize) -> Result<()> {
    if depth > 64 {
        return Err(Error::Corrupt("CBOR nesting".into()));
    }
    match value {
        Value::Map(pairs) => {
            let mut keys = HashSet::new();
            for (key, value) in pairs {
                // Format maps use integer, text, or ID-array keys, never compound maps.
                if !matches!(key, Value::Integer(_) | Value::Text(_) | Value::Bytes(_) | Value::Array(_)) {
                    return Err(Error::Corrupt("CBOR map key".into()));
                }
                validate(key, depth + 1)?;
                let mut bytes = Vec::new();
                ciborium::into_writer(key, &mut bytes).expect("value serializes");
                if !keys.insert(bytes) {
                    return Err(Error::Corrupt("CBOR duplicate key".into()));
                }
                validate(value, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                validate(item, depth + 1)?;
            }
        }
        Value::Tag(_, _) => return Err(Error::Corrupt("CBOR tag".into())),
        _ => {}
    }
    Ok(())
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    value(bytes)?.deserialized().map_err(|_| Error::Corrupt("CBOR fields".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicate_nested_keys_trailing_data_and_deep_values() {
        for bytes in [vec![0xa2, 0, 1, 0, 2], vec![0xa1, 0, 0xa2, 1, 0, 1, 2], vec![0, 0]] {
            assert!(value(&bytes).is_err());
        }
        let mut deep = vec![0x81; 66];
        deep.push(0);
        assert!(value(&deep).is_err());
        assert!(value(&[0xa1, 0, 0x81, 1]).is_ok());
    }
}
