use super::*;
use std::collections::HashSet;

const MAX_ENTRIES: usize = 200_000;
const FIXED: usize = 23;

pub(super) fn validate(entries: &[Entry]) -> Result<(Vec<u64>, u64)> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(Error::Limit);
    }
    let mut names = HashSet::new();
    let mut depths = vec![0u16];
    let mut offsets = Vec::with_capacity(entries.len());
    let mut total = 0u64;
    let mut bytes = 4;
    for (i, e) in entries.iter().enumerate() {
        let p = e.parent as usize;
        if p > i
            || (p != 0 && entries[p - 1].size.is_some())
            || depths[p] >= 128
            || e.modified_ms == Some(u64::MAX)
            || matches!(e.name.as_str(), "" | "." | "..")
            || e.name.len() > 255
            || e.name.contains(['\0', '/', '\\', ':'])
            || !unicode_normalization::is_nfc(&e.name)
            || !names.insert((p, &e.name))
        {
            return Err(Error::Entry);
        }
        bytes += FIXED + e.name.len();
        if bytes > MAX_INDEX {
            return Err(Error::Limit);
        }
        depths.push(depths[p] + 1);
        offsets.push(total);
        total = total.checked_add(e.size.unwrap_or(0)).ok_or(Error::Limit)?;
    }
    Ok((offsets, total))
}

pub(super) fn encode(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    // Reserve once so growing the buffer never leaves copies of plaintext names behind.
    let size = 4 + entries.iter().map(|entry| FIXED + entry.name.len()).sum::<usize>();
    let mut buf = Zeroizing::new(Vec::with_capacity(size.next_multiple_of(4096)));
    buf.extend((entries.len() as u32).to_be_bytes());
    for e in entries {
        buf.extend(e.parent.to_be_bytes());
        buf.push(if e.size.is_some() { 1 } else { 2 });
        buf.extend(e.size.unwrap_or(0).to_be_bytes());
        buf.extend(e.modified_ms.unwrap_or(u64::MAX).to_be_bytes());
        buf.extend((e.name.len() as u16).to_be_bytes());
        buf.extend(e.name.as_bytes());
    }
    let len = buf.len().next_multiple_of(4096);
    if len > MAX_INDEX {
        return Err(Error::Limit);
    }
    buf.resize(len, 0);
    Ok(buf)
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = bytes.split_first_chunk::<N>().ok_or(Error::Invalid)?;
    *bytes = rest;
    Ok(*field)
}

pub(super) fn decode(mut bytes: &[u8]) -> Result<Vec<Entry>> {
    let count = u32::from_be_bytes(take(&mut bytes)?) as usize;
    if count == 0 || count > MAX_ENTRIES || count > bytes.len() / (FIXED + 1) {
        return Err(Error::Invalid);
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let parent = u32::from_be_bytes(take(&mut bytes)?);
        let [kind] = take(&mut bytes)?;
        let length = u64::from_be_bytes(take(&mut bytes)?);
        let size = match kind {
            1 => Some(length),
            2 if length == 0 => None,
            _ => return Err(Error::Invalid),
        };
        let time = u64::from_be_bytes(take(&mut bytes)?);
        let n = u16::from_be_bytes(take(&mut bytes)?) as usize;
        if n > 255 {
            return Err(Error::Entry);
        }
        let (name, rest) = bytes.split_at_checked(n).ok_or(Error::Invalid)?;
        bytes = rest;
        let name = std::str::from_utf8(name).map_err(|_| Error::Entry)?.to_owned();
        entries.push(Entry { parent, name, size, modified_ms: (time != u64::MAX).then_some(time) });
    }
    if bytes.len() >= 4096 || bytes.iter().any(|b| *b != 0) {
        return Err(Error::Invalid);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(name: &str, parent: u32) -> Entry {
        Entry { name: name.to_owned(), parent, size: Some(1), modified_ms: None }
    }
    #[test]
    fn invalid_trees() {
        for name in ["", ".", "..", "../a", "/a", "a\\b", "x:y", "a\0b", "e\u{301}"] {
            assert!(validate(&[file(name, 0)]).is_err());
        }
        assert!(validate(&[file("a", 0), file("a", 0)]).is_err());
        assert!(validate(&[file("a", 0), file("b", 1)]).is_err());
        assert!(validate(&[file("a", 1)]).is_err());
        let mut deep: Vec<_> = (0..129).map(|parent| Entry { size: None, ..file("a", parent) }).collect();
        assert!(validate(&deep).is_err());
        deep.pop();
        assert!(validate(&deep).is_ok());
    }
    #[test]
    fn malformed_fields_and_overflow() {
        let mut bytes = encode(&[file("a", 0)]).unwrap();
        for (at, value) in [(0, 1), (8, 0), (8, 2), (25, 1), (27, 255)] {
            let old = bytes[at];
            bytes[at] = value;
            assert!(decode(&bytes).is_err());
            bytes[at] = old;
        }
        let huge = Entry { size: Some(u64::MAX), ..file("large", 0) };
        assert!(matches!(validate(&[huge, file("b", 0)]), Err(Error::Limit)));
        assert!(matches!(length(4264, i64::MAX as u64), Err(Error::Limit)));
    }

    #[test]
    fn canonical_index() {
        let mut bytes = encode(&[file("a", 0)]).unwrap();
        assert!(decode(&bytes[..27]).is_err());
        bytes[100] = 1;
        assert!(decode(&bytes).is_err());
        bytes[100] = 0;
        bytes.resize(8192, 0);
        assert!(decode(&bytes).is_err());
    }
}
