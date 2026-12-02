//! XDR (RFC 4506): big-endian integers, 4-byte alignment, length-prefixed opaque data.

/// The input ended before the value did, or a string was not UTF-8. The reader is not
/// rewound; the caller drops the record.
#[derive(Debug)]
pub struct Short;

/// Decodes XDR values from a byte slice, front to back. Each method consumes what it
/// decodes, padding included, and returns [`Short`] when the slice ends first.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `data`.
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    /// Bytes not consumed yet.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Short> {
        if self.remaining() < n {
            return Err(Short);
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// One big-endian unsigned 32-bit integer.
    pub fn u32(&mut self) -> Result<u32, Short> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// One big-endian unsigned 64-bit integer (two 32-bit words, high word first).
    pub fn u64(&mut self) -> Result<u64, Short> {
        let high = self.u32()? as u64;
        let low = self.u32()? as u64;
        Ok((high << 32) | low)
    }

    /// One boolean, a 32-bit word: nonzero is `true`.
    pub fn bool(&mut self) -> Result<bool, Short> {
        Ok(self.u32()? != 0)
    }

    /// Variable-length opaque: length, bytes, padding to four.
    pub fn opaque(&mut self) -> Result<&'a [u8], Short> {
        let len = self.u32()? as usize;
        let out = self.take(len)?;
        self.take((4 - len % 4) % 4)?;
        Ok(out)
    }

    /// Fixed-length opaque: `len` bytes, then padding to a multiple of four.
    pub fn fixed(&mut self, len: usize) -> Result<&'a [u8], Short> {
        let out = self.take(len)?;
        self.take((4 - len % 4) % 4)?;
        Ok(out)
    }

    /// A string: [`Reader::opaque`] that must be UTF-8 ([`Short`] when it is not).
    pub fn string(&mut self) -> Result<&'a str, Short> {
        std::str::from_utf8(self.opaque()?).map_err(|_| Short)
    }
}

/// Encodes XDR values into a growing buffer; the methods chain. Opaque data and strings are
/// padded to a multiple of four bytes.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Writer {
        Writer::default()
    }

    /// Appends one big-endian unsigned 32-bit integer.
    pub fn u32(&mut self, value: u32) -> &mut Writer {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Appends one big-endian unsigned 64-bit integer.
    pub fn u64(&mut self, value: u64) -> &mut Writer {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Appends a boolean as one 32-bit word, 1 or 0.
    pub fn bool(&mut self, value: bool) -> &mut Writer {
        self.u32(u32::from(value))
    }

    /// Appends variable-length opaque data: the length, the bytes, padding to four.
    pub fn opaque(&mut self, bytes: &[u8]) -> &mut Writer {
        self.u32(bytes.len() as u32);
        self.fixed(bytes)
    }

    /// Appends fixed-length opaque data: the bytes and padding to four, no length.
    pub fn fixed(&mut self, bytes: &[u8]) -> &mut Writer {
        self.buf.extend_from_slice(bytes);
        self.buf.resize(self.buf.len() + (4 - bytes.len() % 4) % 4, 0);
        self
    }

    /// Appends a string as variable-length opaque UTF-8.
    pub fn string(&mut self, text: &str) -> &mut Writer {
        self.opaque(text.as_bytes())
    }

    /// Bytes written so far; a mark for [`Writer::truncate`].
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing was written yet.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Drops everything after the first `len` bytes, backing a reply out to an earlier
    /// [`Writer::len`] mark; a `len` at or past the end changes nothing.
    pub fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    /// The encoded bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_with_padding() {
        let mut w = Writer::new();
        w.u32(7).u64(1 << 40).bool(true).opaque(b"abcde").string("xy");
        let bytes = w.into_bytes();
        assert_eq!(bytes.len(), 4 + 8 + 4 + (4 + 8) + (4 + 4));
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.u64().unwrap(), 1 << 40);
        assert!(r.bool().unwrap());
        assert_eq!(r.opaque().unwrap(), b"abcde");
        assert_eq!(r.string().unwrap(), "xy");
        assert_eq!(r.remaining(), 0);
        assert!(r.u32().is_err());
    }
}
