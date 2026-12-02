//! Thumbnails an application makes with the platform's decoders and hands to the vault
//! (docs/FORMAT.md). The vault decodes nothing: it checks
//! the structure of a JPEG or PNG, keeps only what draws the picture (no EXIF, GPS, XMP,
//! comments or text chunks), and packs the bytes into content blocks like file content. A
//! thumbnail belongs to the content version it shows, like its preview.

use crate::block::Segment;
use crate::error::{Error, Result};
use crate::object::{Input, corrupt};
use crate::preview::Format;

/// Largest thumbnail kept, in bytes after cleaning.
pub const MAX_THUMBNAIL: usize = 64 << 10;
/// Longest side of a thumbnail, in pixels.
pub const MAX_THUMBNAIL_SIDE: u16 = 1024;
/// Pieces a thumbnail's bytes may be in at most (a block boundary splits it in two).
const MAX_PIECES: usize = 4;

/// A content version's thumbnail: a cleaned JPEG or PNG in content blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thumbnail {
    /// [`Format::Jpeg`] or [`Format::Png`].
    pub format: Format,
    /// Width in pixels, 1 to [`MAX_THUMBNAIL_SIDE`].
    pub width: u16,
    /// Height in pixels, 1 to [`MAX_THUMBNAIL_SIDE`].
    pub height: u16,
    /// Bytes of the image.
    pub size: u32,
    /// Where they are, in order.
    pub(crate) segments: Vec<Segment>,
}

impl Thumbnail {
    fn check(&self) -> bool {
        matches!(self.format, Format::Jpeg | Format::Png)
            && (1..=MAX_THUMBNAIL_SIDE).contains(&self.width)
            && (1..=MAX_THUMBNAIL_SIDE).contains(&self.height)
            && (1..=MAX_THUMBNAIL as u32).contains(&self.size)
            && (1..=MAX_PIECES).contains(&self.segments.len())
            && self.segments.iter().map(|s| u64::from(s.len)).sum::<u64>() == u64::from(self.size)
    }

    /// `format(u8) | width(u16) | height(u16) | size(u32) | count(u8) | segments`.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if !self.check() {
            return Err(Error::Corrupt("thumbnail".into()));
        }
        out.extend_from_slice(&self.bytes()?);
        Ok(())
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        let mut out = vec![self.format as u8];
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.size.to_be_bytes());
        out.push(self.segments.len() as u8);
        out.extend_from_slice(&crate::entry::encode_segments(&self.segments)?);
        Ok(out)
    }

    pub(crate) fn decode(input: &mut Input<'_>) -> Result<Thumbnail> {
        let format = match input.u8()? {
            4 => Format::Jpeg,
            5 => Format::Png,
            _ => return Err(corrupt()),
        };
        let width = input.u16()?;
        let height = input.u16()?;
        let size = u32::from_be_bytes(input.array()?);
        let count = input.u8()? as usize;
        if !(1..=MAX_PIECES).contains(&count) {
            return Err(corrupt());
        }
        let segments = crate::entry::decode_segments(input.take(count * crate::entry::SEGMENT_LEN)?)?;
        let thumbnail = Thumbnail { format, width, height, size, segments };
        if !thumbnail.check() {
            return Err(corrupt());
        }
        Ok(thumbnail)
    }

    /// A total order on thumbnails (their encoding), for merging two copies of one version.
    pub(crate) fn order_key(&self) -> Vec<u8> {
        self.bytes().unwrap_or_default()
    }
}

/// A thumbnail as handed in, checked and cleaned: what is written to blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clean {
    /// [`Format::Jpeg`] or [`Format::Png`].
    pub format: Format,
    /// Width in pixels, 1 to [`MAX_THUMBNAIL_SIDE`].
    pub width: u16,
    /// Height in pixels, 1 to [`MAX_THUMBNAIL_SIDE`].
    pub height: u16,
    /// The image with only what draws it, at most [`MAX_THUMBNAIL`] bytes.
    pub bytes: Vec<u8>,
}

impl Clean {
    /// The record of these bytes once written at `segments`.
    pub fn placed(&self, segments: Vec<Segment>) -> Thumbnail {
        Thumbnail {
            format: self.format,
            width: self.width,
            height: self.height,
            size: self.bytes.len() as u32,
            segments,
        }
    }
}

fn refused(what: &str) -> Error {
    Error::InvalidRange(format!("thumbnail: {what}"))
}

/// Checks a JPEG or PNG and keeps only what draws it. `InvalidRange` when it is neither, is
/// malformed, has a side over [`MAX_THUMBNAIL_SIDE`] pixels or more than [`MAX_THUMBNAIL`]
/// bytes once cleaned. Uploads run this on every thumbnail handed in; callers may run it
/// first to report a refusal before any upload starts. Also the fuzzing entry point.
pub fn clean(bytes: &[u8]) -> Result<Clean> {
    let (format, (width, height), bytes) = if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let (size, bytes) = clean_jpeg(bytes)?;
        (Format::Jpeg, size, bytes)
    } else if bytes.starts_with(PNG_SIGNATURE) {
        let (size, bytes) = clean_png(bytes)?;
        (Format::Png, size, bytes)
    } else {
        return Err(refused("not a JPEG or PNG"));
    };
    let side = |n: u32| u16::try_from(n).ok().filter(|n| (1..=MAX_THUMBNAIL_SIDE).contains(n));
    let (Some(width), Some(height)) = (side(width), side(height)) else {
        return Err(refused("size"));
    };
    if bytes.len() > MAX_THUMBNAIL {
        return Err(refused("too many bytes"));
    }
    Ok(Clean { format, width, height, bytes })
}

/// Whether a JPEG segment is kept: everything that decodes the image; of the application
/// segments only an ICC profile (APP2 `ICC_PROFILE`) and Adobe's colour transform (APP14),
/// which carry colour, not metadata.
fn keep_jpeg_segment(marker: u8, body: &[u8]) -> bool {
    match marker {
        0xE2 => body.starts_with(b"ICC_PROFILE\0"),
        // Adobe's colour transform flag (YCbCr or not), which decoders need.
        0xEE => body.starts_with(b"Adobe"),
        0xE0..=0xEF | 0xFE => false,
        _ => true,
    }
}

/// JPEG: markers are walked through the entropy-coded data of every scan up to EOI; application
/// segments other than an ICC profile and comments are dropped, and whatever follows EOI.
fn clean_jpeg(bytes: &[u8]) -> Result<((u32, u32), Vec<u8>)> {
    let bad = || refused("malformed JPEG");
    let mut out = vec![0xFF, 0xD8];
    let mut at = 2;
    let mut size = None;
    let mut scanning = false;
    loop {
        if scanning {
            // Entropy-coded data: stuffed 0xFF 0x00 and restart markers belong to it.
            let start = at;
            loop {
                let Some(&byte) = bytes.get(at) else { return Err(bad()) };
                if byte == 0xFF {
                    match bytes.get(at + 1) {
                        Some(0x00 | 0xD0..=0xD7) => at += 2,
                        Some(_) => break,
                        None => return Err(bad()),
                    }
                } else {
                    at += 1;
                }
            }
            out.extend_from_slice(&bytes[start..at]);
        }
        let (Some(&0xFF), Some(&marker)) = (bytes.get(at), bytes.get(at + 1)) else { return Err(bad()) };
        match marker {
            // Fill bytes before a marker.
            0xFF => {
                at += 1;
                continue;
            }
            0xD9 => {
                out.extend_from_slice(&[0xFF, 0xD9]);
                break;
            }
            0x01 | 0xD0..=0xD7 => {
                out.extend_from_slice(&[0xFF, marker]);
                at += 2;
                continue;
            }
            _ => {}
        }
        let len = bytes.get(at + 2..at + 4).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize).ok_or_else(bad)?;
        let end = at + 2 + len;
        if len < 2 || end > bytes.len() {
            return Err(bad());
        }
        let body = &bytes[at + 4..end];
        let frame = matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
        if frame {
            if body.len() < 5 || size.is_some() {
                return Err(bad());
            }
            let height = u32::from(u16::from_be_bytes([body[1], body[2]]));
            let width = u32::from(u16::from_be_bytes([body[3], body[4]]));
            size = Some((width, height));
        }
        if marker == 0xDA {
            if size.is_none() {
                return Err(bad());
            }
            scanning = true;
        }
        if keep_jpeg_segment(marker, body) {
            out.extend_from_slice(&bytes[at..end]);
        }
        at = end;
    }
    if !scanning {
        return Err(bad());
    }
    Ok((size.ok_or_else(bad)?, out))
}

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
/// PNG chunks kept: the image and its colour; text, EXIF, time and the rest are dropped.
const PNG_KEPT: [&[u8; 4]; 9] = [b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND", b"sRGB", b"gAMA", b"cHRM", b"iCCP"];

/// PNG: chunks are walked from IHDR to IEND (CRCs are the decoder's to check); kept chunks are
/// copied whole, whatever follows IEND is dropped.
fn clean_png(bytes: &[u8]) -> Result<((u32, u32), Vec<u8>)> {
    let bad = || refused("malformed PNG");
    let mut out = PNG_SIGNATURE.to_vec();
    let mut at = PNG_SIGNATURE.len();
    let mut size = None;
    let mut data = false;
    loop {
        let header = bytes.get(at..at + 8).ok_or_else(bad)?;
        let len = u32::from_be_bytes(header[..4].try_into().expect("4 bytes")) as usize;
        let kind: &[u8; 4] = header[4..8].try_into().expect("4 bytes");
        let end =
            at.checked_add(12).and_then(|n| n.checked_add(len)).filter(|end| *end <= bytes.len()).ok_or_else(bad)?;
        let body = &bytes[at + 8..at + 8 + len];
        if size.is_none() {
            if kind != b"IHDR" || len != 13 {
                return Err(bad());
            }
            let side = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().expect("4 bytes"));
            size = Some((side(0), side(4)));
        } else if kind == b"IHDR" {
            return Err(bad());
        }
        data |= kind == b"IDAT";
        if PNG_KEPT.contains(&kind) {
            out.extend_from_slice(&bytes[at..end]);
        }
        at = end;
        if kind == b"IEND" {
            break;
        }
    }
    if !data {
        return Err(bad());
    }
    Ok((size.ok_or_else(bad)?, out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// A JPEG with EXIF (and GPS), a comment and an ICC profile, two scans with tables between
    /// them, restart markers, stuffed bytes and data after EOI.
    pub(crate) fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut frame = vec![8];
        frame.extend_from_slice(&height.to_be_bytes());
        frame.extend_from_slice(&width.to_be_bytes());
        frame.extend_from_slice(&[1, 1, 0x11, 0]);
        [
            vec![0xFF, 0xD8],
            segment(0xE0, b"JFIF\0\x01\x02"),
            segment(0xE1, b"Exif\0\0GPS 51.5N 0.1W"),
            segment(0xE2, b"ICC_PROFILE\0\x01\x01colour"),
            segment(0xFE, b"taken at home"),
            segment(0xDB, &[0; 65]),
            segment(0xC2, &frame),
            segment(0xC4, &[0; 20]),
            segment(0xDA, &[1, 1, 0, 0, 63, 0]),
            vec![1, 2, 0xFF, 0x00, 3, 0xFF, 0xD0, 4],
            segment(0xE1, b"http://ns.adobe.com/xap/1.0/ xmp"),
            segment(0xDA, &[1, 1, 0, 1, 63, 0]),
            vec![5, 6],
            vec![0xFF, 0xD9],
            b"trailing camera data".to_vec(),
        ]
        .concat()
    }

    pub(crate) fn png(width: u32, height: u32) -> Vec<u8> {
        let chunk = |kind: &[u8; 4], body: &[u8]| {
            let mut out = (body.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(body);
            out.extend_from_slice(&[0; 4]);
            out
        };
        let mut ihdr = width.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        [
            PNG_SIGNATURE.to_vec(),
            chunk(b"IHDR", &ihdr),
            chunk(b"tEXt", b"Author\0me"),
            chunk(b"eXIf", b"MM\0*GPS"),
            chunk(b"sRGB", &[0]),
            chunk(b"IDAT", &[1, 2, 3]),
            chunk(b"IEND", &[]),
            b"after the end".to_vec(),
        ]
        .concat()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_jpeg_keeps_what_draws_it_and_loses_its_metadata() {
        let cleaned = clean(&jpeg(320, 240)).unwrap();
        assert_eq!((cleaned.format, cleaned.width, cleaned.height), (Format::Jpeg, 320, 240));
        for gone in [&b"JFIF"[..], b"Exif", b"GPS", b"taken at home", b"xmp", b"trailing"] {
            assert!(!contains(&cleaned.bytes, gone), "{}", String::from_utf8_lossy(gone));
        }
        assert!(contains(&cleaned.bytes, b"ICC_PROFILE\0"));
        // Both scans, their stuffed bytes and restart markers, in order, and EOI last.
        assert!(contains(&cleaned.bytes, &[1, 2, 0xFF, 0x00, 3, 0xFF, 0xD0, 4]));
        assert!(contains(&cleaned.bytes, &[5, 6, 0xFF, 0xD9]));
        assert!(cleaned.bytes.ends_with(&[0xFF, 0xD9]));
        // Cleaning is idempotent.
        assert_eq!(clean(&cleaned.bytes).unwrap(), cleaned);
    }

    #[test]
    fn a_png_keeps_its_image_chunks_only() {
        let cleaned = clean(&png(64, 48)).unwrap();
        assert_eq!((cleaned.format, cleaned.width, cleaned.height), (Format::Png, 64, 48));
        for gone in [&b"tEXt"[..], b"eXIf", b"GPS", b"after the end"] {
            assert!(!contains(&cleaned.bytes, gone));
        }
        assert!(contains(&cleaned.bytes, b"sRGB") && contains(&cleaned.bytes, b"IDAT"));
        assert!(cleaned.bytes.ends_with(b"IEND\0\0\0\0"));
        assert_eq!(clean(&cleaned.bytes).unwrap(), cleaned);
    }

    #[test]
    fn what_is_not_a_small_clean_image_is_refused() {
        let refused = |bytes: &[u8]| matches!(clean(bytes), Err(Error::InvalidRange(_)));
        assert!(refused(b"GIF89a"));
        assert!(refused(&jpeg(1025, 10)), "a side too long");
        assert!(refused(&png(10, 0)));
        let full = jpeg(10, 10);
        for cut in [3, 10, full.len() - 30] {
            assert!(refused(&full[..cut]), "cut at {cut}");
        }
        // A scan before the frame header.
        assert!(refused(&[vec![0xFF, 0xD8], segment(0xDA, &[0; 6]), vec![0xFF, 0xD9]].concat()));
        // Too many bytes once cleaned.
        let mut big = png(10, 10);
        let idat = [&(70_000u32).to_be_bytes()[..], b"IDAT", &vec![0; 70_000], &[0; 4]].concat();
        let at = big.windows(4).position(|w| w == b"IEND").unwrap() - 4;
        big.splice(at..at, idat);
        assert!(refused(&big));
        // Random bytes behind each magic never panic.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for round in 0..3_000usize {
            let len = (round * 13) % 400;
            let mut bytes: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            let magic: &[u8] = if round % 2 == 0 { &[0xFF, 0xD8, 0xFF] } else { PNG_SIGNATURE };
            if bytes.len() >= magic.len() {
                bytes[..magic.len()].copy_from_slice(magic);
            }
            let _ = clean(&bytes);
        }
    }
}
