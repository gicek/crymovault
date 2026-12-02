//! What a reader can know about a content version without reading it whole (docs/FORMAT.md):
//! the byte ranges a parser starts from (an MP4's `moov`, a ZIP's central directory, a PDF's
//! last cross-reference section), a duration and pixel dimensions.
//!
//! Derived from the bytes as they are uploaded and kept with the content version they describe,
//! so a version always carries the preview of its own bytes: an edit makes a version without
//! one, a relayout keeps it. Nothing here decodes media; a preview is only recorded when the
//! file's structure checks out from start to end, and having none is always valid (readers
//! fall back to reading the head and tail).
//!
//! The same walk finds the thumbnails some files carry: a JPEG's EXIF thumbnail, the picture
//! an office or iWork document keeps in its ZIP. They are handed out as they are, for the
//! vault to check and clean like a thumbnail an application made.
//!
//! A `Probe` asks for the bytes it needs one range at a time, each at or after the previous
//! one, the tail last: the same probe runs over an upload as it streams (`Stream`) and over a
//! stored version by random reads (`probe_reader`).

use crate::error::{Error, Result};
use crate::object::{Input, corrupt};

/// What kind of file a preview describes (the probe recognizes it by its first bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// ISO base media: MP4, MOV, M4A, 3GP, HEIC, AVIF.
    Bmff = 1,
    /// ZIP and the formats built on it: DOCX, XLSX, PPTX, ODF, EPUB, JAR, APK.
    Zip = 2,
    /// PDF; the preview may carry a [`Role::CrossReference`] range.
    Pdf = 3,
    /// JPEG; the preview carries [`Preview::pixels`] and no ranges.
    Jpeg = 4,
    /// PNG; the preview carries [`Preview::pixels`] and no ranges.
    Png = 5,
}

impl Format {
    fn of(code: u8) -> Option<Format> {
        Some(match code {
            1 => Format::Bmff,
            2 => Format::Zip,
            3 => Format::Pdf,
            4 => Format::Jpeg,
            5 => Format::Png,
            _ => return None,
        })
    }
    /// The range roles a preview of this format may carry.
    fn allows(self, role: Role) -> bool {
        matches!(
            (self, role),
            (Format::Bmff, Role::Movie | Role::Meta)
                | (Format::Zip, Role::CentralDirectory | Role::EndOfCentralDirectory)
                | (Format::Pdf, Role::CrossReference)
        )
    }
}

/// What a key range holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// BMFF `moov` box, header included: tracks, durations, sample positions.
    Movie = 1,
    /// BMFF top-level `meta` box (HEIF images: items, properties, thumbnails).
    Meta = 2,
    /// ZIP central directory.
    CentralDirectory = 3,
    /// ZIP end records to the end of the file: the ZIP64 end record and locator, when present,
    /// and the end-of-central-directory record with its comment.
    EndOfCentralDirectory = 4,
    /// PDF: the last cross-reference section (table or stream) to the end of the file, trailer
    /// and `startxref` included.
    CrossReference = 5,
}

impl Role {
    fn of(code: u8) -> Option<Role> {
        Some(match code {
            1 => Role::Movie,
            2 => Role::Meta,
            3 => Role::CentralDirectory,
            4 => Role::EndOfCentralDirectory,
            5 => Role::CrossReference,
            _ => return None,
        })
    }
}

/// Bytes `[offset, offset + len)` of the file hold `role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyRange {
    /// What the bytes hold.
    pub role: Role,
    /// Start of the range, in bytes from the beginning of the file.
    pub offset: u64,
    /// Length in bytes: never zero, and the range never extends past the end of the file.
    pub len: u64,
}

/// A content version's preview: never empty (a version with nothing to tell has none).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Preview {
    /// The file type the probe recognized; it decides which fields and roles may be present.
    pub format: Format,
    /// BMFF: the movie's duration (`mvhd`), in milliseconds.
    pub duration_ms: Option<u64>,
    /// JPEG, PNG: width and height in pixels as stored (an EXIF orientation is not applied).
    pub pixels: Option<(u32, u32)>,
    /// At most one range per role, in role order.
    pub ranges: Vec<KeyRange>,
}

/// Ranges per preview at most (one per role).
const MAX_RANGES: usize = 5;

impl Preview {
    /// The range holding `role`, if recorded.
    pub fn range(&self, role: Role) -> Option<KeyRange> {
        self.ranges.iter().copied().find(|range| range.role == role)
    }

    fn is_empty(&self) -> bool {
        self.duration_ms.is_none() && self.pixels.is_none() && self.ranges.is_empty()
    }

    /// The shape rules decoding enforces, for a version of `size` bytes.
    fn check(&self, size: u64) -> bool {
        let pixels_fit =
            self.pixels.is_none_or(|(w, h)| w > 0 && h > 0 && matches!(self.format, Format::Jpeg | Format::Png));
        let duration_fits = self.duration_ms.is_none() || self.format == Format::Bmff;
        let ranges_fit = self.ranges.len() <= MAX_RANGES
            && self.ranges.windows(2).all(|pair| pair[0].role < pair[1].role)
            && self.ranges.iter().all(|range| {
                self.format.allows(range.role)
                    && range.len > 0
                    && range.offset.checked_add(range.len).is_some_and(|end| end <= size)
            });
        !self.is_empty() && pixels_fit && duration_fits && ranges_fit
    }

    /// `format(u8) | duration(u8) | [ms(u64)] | pixels(u8) | [width(u32) | height(u32)]
    /// | count(u8) | repeated(role(u8) | offset(u64) | len(u64))`.
    pub(crate) fn encode(&self, size: u64, out: &mut Vec<u8>) -> Result<()> {
        if !self.check(size) {
            return Err(Error::Corrupt("preview".into()));
        }
        out.extend_from_slice(&self.bytes());
        Ok(())
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = vec![self.format as u8];
        match self.duration_ms {
            None => out.push(0),
            Some(ms) => {
                out.push(1);
                out.extend_from_slice(&ms.to_be_bytes());
            }
        }
        match self.pixels {
            None => out.push(0),
            Some((width, height)) => {
                out.push(1);
                out.extend_from_slice(&width.to_be_bytes());
                out.extend_from_slice(&height.to_be_bytes());
            }
        }
        out.push(self.ranges.len() as u8);
        for range in &self.ranges {
            out.push(range.role as u8);
            out.extend_from_slice(&range.offset.to_be_bytes());
            out.extend_from_slice(&range.len.to_be_bytes());
        }
        out
    }

    pub(crate) fn decode(input: &mut Input<'_>, size: u64) -> Result<Preview> {
        let format = Format::of(input.u8()?).ok_or_else(corrupt)?;
        let duration_ms = match input.u8()? {
            0 => None,
            1 => Some(input.u64()?),
            _ => return Err(corrupt()),
        };
        let pixels = match input.u8()? {
            0 => None,
            1 => Some((u32::from_be_bytes(input.array()?), u32::from_be_bytes(input.array()?))),
            _ => return Err(corrupt()),
        };
        let count = input.u8()? as usize;
        if count > MAX_RANGES {
            return Err(corrupt());
        }
        let mut ranges = Vec::with_capacity(count);
        for _ in 0..count {
            let role = Role::of(input.u8()?).ok_or_else(corrupt)?;
            ranges.push(KeyRange { role, offset: input.u64()?, len: input.u64()? });
        }
        let preview = Preview { format, duration_ms, pixels, ranges };
        if !preview.check(size) {
            return Err(corrupt());
        }
        Ok(preview)
    }

    /// A total order on previews (their encoding), for merging two copies of one version.
    pub(crate) fn order_key(&self) -> Vec<u8> {
        self.bytes()
    }
}

/// Bytes at the end of a file kept for the formats whose structure ends there (ZIP, PDF):
/// room for a ZIP comment of the largest size with both ZIP64 end records, and for a PDF's
/// last cross-reference section of a few thousand objects.
pub(crate) const TAIL_LEN: usize = 128 << 10;
/// The first bytes, enough to tell every format and to read a PNG's size.
const HEAD_LEN: usize = 32;
/// The start of a `moov` box searched for `mvhd` (it is the first child in practice).
const MOVIE_PREFIX: u64 = 64 << 10;
/// Boxes or markers walked at most; a file with more gets no preview.
const MAX_STEPS: u32 = 4096;
/// ZIP entries walked at most looking for a thumbnail (the rest of the archive is skipped).
const ZIP_ENTRIES: u32 = 256;
/// A ZIP entry's header and name read at once (longer names are not thumbnails).
const ZIP_HEADER: usize = 30 + 64;
/// Compressed bytes of a thumbnail entry read at most.
const ZIP_THUMBNAIL: u64 = 256 << 10;
/// Thumbnails found in one file kept at most, in the order found.
const THUMBNAILS: usize = 4;
/// Where documents keep their thumbnail: OOXML (Word, Excel, PowerPoint), ODF, iWork.
const ZIP_THUMBNAIL_NAMES: [&[u8]; 7] = [
    b"docProps/thumbnail.jpeg",
    b"docProps/thumbnail.jpg",
    b"docProps/thumbnail.png",
    b"Thumbnails/thumbnail.png",
    b"preview-web.jpg",
    b"preview.jpg",
    b"QuickLook/Thumbnail.jpg",
];

/// What a probe found: the preview, and the thumbnails the file carries (unchecked).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    pub preview: Option<Preview>,
    pub thumbnails: Vec<Vec<u8>>,
}

/// The bytes a probe needs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Want {
    /// `len` bytes from `offset` (fewer at the end of the file).
    At {
        offset: u64,
        len: usize,
    },
    /// The last `len` bytes of the file (all of it when shorter), always the probe's last want.
    Tail {
        len: usize,
    },
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Detect,
    /// The header of the top-level box at this offset.
    BmffBox(u64),
    /// The start of a `moov` box's body, then the top-level box after it.
    BmffMovie {
        body: u64,
        len: u64,
        next: u64,
    },
    /// The last top-level box runs to the end of the file.
    BmffToEnd,
    Tail,
    /// The marker at this offset, before the frame header.
    JpegMarker(u64),
    /// A frame header's precision, height and width at this offset.
    JpegFrame(u64),
    /// An APP1 segment's body (EXIF, XMP), then the marker after it.
    JpegApp1 {
        body: u64,
        len: u64,
        next: u64,
    },
    /// The local header of the ZIP entry at this offset.
    ZipEntry(u64),
    /// A thumbnail entry's data, then the entry after it.
    ZipThumbnail {
        data: u64,
        len: u64,
        deflated: bool,
        next: u64,
    },
    Finished,
    Failed,
}

/// Works out a file's preview from the bytes it asks for (see the module notes).
#[derive(Clone, Debug)]
pub(crate) struct Probe {
    phase: Phase,
    format: Option<Format>,
    duration_ms: Option<u64>,
    pixels: Option<(u32, u32)>,
    ranges: Vec<KeyRange>,
    /// The last bytes of the file and where they start, once given.
    tail: Option<(u64, Vec<u8>)>,
    steps: u32,
    /// Thumbnails the file carries, as found (not yet checked or cleaned).
    thumbnails: Vec<Vec<u8>>,
    zip_entries: u32,
}

impl Default for Probe {
    fn default() -> Self {
        Self::new()
    }
}

impl Probe {
    pub fn new() -> Self {
        Self {
            phase: Phase::Detect,
            format: None,
            duration_ms: None,
            pixels: None,
            ranges: Vec::new(),
            tail: None,
            steps: 0,
            thumbnails: Vec::new(),
            zip_entries: 0,
        }
    }

    pub fn want(&self) -> Want {
        match self.phase {
            Phase::Detect => Want::At { offset: 0, len: HEAD_LEN },
            Phase::BmffBox(offset) => Want::At { offset, len: 16 },
            Phase::BmffMovie { body, len, .. } => Want::At { offset: body, len: len.min(MOVIE_PREFIX) as usize },
            Phase::Tail => Want::Tail { len: TAIL_LEN },
            Phase::JpegMarker(offset) => Want::At { offset, len: 4 },
            Phase::JpegFrame(offset) => Want::At { offset, len: 5 },
            Phase::JpegApp1 { body, len, .. } => Want::At { offset: body, len: len as usize },
            Phase::ZipEntry(offset) => Want::At { offset, len: ZIP_HEADER },
            Phase::ZipThumbnail { data, len, .. } => Want::At { offset: data, len: len as usize },
            Phase::BmffToEnd | Phase::Finished | Phase::Failed => Want::Done,
        }
    }

    /// The bytes of the current [`Want::At`] (shorter only at the end of the file).
    pub fn give(&mut self, bytes: &[u8]) {
        if self.steps >= MAX_STEPS {
            self.phase = Phase::Failed;
            return;
        }
        self.steps += 1;
        self.phase = match self.phase {
            Phase::Detect => self.detect(bytes),
            Phase::BmffBox(offset) => self.bmff_box(offset, bytes),
            Phase::BmffMovie { next, .. } => {
                self.duration_ms = movie_duration(bytes);
                Phase::BmffBox(next)
            }
            Phase::JpegMarker(offset) => self.jpeg_marker(offset, bytes),
            Phase::JpegApp1 { next, .. } => {
                if let Some(thumbnail) = exif_thumbnail(bytes) {
                    self.found(thumbnail);
                }
                Phase::JpegMarker(next)
            }
            Phase::ZipEntry(offset) => self.zip_entry(offset, bytes),
            Phase::ZipThumbnail { len, deflated, next, .. } => {
                if bytes.len() as u64 == len {
                    let image = if deflated {
                        miniz_oxide::inflate::decompress_to_vec_with_limit(bytes, crate::thumbnail::MAX_THUMBNAIL * 4)
                            .ok()
                    } else {
                        Some(bytes.to_vec())
                    };
                    if let Some(image) = image {
                        self.found(image);
                    }
                }
                Phase::ZipEntry(next)
            }
            Phase::JpegFrame(_) => {
                let (height, width) = (be16(bytes, 1), be16(bytes, 3));
                match (height, width) {
                    // A height of 0 is given later (DNL): left out.
                    (Some(h), Some(w)) if h > 0 && w > 0 => self.pixels = Some((u32::from(w), u32::from(h))),
                    _ => {}
                }
                Phase::Finished
            }
            phase @ (Phase::Tail | Phase::BmffToEnd | Phase::Finished | Phase::Failed) => phase,
        };
    }

    /// The last bytes of the file, for [`Want::Tail`]: `bytes` start at `start`.
    pub fn give_tail(&mut self, start: u64, bytes: &[u8]) {
        if self.phase == Phase::Tail {
            self.tail = Some((start, bytes.to_vec()));
            self.phase = Phase::Finished;
        }
    }

    fn found(&mut self, thumbnail: Vec<u8>) {
        if self.thumbnails.len() < THUMBNAILS {
            self.thumbnails.push(thumbnail);
        }
    }

    /// The preview of a file of `size` bytes, if its structure checked out, and the
    /// thumbnails it carries.
    pub fn finish(mut self, size: u64) -> Found {
        let thumbnails = std::mem::take(&mut self.thumbnails);
        Found { preview: self.preview(size), thumbnails }
    }

    fn preview(mut self, size: u64) -> Option<Preview> {
        let format = self.format?;
        match self.phase {
            Phase::Finished | Phase::BmffToEnd => {}
            // The walk of top-level boxes ends exactly at the end of the file.
            Phase::BmffBox(offset) if offset == size => {}
            // A JPEG whose markers end before a frame header: no size, nothing to tell.
            _ => return None,
        }
        if let Some((start, tail)) = self.tail.take() {
            let found = match format {
                Format::Zip => zip_ranges(start, &tail, size),
                Format::Pdf => pdf_ranges(start, &tail, size),
                _ => None,
            };
            self.ranges = found?;
        }
        self.ranges.sort_by_key(|range| range.role);
        let preview = Preview { format, duration_ms: self.duration_ms, pixels: self.pixels, ranges: self.ranges };
        preview.check(size).then_some(preview)
    }

    fn detect(&mut self, head: &[u8]) -> Phase {
        if head.len() >= 8 && &head[4..8] == b"ftyp" {
            self.format = Some(Format::Bmff);
            return self.bmff_box(0, head);
        }
        if head.starts_with(b"PK\x03\x04") {
            self.format = Some(Format::Zip);
            return Phase::ZipEntry(0);
        }
        if head.starts_with(b"PK\x05\x06") {
            self.format = Some(Format::Zip);
            return Phase::Tail;
        }
        if head.starts_with(b"%PDF-") {
            self.format = Some(Format::Pdf);
            return Phase::Tail;
        }
        if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
            self.format = Some(Format::Jpeg);
            return Phase::JpegMarker(2);
        }
        if head.len() >= 24 && head.starts_with(b"\x89PNG\r\n\x1a\n") && &head[8..16] == b"\0\0\0\x0dIHDR" {
            self.format = Some(Format::Png);
            let (width, height) = (be32(head, 16).unwrap_or(0), be32(head, 20).unwrap_or(0));
            // PNG limits both to 2^31 - 1.
            if width == 0 || height == 0 || width > i32::MAX as u32 || height > i32::MAX as u32 {
                return Phase::Failed;
            }
            self.pixels = Some((width, height));
            return Phase::Finished;
        }
        Phase::Failed
    }

    /// One top-level box header at `offset`: records `moov` and `meta`, moves on to the next.
    fn bmff_box(&mut self, offset: u64, bytes: &[u8]) -> Phase {
        let (Some(size32), Some(kind)) = (be32(bytes, 0), bytes.get(4..8)) else {
            return Phase::Failed;
        };
        let (header, size) = match size32 {
            0 => (8, None),
            1 => match be64(bytes, 8) {
                Some(large) => (16, Some(large)),
                None => return Phase::Failed,
            },
            n => (8, Some(u64::from(n))),
        };
        let role = match kind {
            b"moov" => Some(Role::Movie),
            b"meta" => Some(Role::Meta),
            _ => None,
        };
        let Some(size) = size else {
            // To the end of the file: only the last box can be, and its length is known at the end.
            if role.is_some() {
                return Phase::Failed;
            }
            return Phase::BmffToEnd;
        };
        let Some(next) = offset.checked_add(size).filter(|_| size >= header) else {
            return Phase::Failed;
        };
        if let Some(role) = role {
            if self.ranges.iter().any(|range| range.role == role) {
                return Phase::Failed;
            }
            self.ranges.push(KeyRange { role, offset, len: size });
            if role == Role::Movie && size > header {
                return Phase::BmffMovie { body: offset + header, len: size - header, next };
            }
        }
        Phase::BmffBox(next)
    }

    /// The marker at `offset`: a frame header stops the walk, other segments are skipped.
    fn jpeg_marker(&mut self, offset: u64, bytes: &[u8]) -> Phase {
        match bytes {
            // Fill bytes before a marker.
            [0xFF, 0xFF, ..] => Phase::JpegMarker(offset + 1),
            // Markers without a length.
            [0xFF, 0x01 | 0xD0..=0xD7, ..] => Phase::JpegMarker(offset + 2),
            // Start of scan or end of image before any frame header: no size.
            [0xFF, 0xDA | 0xD9, ..] => Phase::Failed,
            [0xFF, marker, high, low] => {
                let len = u64::from(u16::from_be_bytes([*high, *low]));
                if len < 2 {
                    return Phase::Failed;
                }
                let frame = matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
                if frame {
                    // Precision, height, width follow the length.
                    if len < 7 {
                        return Phase::Failed;
                    }
                    Phase::JpegFrame(offset + 4)
                } else if *marker == 0xE1 && self.thumbnails.is_empty() {
                    Phase::JpegApp1 { body: offset + 4, len: len - 2, next: offset + 2 + len }
                } else {
                    Phase::JpegMarker(offset + 2 + len)
                }
            }
            _ => Phase::Failed,
        }
    }
}

impl Probe {
    /// The local header of the ZIP entry at `offset`: a thumbnail entry is read next, any other
    /// skipped; the walk ends at the central directory (or an entry whose length is given only
    /// after its data), and the end records are read from the tail.
    fn zip_entry(&mut self, offset: u64, bytes: &[u8]) -> Phase {
        self.zip_entries += 1;
        if self.zip_entries > ZIP_ENTRIES || !bytes.starts_with(b"PK\x03\x04") {
            return Phase::Tail;
        }
        let (Some(flags), Some(method), Some(size), Some(name_len), Some(extra_len)) =
            (le16(bytes, 6), le16(bytes, 8), le32(bytes, 18), le16(bytes, 26), le16(bytes, 28))
        else {
            return Phase::Tail;
        };
        // Lengths after the data (bit 3) or in a ZIP64 extra field: the next entry cannot be found.
        if flags & 0x8 != 0 || size == u32::MAX {
            return Phase::Tail;
        }
        let data = offset + 30 + u64::from(name_len) + u64::from(extra_len);
        let next = data + u64::from(size);
        let name = bytes.get(30..30 + usize::from(name_len));
        let wanted = name.is_some_and(|name| ZIP_THUMBNAIL_NAMES.contains(&name));
        // Not encrypted, stored or deflated, small.
        if wanted && flags & 0x1 == 0 && matches!(method, 0 | 8) && size > 0 && u64::from(size) <= ZIP_THUMBNAIL {
            return Phase::ZipThumbnail { data, len: u64::from(size), deflated: method == 8, next };
        }
        Phase::ZipEntry(next)
    }
}

/// The JPEG thumbnail of an EXIF APP1 body (`Exif\0\0`, then a TIFF structure): IFD1's
/// JPEGInterchangeFormat offset and length, inside the segment.
fn exif_thumbnail(body: &[u8]) -> Option<Vec<u8>> {
    let tiff = body.strip_prefix(b"Exif\0\0")?;
    let little = match tiff.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let b: [u8; 2] = tiff.get(at..at + 2)?.try_into().ok()?;
        Some(if little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let b: [u8; 4] = tiff.get(at..at + 4)?.try_into().ok()?;
        Some(if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    };
    let ifd0 = u32_at(4)? as usize;
    let entries0 = usize::from(u16_at(ifd0)?);
    let ifd1 = u32_at(ifd0.checked_add(2 + entries0 * 12)?)? as usize;
    if ifd1 == 0 {
        return None;
    }
    let (mut offset, mut length) = (None, None);
    for i in 0..usize::from(u16_at(ifd1)?).min(64) {
        let entry = ifd1 + 2 + i * 12;
        match u16_at(entry)? {
            0x0201 => offset = Some(u32_at(entry + 8)? as usize),
            0x0202 => length = Some(u32_at(entry + 8)? as usize),
            _ => {}
        }
    }
    let (offset, length) = (offset?, length?);
    let image = tiff.get(offset..offset.checked_add(length)?)?;
    image.starts_with(&[0xFF, 0xD8]).then(|| image.to_vec())
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn be64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}
fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// The duration in `mvhd`, among the first child boxes of a `moov` body.
fn movie_duration(body: &[u8]) -> Option<u64> {
    let mut at = 0usize;
    while at + 8 <= body.len() {
        let size = be32(body, at)? as usize;
        let kind = &body[at + 4..at + 8];
        if kind == b"mvhd" {
            let fields = body.get(at + 8..at.checked_add(size)?)?;
            let (timescale, duration) = match fields.first()? {
                0 => (be32(fields, 12)?, u64::from(be32(fields, 16)?)),
                1 => (be32(fields, 20)?, be64(fields, 24)?),
                _ => return None,
            };
            // All ones: unknown.
            let unknown = duration == u64::MAX || (fields[0] == 0 && duration == u64::from(u32::MAX));
            if timescale == 0 || unknown {
                return None;
            }
            return u64::try_from(u128::from(duration) * 1000 / u128::from(timescale)).ok();
        }
        // Children with a 64-bit or to-the-end size are not searched past.
        if size < 8 {
            return None;
        }
        at = at.checked_add(size)?;
    }
    None
}

/// ZIP: the end-of-central-directory record ending the file exactly (its comment reaching the
/// last byte), the ZIP64 records just before it when its fields overflow, and the central
/// directory just before those. Archives with leading data or several disks get none.
fn zip_ranges(start: u64, tail: &[u8], size: u64) -> Option<Vec<KeyRange>> {
    const EOCD: usize = 22;
    // A comment may hold bytes that look like an end record: the last one that checks out wins.
    (0..=tail.len().checked_sub(EOCD)?).rev().find_map(|at| {
        let ends_file = tail[at..].starts_with(b"PK\x05\x06")
            && le16(tail, at + 20).is_some_and(|comment| at + EOCD + usize::from(comment) == tail.len());
        if ends_file { zip_end(start, tail, size, at) } else { None }
    })
}

/// The ranges of a ZIP whose end-of-central-directory record is at `eocd` in the tail.
fn zip_end(start: u64, tail: &[u8], size: u64, eocd: usize) -> Option<Vec<KeyRange>> {
    let (disk, cd_disk) = (le16(tail, eocd + 4)?, le16(tail, eocd + 6)?);
    let (on_disk, entries) = (le16(tail, eocd + 8)?, le16(tail, eocd + 10)?);
    let (mut cd_size, mut cd_offset) = (u64::from(le32(tail, eocd + 12)?), u64::from(le32(tail, eocd + 16)?));
    if disk != 0 || cd_disk != 0 || on_disk != entries {
        return None;
    }
    let mut end = start + eocd as u64;
    if entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        // ZIP64: the locator right before the end record names the ZIP64 end record.
        let locator = eocd.checked_sub(20)?;
        if !tail[locator..].starts_with(b"PK\x06\x07")
            || le32(tail, locator + 4)? != 0
            || le32(tail, locator + 16)? != 1
        {
            return None;
        }
        let record = le64(tail, locator + 8)?.checked_sub(start)? as usize;
        let remaining = le64(tail, record + 4)?;
        if !tail.get(record..)?.starts_with(b"PK\x06\x06")
            || remaining < 44
            || (record as u64).checked_add(12)?.checked_add(remaining)? != locator as u64
            || le32(tail, record + 16)? != 0
            || le32(tail, record + 20)? != 0
        {
            return None;
        }
        cd_size = le64(tail, record + 40)?;
        cd_offset = le64(tail, record + 48)?;
        end = start + record as u64;
    }
    if cd_offset.checked_add(cd_size)? != end {
        return None;
    }
    let mut ranges = Vec::new();
    if cd_size > 0 {
        ranges.push(KeyRange { role: Role::CentralDirectory, offset: cd_offset, len: cd_size });
    }
    ranges.push(KeyRange { role: Role::EndOfCentralDirectory, offset: end, len: size - end });
    Some(ranges)
}

fn is_pdf_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\0')
}

/// PDF: `startxref`, its offset and `%%EOF` ending the file (only white space after), the offset
/// inside the kept tail and at a cross-reference table (`xref`) or stream (`n g obj`).
fn pdf_ranges(start: u64, tail: &[u8], size: u64) -> Option<Vec<KeyRange>> {
    let mut end = tail.len();
    while end > 0 && is_pdf_space(tail[end - 1]) {
        end -= 1;
    }
    let body = tail[..end].strip_suffix(b"%%EOF")?;
    let keyword = body.windows(9).rposition(|window| window == b"startxref")?;
    let number = std::str::from_utf8(&body[keyword + 9..]).ok()?.trim_matches(|c: char| is_pdf_space(c as u8));
    if number.is_empty() || number.len() > 20 || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let offset: u64 = number.parse().ok()?;
    let at = usize::try_from(offset.checked_sub(start)?).ok().filter(|&at| at < keyword)?;
    let section = &tail[at..keyword];
    let is_table = section.starts_with(b"xref") && section.get(4).is_some_and(|&b| is_pdf_space(b));
    if !is_table && !is_object_start(section) {
        return None;
    }
    Some(vec![KeyRange { role: Role::CrossReference, offset, len: size - offset }])
}

/// `section` starts with an indirect object header: digits, white space, digits, white space,
/// `obj`.
fn is_object_start(section: &[u8]) -> bool {
    let mut rest = section;
    for _ in 0..2 {
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let spaces = rest[digits..].iter().take_while(|&&b| is_pdf_space(b)).count();
        if digits == 0 || digits > 10 || spaces == 0 {
            return false;
        }
        rest = &rest[digits + spaces..];
    }
    rest.starts_with(b"obj")
}

/// How far a probe reads back at most: after telling the format from the first [`HEAD_LEN`]
/// bytes it starts again near the start, and a box, marker or ZIP entry header asks for more
/// bytes than the header turns out to have (a ZIP entry's data may begin inside them).
const BACK_LEN: usize = 128;

/// Runs a probe over a file as its bytes stream past once, in order (an upload): keeps the
/// bytes of the current want, the last [`BACK_LEN`] bytes and, while the probe may ask for
/// it, the tail.
#[derive(Clone, Debug, Default)]
pub(crate) struct Stream {
    probe: Probe,
    /// Bytes seen so far.
    pos: u64,
    /// The bytes of the current [`Want::At`] gathered so far.
    pending: Vec<u8>,
    /// The last bytes seen, up to `pos`.
    back: Vec<u8>,
    /// The last bytes seen, while the probe has not ruled the tail out.
    tail: Vec<u8>,
}

impl Stream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        let end = self.pos + bytes.len() as u64;
        let back_start = self.pos - self.back.len() as u64;
        while let Want::At { offset, len } = self.probe.want() {
            let next = offset + self.pending.len() as u64;
            let until = offset + len as u64;
            if next < back_start {
                // Further back than any probe reads: give up rather than guess.
                self.probe.phase = Phase::Failed;
                break;
            }
            if next >= end {
                break;
            }
            if next < self.pos {
                let stop = until.min(self.pos);
                self.pending.extend_from_slice(&self.back[(next - back_start) as usize..(stop - back_start) as usize]);
            }
            let next = offset + self.pending.len() as u64;
            if next >= self.pos && next < end {
                let stop = until.min(end);
                self.pending.extend_from_slice(&bytes[(next - self.pos) as usize..(stop - self.pos) as usize]);
            }
            if self.pending.len() < len {
                break;
            }
            let wanted = std::mem::take(&mut self.pending);
            self.probe.give(&wanted);
        }
        if bytes.len() >= BACK_LEN {
            self.back = bytes[bytes.len() - BACK_LEN..].to_vec();
        } else {
            self.back.extend_from_slice(bytes);
            let excess = self.back.len().saturating_sub(BACK_LEN);
            self.back.drain(..excess);
        }
        // Formats are told apart in the first bytes; only ZIP and PDF keep the tail past them.
        if matches!(self.probe.phase, Phase::Detect | Phase::Tail | Phase::ZipEntry(_) | Phase::ZipThumbnail { .. }) {
            self.tail.extend_from_slice(bytes);
            if self.tail.len() > 2 * TAIL_LEN {
                self.tail.drain(..self.tail.len() - TAIL_LEN);
            }
        } else {
            self.tail = Vec::new();
        }
        self.pos = end;
    }

    /// The preview of the bytes streamed, now that they have all passed. A want the end of the
    /// file cut short gets what there was; later wants are answered from the bytes kept, so a
    /// short file gives what reading it at random gives.
    pub fn finish(mut self) -> Found {
        let size = self.pos;
        let mut pending = Some(std::mem::take(&mut self.pending));
        let kept = if self.tail.len() > self.back.len() { &self.tail } else { &self.back };
        let kept_start = size - kept.len() as u64;
        loop {
            match self.probe.want() {
                Want::At { offset, len } if offset < size => {
                    if let Some(wanted) = pending.take() {
                        self.probe.give(&wanted);
                    } else if offset >= kept_start {
                        let from = (offset - kept_start) as usize;
                        let until = (from + len).min(kept.len());
                        self.probe.give(&kept[from..until]);
                    } else {
                        break;
                    }
                }
                Want::Tail { len } => {
                    let tail = &self.tail[self.tail.len().saturating_sub(len)..];
                    self.probe.give_tail(size - tail.len() as u64, tail);
                }
                Want::At { .. } | Want::Done => break,
            }
        }
        self.probe.finish(size)
    }
}

/// Reads through `inner`, showing every byte it returns to a `Stream` (an upload's source).
pub(crate) struct Tee<'a, R> {
    pub inner: R,
    pub stream: &'a mut Stream,
}

impl<R: std::io::Read> std::io::Read for Tee<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.stream.update(&buf[..n]);
        Ok(n)
    }
}

/// Runs a probe over a stored version by random reads (`read_at(offset, len)`).
pub(crate) fn probe_reader(size: u64, mut read_at: impl FnMut(u64, u64) -> Result<Vec<u8>>) -> Result<Found> {
    let mut probe = Probe::new();
    loop {
        match probe.want() {
            Want::At { offset, len } if offset < size => {
                let bytes = read_at(offset, (len as u64).min(size - offset))?;
                probe.give(&bytes);
            }
            Want::Tail { len } => {
                let len = (len as u64).min(size);
                let bytes = read_at(size - len, len)?;
                probe.give_tail(size - len, &bytes);
            }
            Want::At { .. } | Want::Done => break,
        }
    }
    Ok(probe.finish(size))
}

/// What the probe makes of a file, for `cmvlt probe` (docs/INTEGRATION.md): the
/// preview an upload would record, the thumbnails the file carries and whether the vault would
/// keep them, and every range the probe read, in order (each depends on the one before).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    /// The preview an upload of this file would record; `None` when the file is not a
    /// recognized format or its structure does not check out.
    pub preview: Option<Preview>,
    /// Every thumbnail the file carries, in the order found, kept or not.
    pub thumbnails: Vec<CarriedThumbnail>,
    /// `(offset, len)` as read; the tail, when read, is the last.
    pub reads: Vec<(u64, u64)>,
}

/// A thumbnail found in a file: its size as found, and as kept once cleaned (none when the
/// vault would refuse it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarriedThumbnail {
    /// Size of the thumbnail as found in the file, in bytes, before cleaning.
    pub bytes: usize,
    /// Format, width, height and bytes once cleaned.
    pub kept: Option<(Format, u16, u16, usize)>,
}

/// Runs the upload's probe over a file of `size` bytes read at random (`read_at`).
pub fn inspect(size: u64, mut read_at: impl FnMut(u64, u64) -> Result<Vec<u8>>) -> Result<Inspection> {
    let mut reads = Vec::new();
    let found = probe_reader(size, |offset, len| {
        reads.push((offset, len));
        read_at(offset, len)
    })?;
    let thumbnails = found
        .thumbnails
        .iter()
        .map(|image| CarriedThumbnail {
            bytes: image.len(),
            kept: crate::thumbnail::clean(image).ok().map(|c| (c.format, c.width, c.height, c.bytes.len())),
        })
        .collect();
    Ok(Inspection { preview: found.preview, thumbnails, reads })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bmff_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = ((8 + body.len()) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    fn mvhd(timescale: u32, duration: u32) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0];
        body.extend_from_slice(&[0; 8]);
        body.extend_from_slice(&timescale.to_be_bytes());
        body.extend_from_slice(&duration.to_be_bytes());
        body.extend_from_slice(&[0; 80]);
        bmff_box(b"mvhd", &body)
    }

    fn mp4(moov_first: bool) -> Vec<u8> {
        let ftyp = bmff_box(b"ftyp", b"isom\0\0\x02\0isomiso2mp41");
        let moov = bmff_box(b"moov", &[mvhd(600, 9_000), bmff_box(b"trak", &[1; 40])].concat());
        let mdat = bmff_box(b"mdat", &vec![7; 300_000]);
        if moov_first { [ftyp, moov, mdat].concat() } else { [ftyp, mdat, moov].concat() }
    }

    fn zip(comment: &[u8]) -> Vec<u8> {
        let mut out = b"PK\x03\x04".to_vec();
        out.extend_from_slice(&[0; 26]);
        out.extend_from_slice(&vec![5; 200_000]);
        let cd_offset = out.len() as u32;
        let cd = [b"PK\x01\x02".as_slice(), &[0; 42]].concat();
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    fn pdf(stream_xref: bool) -> (Vec<u8>, u64) {
        let mut out = b"%PDF-1.7\n".to_vec();
        out.extend_from_slice(&vec![b'%'; 300_000]);
        out.extend_from_slice(b"\n1 0 obj << >> endobj\n");
        let xref = out.len() as u64;
        if stream_xref {
            out.extend_from_slice(b"12 0 obj << /Type /XRef >> stream\nxx\nendstream endobj\n");
        } else {
            out.extend_from_slice(b"xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer << /Size 2 >>\n");
        }
        out.extend_from_slice(format!("startxref\n{xref}\n%%EOF\n").as_bytes());
        (out, xref)
    }

    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        // An APP1 segment, fill bytes, then the frame header.
        out.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x10]);
        out.extend_from_slice(&[0; 14]);
        out.extend_from_slice(&[0xFF, 0xFF, 0xC0, 0x00, 0x11, 8]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[3; 10]);
        out.extend_from_slice(&[0xFF, 0xDA, 0, 2, 9, 9, 0xFF, 0xD9]);
        out
    }

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 6, 0, 0, 0, 1, 2, 3, 4]);
        out
    }

    /// What streaming in pieces of `piece` bytes finds.
    fn streamed(bytes: &[u8], piece: usize) -> Found {
        let mut stream = Stream::new();
        for chunk in bytes.chunks(piece.max(1)) {
            stream.update(chunk);
        }
        stream.finish()
    }

    fn random(bytes: &[u8]) -> Found {
        probe_reader(bytes.len() as u64, |offset, len| Ok(bytes[offset as usize..(offset + len) as usize].to_vec()))
            .unwrap()
    }

    /// Every way of reading finds the same.
    fn found(bytes: &[u8]) -> Found {
        let whole = random(bytes);
        for piece in [1, 3, 16, 4096, 65_519, bytes.len()] {
            assert_eq!(streamed(bytes, piece), whole, "streamed in pieces of {piece}");
        }
        whole
    }

    fn preview(bytes: &[u8]) -> Option<Preview> {
        found(bytes).preview
    }

    /// A ZIP of `entries` (name, data, deflate it), its central directory and end record.
    pub(crate) fn zip_of(entries: &[(&str, &[u8], bool)], descriptor_after: Option<usize>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (i, (name, data, deflate)) in entries.iter().enumerate() {
            let stored = if *deflate { miniz_oxide::deflate::compress_to_vec(data, 6) } else { data.to_vec() };
            let flags: u16 = if Some(i) == descriptor_after { 0x8 } else { 0 };
            let size = if flags == 0x8 { 0 } else { stored.len() as u32 };
            let offset = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04\x14\0");
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&(if *deflate { 8u16 } else { 0 }).to_le_bytes());
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&stored);
            if flags == 0x8 {
                out.extend_from_slice(b"PK\x07\x08");
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            }
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[0; 24]);
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// An EXIF APP1 body whose IFD1 points at `thumbnail`, in either byte order.
    fn exif(thumbnail: &[u8], little: bool) -> Vec<u8> {
        let u16b = |v: u16| if little { v.to_le_bytes() } else { v.to_be_bytes() };
        let u32b = |v: u32| if little { v.to_le_bytes() } else { v.to_be_bytes() };
        let mut tiff = if little { b"II*\0".to_vec() } else { b"MM\0*".to_vec() };
        tiff.extend_from_slice(&u32b(8));
        // IFD0: one entry (orientation), then IFD1's offset.
        tiff.extend_from_slice(&u16b(1));
        tiff.extend_from_slice(&u16b(0x0112));
        tiff.extend_from_slice(&u16b(3));
        tiff.extend_from_slice(&u32b(1));
        tiff.extend_from_slice(&u32b(1));
        let ifd1 = tiff.len() as u32 + 4;
        tiff.extend_from_slice(&u32b(ifd1));
        // IFD1: the thumbnail's offset and length, no next IFD.
        let data = ifd1 + 2 + 2 * 12 + 4;
        tiff.extend_from_slice(&u16b(2));
        for (tag, value) in [(0x0201u16, data), (0x0202, thumbnail.len() as u32)] {
            tiff.extend_from_slice(&u16b(tag));
            tiff.extend_from_slice(&u16b(4));
            tiff.extend_from_slice(&u32b(1));
            tiff.extend_from_slice(&u32b(value));
        }
        tiff.extend_from_slice(&u32b(0));
        tiff.extend_from_slice(thumbnail);
        [b"Exif\0\0".to_vec(), tiff].concat()
    }

    #[test]
    fn an_mp4_gives_its_movie_box_and_duration_wherever_the_box_is() {
        for moov_first in [true, false] {
            let file = mp4(moov_first);
            let found = preview(&file).expect("a preview");
            assert_eq!(found.format, Format::Bmff);
            assert_eq!(found.duration_ms, Some(15_000));
            let movie = found.range(Role::Movie).unwrap();
            assert_eq!(&file[movie.offset as usize + 4..movie.offset as usize + 8], b"moov");
            assert_eq!(u64::from(be32(&file, movie.offset as usize).unwrap()), movie.len);
        }
    }

    #[test]
    fn a_box_walk_that_does_not_end_at_the_end_of_the_file_gives_nothing() {
        let file = mp4(true);
        assert_eq!(preview(&file[..file.len() - 1]), None, "truncated");
        assert_eq!(preview(&[file.clone(), vec![0; 3]].concat()), None, "trailing bytes");
        // A box shorter than its header, and one past the end of the file.
        let mut short = file.clone();
        short[..4].copy_from_slice(&4u32.to_be_bytes());
        assert_eq!(preview(&short), None);
        let mut long = file.clone();
        let ftyp = be32(&file, 0).unwrap() as usize;
        long[ftyp..ftyp + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(preview(&long), None);
        // Two movie boxes.
        let moov = bmff_box(b"moov", &mvhd(1, 1));
        assert_eq!(preview(&[file, moov].concat()), None);
    }

    #[test]
    fn large_and_to_the_end_box_sizes_are_followed() {
        let ftyp = bmff_box(b"ftyp", b"heic\0\0\0\0");
        let meta = bmff_box(b"meta", &[0; 100]);
        let mut large = 1u32.to_be_bytes().to_vec();
        large.extend_from_slice(b"mdat");
        large.extend_from_slice(&(16u64 + 50).to_be_bytes());
        large.extend_from_slice(&[1; 50]);
        let file = [ftyp.clone(), meta.clone(), large.clone()].concat();
        let found = preview(&file).unwrap();
        assert_eq!(found.range(Role::Meta), Some(KeyRange { role: Role::Meta, offset: ftyp.len() as u64, len: 108 }));
        // The last box running to the end of the file.
        let mut to_end = 0u32.to_be_bytes().to_vec();
        to_end.extend_from_slice(b"mdat");
        to_end.extend_from_slice(&[2; 70]);
        assert_eq!(preview(&[ftyp.clone(), meta.clone(), to_end].concat()), Some(found));
        // A file type and media only: nothing to tell.
        assert_eq!(preview(&[ftyp, large].concat()), None);
    }

    #[test]
    fn a_zip_gives_its_central_directory_and_end_record() {
        for comment in [&b""[..], b"made by a test", &[b'x'; 65_535]] {
            let file = zip(comment);
            let found = preview(&file).expect("a preview");
            let cd = found.range(Role::CentralDirectory).unwrap();
            assert_eq!(&file[cd.offset as usize..cd.offset as usize + 4], b"PK\x01\x02");
            let end = found.range(Role::EndOfCentralDirectory).unwrap();
            assert_eq!(cd.offset + cd.len, end.offset);
            assert_eq!(end.offset + end.len, file.len() as u64);
        }
        // An end-record signature inside the comment does not fool it.
        let fake = [b"PK\x05\x06".as_slice(), &[0; 18]].concat();
        assert!(preview(&zip(&fake)).is_some());
        // Leading data shifts the directory away from its recorded offset: none.
        let mut prefixed = zip(b"");
        prefixed.splice(0..0, *b"PK\x03\x04junk");
        assert_eq!(preview(&prefixed), None);
        // Bytes after the comment: none.
        assert_eq!(preview(&[zip(b""), vec![1]].concat()), None);
    }

    #[test]
    fn a_zip64_archive_gives_the_zip64_end_records() {
        let mut file = b"PK\x03\x04".to_vec();
        file.extend_from_slice(&[0; 100]);
        let cd_offset = file.len() as u64;
        let cd = [b"PK\x01\x02".as_slice(), &[0; 42]].concat();
        file.extend_from_slice(&cd);
        let record = file.len() as u64;
        file.extend_from_slice(b"PK\x06\x06");
        file.extend_from_slice(&44u64.to_le_bytes());
        file.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        file.extend_from_slice(&1u64.to_le_bytes());
        file.extend_from_slice(&1u64.to_le_bytes());
        file.extend_from_slice(&(cd.len() as u64).to_le_bytes());
        file.extend_from_slice(&cd_offset.to_le_bytes());
        file.extend_from_slice(b"PK\x06\x07");
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&record.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(b"PK\x05\x06");
        file.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        file.extend_from_slice(&[0xFF; 8]);
        file.extend_from_slice(&[0, 0]);
        let found = preview(&file).unwrap();
        assert_eq!(found.range(Role::CentralDirectory).unwrap().offset, cd_offset);
        assert_eq!(found.range(Role::EndOfCentralDirectory).unwrap().offset, record);
    }

    #[test]
    fn a_pdf_gives_its_last_cross_reference_section() {
        for stream_xref in [false, true] {
            let (file, xref) = pdf(stream_xref);
            let found = preview(&file).expect("a preview");
            assert_eq!(
                found.ranges,
                vec![KeyRange { role: Role::CrossReference, offset: xref, len: file.len() as u64 - xref }]
            );
        }
        // An offset that points at something else, beyond the tail kept, or past `startxref`: none.
        let (file, xref) = pdf(false);
        let shifted =
            String::from_utf8_lossy(&file).replace(&format!("startxref\n{xref}"), &format!("startxref\n{}", xref + 1));
        assert_eq!(preview(shifted.as_bytes()), None);
        let far = String::from_utf8_lossy(&file).replace(&format!("startxref\n{xref}"), "startxref\n9");
        assert_eq!(preview(far.as_bytes()), None);
        let mut garbage = file.clone();
        garbage.extend_from_slice(b"junk");
        assert_eq!(preview(&garbage), None);
    }

    #[test]
    fn images_give_their_pixel_size() {
        assert_eq!(preview(&jpeg(4032, 3024)).unwrap().pixels, Some((4032, 3024)));
        assert_eq!(preview(&png(1, 70_000)).unwrap().pixels, Some((1, 70_000)));
        assert_eq!(preview(&png(0, 7)), None);
        assert_eq!(preview(&jpeg(10, 0)), None, "a height given later");
        // A scan before any frame header.
        assert_eq!(preview(&[0xFF, 0xD8, 0xFF, 0xDA, 0, 2, 0xFF, 0xD9]), None);
    }

    #[test]
    fn a_jpeg_hands_out_its_exif_thumbnail_in_either_byte_order() {
        let small = crate::thumbnail::tests::jpeg(160, 120);
        for little in [true, false] {
            let body = exif(&small, little);
            let mut file = vec![0xFF, 0xD8, 0xFF, 0xE1];
            file.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
            file.extend_from_slice(&body);
            file.extend_from_slice(&jpeg(4032, 3024)[2..]);
            let found = found(&file);
            assert_eq!(found.preview.unwrap().pixels, Some((4032, 3024)));
            assert_eq!(found.thumbnails, vec![small.clone()]);
        }
        // An XMP APP1, or EXIF without IFD1: none.
        let mut file = vec![0xFF, 0xD8, 0xFF, 0xE1, 0, 10];
        file.extend_from_slice(b"http://ns");
        file.push(0);
        file.extend_from_slice(&jpeg(10, 10)[2..]);
        assert!(found(&file).thumbnails.is_empty());
    }

    #[test]
    fn a_document_hands_out_the_thumbnail_in_its_zip_stored_or_deflated() {
        let png = crate::thumbnail::tests::png(256, 192);
        let xml = b"<w:document/>".repeat(500);
        for (name, deflate) in
            [("docProps/thumbnail.png", true), ("Thumbnails/thumbnail.png", false), ("preview.jpg", true)]
        {
            let file = zip_of(
                &[("[Content_Types].xml", &xml, true), (name, &png, deflate), ("word/document.xml", &xml, true)],
                None,
            );
            let found = found(&file);
            assert_eq!(found.thumbnails, vec![png.clone()], "{name}");
            assert!(found.preview.unwrap().range(Role::CentralDirectory).is_some(), "the end records are still read");
        }
        // Other names are skipped; an entry whose length comes after its data ends the walk.
        let other = crate::thumbnail::tests::png(10, 10);
        let file = zip_of(&[("media/image1.png", &other, false), ("docProps/thumbnail.png", &png, false)], None);
        assert_eq!(found(&file).thumbnails, vec![png.clone()]);
        let file = zip_of(&[("a.xml", &xml, true), ("docProps/thumbnail.png", &png, false)], Some(0));
        let found_after_descriptor = found(&file);
        assert!(found_after_descriptor.thumbnails.is_empty());
        assert!(found_after_descriptor.preview.is_some());
        // Past the entries walked, the archive still gets its preview.
        let many: Vec<(String, Vec<u8>)> = (0..300).map(|i| (format!("f{i}"), vec![1; 3])).collect();
        let entries: Vec<(&str, &[u8], bool)> = many.iter().map(|(n, d)| (n.as_str(), d.as_slice(), false)).collect();
        assert!(found(&zip_of(&entries, None)).preview.is_some());
    }

    #[test]
    fn unknown_short_and_random_bytes_give_nothing_and_never_panic() {
        assert_eq!(preview(b""), None);
        assert_eq!(preview(b"hello, world"), None);
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for round in 0..2_000 {
            let len = (round * 7) % 600;
            let mut bytes: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            // Start some with each format's magic so the parsers run on garbage.
            let magics: [&[u8]; 6] = [
                b"\0\0\0\x10ftyp",
                b"PK\x03\x04",
                b"%PDF-",
                &[0xFF, 0xD8, 0xFF],
                b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR",
                b"",
            ];
            let magic = magics[round % magics.len()];
            if bytes.len() >= magic.len() {
                bytes[..magic.len()].copy_from_slice(magic);
            }
            if let Some(found) = preview(&bytes) {
                assert!(found.check(bytes.len() as u64));
            }
        }
    }

    #[test]
    fn encoding_round_trips_and_refuses_what_does_not_fit_the_version() {
        let file = zip(b"c");
        let found = random(&file).preview.unwrap();
        let size = file.len() as u64;
        let mut bytes = Vec::new();
        found.encode(size, &mut bytes).unwrap();
        let mut input = Input::new(&bytes);
        assert_eq!(Preview::decode(&mut input, size).unwrap(), found);
        input.end().unwrap();
        // A range past the end of a shorter version.
        assert!(Preview::decode(&mut Input::new(&bytes), size - 1).is_err());
        // Roles out of order, a role of another format, an empty preview, pixels on a ZIP.
        let mut swapped = found.clone();
        swapped.ranges.reverse();
        assert!(swapped.encode(size, &mut Vec::new()).is_err());
        let foreign = Preview { format: Format::Pdf, ..found.clone() };
        assert!(foreign.encode(size, &mut Vec::new()).is_err());
        let empty = Preview { format: Format::Zip, duration_ms: None, pixels: None, ranges: Vec::new() };
        assert!(empty.encode(size, &mut Vec::new()).is_err());
        let sized = Preview { pixels: Some((1, 1)), ..found };
        assert!(sized.encode(size, &mut Vec::new()).is_err());
    }
}
