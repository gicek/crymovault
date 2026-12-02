//! A file's uncommitted changes as byte spans over its vault content ([`Dirty`], [`Span`]),
//! and what a node's content is ([`Body`]).

use super::data::DataFile;
use super::tree::{Special, inline_range, span_bytes};
use crate::Fail;
use crymovault::{UploadTicket, Versions};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// The vault content a file's pending changes are relative to.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Base {
    pub(super) version: Versions,
    pub(super) size: u64,
}

/// New bytes at `start`: `len` bytes of the data record at `at` in the cache's data file,
/// starting `skip` bytes into the record's plaintext (a span cut by a later write or a commit
/// keeps pointing into the same record).
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Span {
    pub(super) start: u64,
    pub(super) len: u64,
    /// The first record of the chain the bytes are in: consecutive records of the data file
    /// (each write is one or more, and sequential writes chain on), read in order from `skip`
    /// into the first. One span per write would make the snapshot grow with every small write
    /// of a large sequential copy.
    pub(super) at: u64,
    pub(super) skip: u64,
    /// Where the chain's last record ends, when the span ends with it; 0 when it was cut
    /// short, so nothing can chain on.
    pub(super) tail: u64,
}

impl Span {
    pub(super) fn end(&self) -> u64 {
        self.start + self.len
    }
    /// The part of this span from `from` to `to` (within it).
    fn cut(&self, from: u64, to: u64) -> Span {
        Span {
            start: from,
            len: to - from,
            at: self.at,
            skip: self.skip + (from - self.start),
            tail: if to == self.end() { self.tail } else { 0 },
        }
    }
    /// Whether `next` continues this span in the file and in the data file, so one span can
    /// stand for both.
    fn chains_to(&self, next: &Span) -> bool {
        self.tail != 0 && self.tail == next.at && next.skip == 0 && self.end() == next.start
    }
}

/// A vault write that may have landed before the cache recorded its effect: the version it
/// produces and where it cut the pending changes. Journaled and synced before the write.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Landing {
    pub(super) version: Versions,
    pub(super) cut: u64,
}

/// A file with uncommitted changes. What a position reads: a span's byte if one covers it,
/// else the base content below `keep`, else zero (a hole).
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Dirty {
    /// `None`: the file is not in the vault yet.
    pub(super) base: Option<Base>,
    /// Prefix of the base content still shown; truncation lowers it. `keep <= base.size`.
    pub(super) keep: u64,
    /// Sorted, disjoint, not adjacent.
    pub(super) spans: Vec<Span>,
    /// Visible size; `keep <= len`.
    pub(super) len: u64,
    pub(super) landing: Option<Landing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) batch: Option<Box<UploadTicket>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) stream_ticket: Option<Box<UploadTicket>>,
    #[serde(default)]
    pub(super) finish_cut: Option<u64>,
    /// A file being streamed into the vault ([`crymovault::UploadSession`]): bytes below this
    /// went into the stream; the spans stay until it finishes. The stream lives in this process
    /// only, so this is never saved: after a crash the file goes again from its first byte (a
    /// saved mark would start a new stream there and lose the file's head).
    #[serde(skip)]
    pub(super) streamed: u64,
    /// The content of a `._` sidecar this mount made ([`local_only`]), kept in memory and
    /// shared between sidecars with the same bytes, instead of in the data file: it is never
    /// committed, and keeping them in the data file would copy every one of them through each
    /// rewrite of the data file with the session held. `None` for
    /// every other file. Not saved: a load drops these sidecars ([`Tree::drop_mount_sidecars`]).
    #[serde(skip)]
    pub(super) inline: Option<Arc<Vec<u8>>>,
}

/// One replacement the vault makes: `[start, end)` of the base becomes `data`.
type Replace = (u64, u64, Vec<u8>);

impl Dirty {
    pub(super) fn new_file() -> Dirty {
        Dirty {
            base: None,
            keep: 0,
            spans: Vec::new(),
            len: 0,
            landing: None,
            batch: None,
            stream_ticket: None,
            finish_cut: None,
            streamed: 0,
            inline: None,
        }
    }

    pub(super) fn of_clean(version: Versions, size: u64) -> Dirty {
        Dirty {
            base: Some(Base { version, size }),
            keep: size,
            spans: Vec::new(),
            len: size,
            landing: None,
            batch: None,
            stream_ticket: None,
            finish_cut: None,
            streamed: 0,
            inline: None,
        }
    }

    /// Differs from its base: pending bytes, or a size or truncation the vault does not have.
    pub(super) fn differs_from_base(&self) -> bool {
        self.pending() > 0 || self.base.as_ref().is_none_or(|base| self.keep < base.size || self.len != base.size)
    }

    /// Uncommitted bytes. A hole is not counted.
    pub(super) fn pending(&self) -> u64 {
        self.spans.iter().map(|span| span.len).sum()
    }

    /// The bytes go to the cache's data file as they are; the spans they replace are cut
    /// around them (a file's dirty state in docs/MOUNT.md: nothing is copied, whatever the
    /// order of the writes).
    pub(super) fn write(&mut self, cache: &mut DataFile, offset: u64, data: &[u8]) -> Result<Vec<(u64, u64)>, Fail> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let records = cache.append(data)?;
        self.write_records(offset, &records);
        Ok(records)
    }

    /// Lays the data records (offset, length) over the file from `offset` on, cutting the
    /// spans they replace; what [`Dirty::write`] does once the bytes are in the data file, and
    /// what a journal replay does again.
    pub(super) fn write_records(&mut self, offset: u64, records: &[(u64, u64)]) {
        let len: u64 = records.iter().map(|(_, len)| len).sum();
        if len == 0 {
            return;
        }
        let end = offset + len;
        if offset < self.streamed {
            // Bytes already in the stream changed: the stream is stale, the file goes whole.
            self.streamed = 0;
        }
        let first = self.spans.partition_point(|span| span.end() <= offset);
        let last = self.spans.partition_point(|span| span.start < end);
        let mut replaced: Vec<Span> = Vec::with_capacity(3);
        if let Some(before) = self.spans.get(first).filter(|span| span.start < offset) {
            replaced.push(before.cut(before.start, offset));
        }
        // One write's records are consecutive in the data file: one span for all of them.
        let (last_at, last_len) = records[records.len() - 1];
        replaced.push(Span {
            start: offset,
            len,
            at: records[0].0,
            skip: 0,
            tail: DataFile::record_end(last_at, last_len),
        });
        if last > first
            && let Some(after) = self.spans.get(last - 1).filter(|span| span.end() > end)
        {
            replaced.push(after.cut(end, after.end()));
        }
        let written = first + usize::from(replaced.len() == 3 || (replaced.len() == 2 && replaced[0].start < offset));
        self.spans.splice(first..last, replaced);
        self.len = self.len.max(end);
        // A sequential write chains onto the span before it.
        if written > 0 && self.spans[written - 1].chains_to(&self.spans[written]) {
            let next = self.spans.remove(written);
            let previous = &mut self.spans[written - 1];
            previous.len += next.len;
            previous.tail = next.tail;
        }
    }

    pub(super) fn truncate(&mut self, size: u64) {
        if let Some(inline) = &mut self.inline {
            Arc::make_mut(inline).resize(size as usize, 0);
            self.len = size;
            return;
        }
        if size < self.streamed {
            self.streamed = 0;
        }
        if size < self.len {
            let count = self.spans.partition_point(|span| span.start < size);
            self.spans.truncate(count);
            if let Some(last) = self.spans.last_mut()
                && last.end() > size
            {
                last.len = size - last.start;
            }
            self.keep = self.keep.min(size);
        }
        self.len = size;
    }

    /// The first position at or past `keep` that no span covers: a hole starts there, or the
    /// file ends.
    fn frontier(&self) -> u64 {
        let mut at = self.keep;
        for span in &self.spans {
            if span.end() <= at {
                continue;
            }
            if span.start > at {
                break;
            }
            at = span.end();
        }
        at.min(self.len)
    }

    pub(super) fn has_hole(&self) -> bool {
        self.frontier() < self.len
    }

    /// Ranges below `cut` whose bytes are not the base's: spans, and everything from `keep`.
    /// Sorted and merged.
    fn new_runs(&self, cut: u64) -> Vec<(u64, u64)> {
        let mut runs: Vec<(u64, u64)> =
            self.spans.iter().filter(|span| span.start < cut).map(|span| (span.start, span.end().min(cut))).collect();
        if self.keep < cut {
            runs.push((self.keep, cut));
        }
        runs.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
        for run in runs {
            match merged.last_mut() {
                Some(last) if run.0 <= last.1 => last.1 = last.1.max(run.1),
                _ => merged.push(run),
            }
        }
        merged
    }

    /// The new bytes of `[start, end)`: span bytes, zeros elsewhere. Only for positions
    /// `new_runs` lists.
    pub(super) fn bytes(&self, cache: Option<&DataFile>, start: u64, end: u64) -> Result<Vec<u8>, Fail> {
        if let Some(inline) = &self.inline {
            return Ok(inline_range(inline, start, end));
        }
        let mut out = vec![0u8; (end - start) as usize];
        for span in &self.spans {
            if span.end() <= start {
                continue;
            }
            if span.start >= end {
                break;
            }
            let from = start.max(span.start);
            let to = end.min(span.end());
            let bytes = span_bytes(cache, span, from, to)?;
            out[(from - start) as usize..(to - start) as usize].copy_from_slice(&bytes);
        }
        Ok(out)
    }

    /// Where the next commit stops: after `budget` new bytes, or at the end when finishing.
    /// A commit that does not finish stops before the first hole, and only happens when a full
    /// budget of bytes is there. `None`: nothing to commit now.
    pub(super) fn cut_for(&self, budget: u64, finish: bool) -> Option<u64> {
        let limit = if finish { self.len } else { self.frontier() };
        let mut counted = 0u64;
        for (start, end) in self.new_runs(limit) {
            // What the stream already has does not count again.
            let start = start.max(self.streamed);
            if end <= start {
                continue;
            }
            let run = end - start;
            if counted + run >= budget {
                return Some(start + (budget - counted));
            }
            counted += run;
        }
        if finish { Some(self.len) } else { None }
    }

    /// What a commit up to `cut` replaces in the base. Finishing at a size below the base's
    /// also drops the base's tail.
    pub(super) fn plan(&self, cache: Option<&DataFile>, base_size: u64, cut: u64) -> Result<Vec<Replace>, Fail> {
        let mut out: Vec<Replace> = Vec::new();
        for (start, end) in self.new_runs(cut) {
            out.push((start, end.min(base_size), self.bytes(cache, start, end)?));
        }
        if cut == self.len && self.len < base_size {
            match out.last_mut() {
                Some(last) if last.1 == self.len => last.1 = base_size,
                _ => out.push((self.len, base_size, Vec::new())),
            }
        }
        Ok(out)
    }

    /// The file after a commit up to `cut` landed as `version`, on a base that was `base_size`
    /// long: clean when everything went, otherwise the spans past the cut on the new base.
    pub(super) fn after(&self, cut: u64, version: Versions, base_size: u64) -> Body {
        if cut == self.len {
            return Body::Clean { size: self.len };
        }
        let spans = self
            .spans
            .iter()
            .filter(|span| span.end() > cut)
            .map(|span| if span.start >= cut { *span } else { span.cut(cut, span.end()) })
            .collect();
        Body::Dirty(Dirty {
            base: Some(Base { version, size: base_size.max(cut) }),
            keep: self.keep.max(cut),
            spans,
            len: self.len,
            landing: None,
            batch: None,
            stream_ticket: None,
            finish_cut: None,
            streamed: 0,
            inline: None,
        })
    }

    /// The vault content changed under the pending spans (an edit elsewhere): the spans stay
    /// where they are over the new content. A file this mount did not truncate follows the new
    /// size; one it truncated keeps the cut.
    pub(super) fn rebase(&mut self, version: Versions, size: u64) {
        let untouched = self.base.as_ref().is_none_or(|base| self.keep == base.size);
        self.keep = if untouched { size } else { self.keep.min(size) };
        self.len = self.len.max(self.keep);
        self.base = Some(Base { version, size });
        self.landing = None;
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) enum Body {
    Dir,
    Clean {
        size: u64,
    },
    Dirty(Dirty),
    /// A symbolic link and its target. Created in the vault on the next sync.
    Link(String),
    Special(Special),
}
