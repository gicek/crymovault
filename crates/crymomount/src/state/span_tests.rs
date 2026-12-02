//! Tests of the data file's records, spans and chains.

use crymovault::Id;

use super::data::DataFile;
use super::dirty::{Dirty, Span};
use super::journal::Journal;

fn cache() -> (tempfile::TempDir, DataFile) {
    let dir = tempfile::tempdir().unwrap();
    let key = crymovault::crypto::hkdf(&[1; 32], &[2; 16], b"test");
    let cache = DataFile::create(dir.path(), &key, Id([2; 16]), 1, Id::random()).unwrap();
    (dir, cache)
}

#[test]
fn both_cache_files_retry_a_failed_sync() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;

    let (dir, mut data) = cache();
    let mut journal = Journal::open(dir.path(), &data.key, data.vault_id, 1, &[1; 24]).unwrap();
    data.append(b"bytes").unwrap();
    journal.append(b"operation").unwrap();
    let (a, b) = UnixStream::pair().unwrap();
    let good_data = std::mem::replace(&mut data.file, OwnedFd::from(a).into());
    let good_journal = std::mem::replace(&mut journal.file, OwnedFd::from(b).into());
    for _ in 0..2 {
        assert!(data.sync().is_err());
        assert!(journal.sync().is_err());
    }
    data.file = good_data;
    journal.file = good_journal;
    data.sync().unwrap();
    journal.sync().unwrap();
    assert!(!data.unsynced.load(Ordering::Relaxed));
    assert!(!journal.unsynced.load(Ordering::Relaxed));
}

#[test]
fn a_seek_authenticates_the_records_that_determine_its_position() {
    use std::os::unix::fs::FileExt;
    let (_dir, mut data) = cache();
    data.append(b"prefix").unwrap();
    data.append(b"suffix").unwrap();
    let mut tag = [0u8; 1];
    let last = DataFile::record_end(0, 6) - 1;
    data.file.read_exact_at(&mut tag, last).unwrap();
    tag[0] ^= 1;
    data.file.write_all_at(&tag, last).unwrap();
    assert!(data.read(0, 6, 6).is_err());
}

#[test]
fn reading_another_file_does_not_send_a_long_file_back_to_its_first_record() {
    // The walk position is kept per chain: with one shared position, the `._` sidecar
    // written right after a large copy would send the long file's next read back to its
    // first record.
    use std::sync::atomic::Ordering;
    let (_dir, mut cache) = cache();
    let mut long = Dirty::new_file();
    for n in 0..2_000u64 {
        long.write(&mut cache, n * 1024, &[n as u8; 1024]).unwrap();
    }
    let mut other = Dirty::new_file();
    other.write(&mut cache, 0, b"sidecar").unwrap();
    assert_eq!(long.bytes(Some(&cache), 1_998 * 1024, 1_999 * 1024).unwrap(), vec![(1_998 % 256) as u8; 1024]);
    assert_eq!(other.bytes(Some(&cache), 0, 7).unwrap(), b"sidecar");
    let before = cache.headers_read.load(Ordering::Relaxed);
    assert_eq!(long.bytes(Some(&cache), 1_999 * 1024, 2_000 * 1024).unwrap(), vec![(1_999 % 256) as u8; 1024]);
    let walked = cache.headers_read.load(Ordering::Relaxed) - before;
    assert!(walked <= 4, "{walked} headers: the long file's walk position was kept");
}

#[test]
fn writes_cut_the_spans_they_overlap_and_bytes_come_back_from_the_data_file() {
    let (_dir, mut cache) = cache();
    let mut dirty = Dirty::new_file();
    for n in 0..64u64 {
        dirty.write(&mut cache, n * 1024, &[n as u8; 1024]).unwrap();
    }
    assert_eq!(dirty.spans.len(), 1, "one record per write, chained into one span, nothing copied");
    assert_eq!(dirty.len, 64 * 1024);
    assert_eq!(dirty.bytes(Some(&cache), 63 * 1024, 64 * 1024).unwrap(), vec![63u8; 1024]);
    // Out of order, overlapping and inside writes cut the spans around them.
    dirty.write(&mut cache, 70 * 1024, &[7; 1024]).unwrap();
    dirty.write(&mut cache, 66 * 1024, &[6; 1024]).unwrap();
    assert_eq!(dirty.spans.len(), 3);
    dirty.write(&mut cache, 64 * 1024, &[5; 3 * 1024]).unwrap();
    assert_eq!(dirty.bytes(Some(&cache), 64 * 1024, 67 * 1024).unwrap(), vec![5; 3 * 1024]);
    assert_eq!(dirty.bytes(Some(&cache), 67 * 1024, 68 * 1024).unwrap(), vec![0; 1024], "a hole reads as zeros");
    dirty.write(&mut cache, 60 * 1024 + 100, &[9; 11 * 1024]).unwrap();
    assert_eq!(dirty.bytes(Some(&cache), 60 * 1024, 60 * 1024 + 100).unwrap(), vec![60; 100]);
    assert_eq!(dirty.bytes(Some(&cache), 70 * 1024, 71 * 1024).unwrap(), vec![9; 1024]);
    assert_eq!(dirty.bytes(Some(&cache), 71 * 1024 + 100, 72 * 1024).unwrap(), vec![0; 1024 - 100]);
    dirty.write(&mut cache, 10 * 1024 + 10, &[1; 10]).unwrap();
    let mut expected = vec![10u8; 1024];
    expected[10..20].fill(1);
    assert_eq!(dirty.bytes(Some(&cache), 10 * 1024, 11 * 1024).unwrap(), expected, "a write inside a span");
    dirty.truncate(65 * 1024 + 7);
    assert_eq!(dirty.len, 65 * 1024 + 7);
    assert_eq!(dirty.bytes(Some(&cache), 65 * 1024, 65 * 1024 + 7).unwrap(), vec![9; 7]);
    assert!(dirty.spans.iter().all(|span| span.end() <= 65 * 1024 + 7));
    assert_eq!(dirty.pending(), 65 * 1024 + 7, "every position below the length is covered");
}

#[test]
fn sequential_writes_chain_into_one_span_and_read_back_across_records() {
    let (_dir, mut cache) = cache();
    let mut dirty = Dirty::new_file();
    let mut expected = Vec::new();
    for n in 0..3000u64 {
        let bytes = vec![(n % 251) as u8; 4096];
        dirty.write(&mut cache, n * 4096, &bytes).unwrap();
        expected.extend_from_slice(&bytes);
    }
    assert_eq!(dirty.spans.len(), 1);
    assert_eq!(dirty.spans[0].tail, cache.end);
    // Reads anywhere in the chain, sequential and backwards.
    for (from, to) in [(0, 10), (4090, 4100), (4096 * 1000 + 7, 4096 * 1002), (4096 * 2999, 4096 * 3000), (100, 200)] {
        assert_eq!(dirty.bytes(Some(&cache), from, to).unwrap(), expected[from as usize..to as usize]);
    }
    // A write elsewhere breaks the chain; one back at the end continues it.
    dirty.write(&mut cache, 4096 * 3100, &[1; 100]).unwrap();
    assert_eq!(dirty.spans.len(), 2);
    dirty.write(&mut cache, 4096 * 3000, &[2; 4096]).unwrap();
    assert_eq!(dirty.spans.len(), 3, "the record is not next to the chain's last");
    // A write inside the chain cuts it: the piece before cannot be chained onto.
    dirty.write(&mut cache, 4096 * 10, &[3; 10]).unwrap();
    assert_eq!(dirty.spans[0].tail, 0);
    assert_eq!(
        dirty.bytes(Some(&cache), 4096 * 10 - 5, 4096 * 10 + 15).unwrap(),
        [vec![9u8; 5], vec![3; 10], vec![10; 5]].concat()
    );
    // The chain is checked against the file when a snapshot is loaded.
    assert!(dirty.spans.iter().all(|span| cache.holds(span)));
    // The 10-byte write is the file's last record.
    let last = dirty.spans[1];
    assert_eq!(last.len, 10);
    let mut short = Span { tail: 0, ..last };
    short.len += 1;
    assert!(!cache.holds(&short), "one byte past the file's end");
    cache.end -= 1;
    assert!(!cache.holds(&last), "the last record is incomplete");
    assert!(cache.holds(&dirty.spans[0]), "earlier records are whole");
}
