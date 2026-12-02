//! Checks that an [`ObjectStore`] keeps the contract the vault relies on (docs/FORMAT.md,
//! storage contract). Run it against an empty test location of a real backend (a WebDAV folder,
//! for example) before using that backend for writing. Enabled by the `testkit` feature.
//!
//! What cannot be observed from one client is not checked: that a write is visible whole (only
//! complete contents are), that two devices racing to create an object see one winner (the
//! checks run from one process), and whether listings are complete at once
//! ([`ObjectStore::consistent_listing`] is the backend's own declaration).

use crate::error::Error;
use crate::store::ObjectStore;

const BLOCK: &str = "b/zz/conformance-block";
const PAGE: &str = "o/zz/conformance-page";
const SLOT: &str = "c/conformance-slot";

/// One broken requirement, in English.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation(pub String);

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Violation {}

fn fail(what: &str) -> Violation {
    Violation(what.to_string())
}

fn step<T>(what: &str, result: crate::Result<T>) -> Result<T, Violation> {
    result.map_err(|e| Violation(format!("{what}: {:?}", e.code())))
}

/// A missing object reads as `NotFound` carrying exactly the path asked for.
fn missing(store: &dyn ObjectStore, path: &str) -> Result<(), Violation> {
    match store.get(path) {
        Err(Error::NotFound(named)) if named == path => {}
        Err(Error::NotFound(_)) => return Err(fail("NotFound must carry the full path that was asked for")),
        _ => return Err(fail("reading a missing object must return NotFound")),
    }
    match store.get_range(path, 0, 1) {
        Err(Error::NotFound(named)) if named == path => Ok(()),
        Err(Error::NotFound(_)) => Err(fail("NotFound must carry the full path that was asked for")),
        _ => Err(fail("a range read of a missing object must return NotFound")),
    }
}

/// Runs every check against `store`, which must be empty; it is left empty again on success.
pub fn check(store: &dyn ObjectStore) -> Result<(), Violation> {
    if !step("list an empty store", store.list(""))?.is_empty() {
        return Err(fail("the store must start empty"));
    }
    missing(store, BLOCK)?;
    missing(store, PAGE)?;
    step("create a new header", store.create_exclusive(SLOT, b"first"))?;
    for bytes in [b"first".as_slice(), b"second"] {
        if !matches!(store.create_exclusive(SLOT, bytes), Err(Error::AlreadyExists(_)))
            || step("read original header", store.get(SLOT))? != b"first"
        {
            return Err(fail("exclusive creation replaced an existing object"));
        }
    }
    step("delete the test header", store.delete(SLOT))?;

    // The two object sizes the format uses, created in directories that do not exist yet.
    let block: Vec<u8> = (0..crate::block::BLOCK_SIZE).map(|i| (i % 251) as u8).collect();
    let page: Vec<u8> = (0..crate::object::PAGE_SIZE).map(|i| (i % 241) as u8).collect();
    step("put a block into a new directory", store.put(BLOCK, &block))?;
    step("create an immutable page in a new directory", store.create_immutable(PAGE, &page))?;
    if step("get the block", store.get(BLOCK))? != block {
        return Err(fail("a block read back differs from what was written"));
    }
    if step("get the page", store.get(PAGE))? != page {
        return Err(fail("a page read back differs from what was written"));
    }

    // Range reads: inside, across the end, at the end.
    let middle = 3 * 65_535 + 17;
    if step("range read", store.get_range(BLOCK, middle, 70_000))? != block[middle as usize..][..70_000] {
        return Err(fail("a range read returned the wrong bytes"));
    }
    let size = block.len() as u64;
    if step("range read across the end", store.get_range(BLOCK, size - 10, 100))? != block[block.len() - 10..] {
        return Err(fail("a range read across the end must return the remaining bytes"));
    }
    if !step("range read at the end", store.get_range(BLOCK, size, 10))?.is_empty() {
        return Err(fail("a range read at the end must return no bytes"));
    }

    // Immutable creation: a retry with the same bytes succeeds and changes nothing; different
    // bytes are refused and change nothing; an interrupted attempt (a strict prefix) is
    // completed by the retry.
    step("create the same page again", store.create_immutable(PAGE, &page))?;
    let mut other = page.clone();
    other[0] ^= 1;
    if !matches!(store.create_immutable(PAGE, &other), Err(Error::Unauthentic)) {
        return Err(fail("creating an existing object with different bytes must fail with Unauthentic"));
    }
    if step("get the page after a refused create", store.get(PAGE))? != page {
        return Err(fail("a refused create changed the existing object"));
    }
    let partial = "o/zy/conformance-partial";
    step("put a partial object", store.put(partial, &page[..1000]))?;
    step("complete a partial object", store.create_immutable(partial, &page))?;
    if step("get the completed object", store.get(partial))? != page {
        return Err(fail("a create retried over a strict prefix must complete the object"));
    }
    step("delete the completed object", store.delete(partial))?;

    // Slots are replaced in place: a put with different bytes replaces the whole object.
    step("put a slot", store.put(SLOT, &page))?;
    step("replace a slot", store.put(SLOT, &other))?;
    if step("get the replaced slot", store.get(SLOT))? != other {
        return Err(fail("a put must replace the whole object"));
    }

    let listed = step("list blocks", store.list("b/"))?;
    if listed.len() != 1 || listed[0].path != BLOCK || listed[0].size != size {
        return Err(fail("listing b/ must return exactly the block with its path and size"));
    }
    let all = step("list everything", store.list(""))?;
    if all.len() != 3 || !all.iter().any(|o| o.path == PAGE && o.size == page.len() as u64) {
        return Err(fail("listing the root must return every object, recursively"));
    }
    // A bounded listing is complete within its limit and fails past it, never truncated.
    let bounded = step("bounded listing", store.list_bounded("c/", 1))?;
    if bounded.len() != 1 || bounded[0].path != SLOT {
        return Err(fail("a bounded listing within its limit must return every object"));
    }
    step("put a second slot", store.put("c/conformance-slot-2", &page))?;
    if store.list_bounded("c/", 1).is_ok() {
        return Err(fail("a bounded listing past its limit must fail, not return part of the listing"));
    }
    step("delete the second slot", store.delete("c/conformance-slot-2"))?;

    for path in [BLOCK, PAGE, SLOT] {
        step("delete", store.delete(path))?;
        missing(store, path)?;
        step("delete a missing object", store.delete(path))?;
    }
    if !step("list after deleting", store.list(""))?.is_empty() {
        return Err(fail("deleted objects must not be listed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::store::{LocalStore, MemStore};
    use std::sync::Arc;

    #[test]
    fn built_in_stores_conform() {
        check(&MemStore::new(Arc::new(ManualClock::new(0)))).unwrap();
        let dir = tempfile::tempdir().unwrap();
        check(&LocalStore::new(dir.path())).unwrap();
    }

    /// Wraps a store and breaks one requirement.
    struct Broken {
        inner: MemStore,
        flaw: Flaw,
    }
    #[derive(Clone, Copy)]
    enum Flaw {
        TruncatesLargeWrites,
        OverwritesImmutable,
        TruncatesBoundedListings,
        ShortNotFound,
    }
    impl ObjectStore for Broken {
        fn get(&self, path: &str) -> crate::Result<Vec<u8>> {
            match (self.flaw, self.inner.get(path)) {
                (Flaw::ShortNotFound, Err(Error::NotFound(_))) => Err(Error::NotFound("missing".into())),
                (_, result) => result,
            }
        }
        fn get_range(&self, path: &str, start: u64, len: u64) -> crate::Result<Vec<u8>> {
            self.inner.get_range(path, start, len)
        }
        fn put(&self, path: &str, data: &[u8]) -> crate::Result<()> {
            match self.flaw {
                Flaw::TruncatesLargeWrites => self.inner.put(path, &data[..data.len().min(1 << 20)]),
                _ => self.inner.put(path, data),
            }
        }
        fn create_exclusive(&self, path: &str, data: &[u8]) -> crate::Result<()> {
            self.inner.create_exclusive(path, data)
        }
        fn create_immutable(&self, path: &str, data: &[u8]) -> crate::Result<()> {
            match self.flaw {
                Flaw::OverwritesImmutable => self.inner.put(path, data),
                _ => self.inner.create_immutable(path, data),
            }
        }
        fn list(&self, prefix: &str) -> crate::Result<Vec<crate::store::ObjectInfo>> {
            self.inner.list(prefix)
        }
        fn list_bounded(&self, prefix: &str, limit: usize) -> crate::Result<Vec<crate::store::ObjectInfo>> {
            match self.flaw {
                Flaw::TruncatesBoundedListings => Ok(self.inner.list(prefix)?.into_iter().take(limit).collect()),
                _ => self.inner.list_bounded(prefix, limit),
            }
        }
        fn delete(&self, path: &str) -> crate::Result<()> {
            self.inner.delete(path)
        }
        fn present(&self, path: &str) -> crate::Result<bool> {
            self.inner.present(path)
        }
    }

    #[test]
    fn every_broken_requirement_is_caught() {
        for flaw in
            [Flaw::TruncatesLargeWrites, Flaw::OverwritesImmutable, Flaw::TruncatesBoundedListings, Flaw::ShortNotFound]
        {
            let store = Broken { inner: MemStore::new(Arc::new(ManualClock::new(0))), flaw };
            assert!(check(&store).is_err());
        }
    }
}
