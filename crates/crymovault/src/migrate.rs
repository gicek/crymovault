//! Copying what one vault shows into another (docs/DESIGN.md, moving to a new vault): the way
//! to leave behind everything a vault has accumulated that maintenance on its storage cannot
//! remove, and the way to move between storages.
//!
//! Only the public interface of both vaults is used: the source is read like any reader
//! reads it, the target is written like any writer writes it. What is copied is what the
//! source shows now; its history (deleted entries, replaced versions, writers) stays behind.

use crate::crypto::sha256_reader;
use std::collections::{HashMap, VecDeque};

use crate::meta::Kind;
use crate::vault::{Attrs, Listing, Upload, UploadAttrs, Vault};
use crate::{Error, Id, Result};

/// Files sent to the target in one upload call: small files of one directory share blocks.
const BATCH_FILES: usize = 64;
/// Bytes of one upload call, unless a single file is larger.
const BATCH_BYTES: u64 = 256 << 20;
/// Attribute changes per call.
const BATCH_ATTRS: usize = 512;

/// How [`migrate`] runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct MigrateOptions {
    /// Read every copied file back from the target and compare it with the source, byte for
    /// byte (by digest). Files a run found already there are compared too.
    pub verify: bool,
}

/// What [`migrate`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Directories created in the target.
    pub directories: u64,
    /// Files copied by this run.
    pub files: u64,
    /// Bytes of those files.
    pub bytes: u64,
    /// Symbolic links and special files created.
    pub links: u64,
    /// Hard links created.
    pub hard_links: u64,
    /// Items the target already had (an earlier run that stopped): left as they were.
    pub already_there: u64,
    /// Uploads the source lists as unfinished: there is nothing to copy.
    pub incomplete: u64,
    /// Files compared with the source after copying ([`MigrateOptions::verify`]).
    pub verified: u64,
}

/// Copies everything `source` shows into `target`: directories, files with their content,
/// conflict copies (as the files they are listed as), symbolic links, special files and hard
/// links, with permission bits, owners, modification and access times, and thumbnails.
/// Creation times are the target's own, and nothing of the source's history comes along.
///
/// Both vaults must have complete views and distinct IDs. Run again to resume. Directories
/// are merged, files match by size and modification time, and links must name the same target.
/// A conflicting destination returns [`Error::AlreadyExists`]. With verification enabled,
/// a file whose metadata matches but whose contents differ returns [`Error::ContentMismatch`].
/// `progress` receives the totals after each batch. The source is read from its current view.
pub fn migrate(
    source: &Vault,
    target: &mut Vault,
    options: &MigrateOptions,
    progress: &mut dyn FnMut(&MigrationReport),
) -> Result<MigrationReport> {
    if source.vault_id() == target.vault_id() {
        return Err(Error::InvalidRange("migration target is the source".into()));
    }
    if !source.is_complete() || !target.is_complete() {
        return Err(Error::StaleVersion);
    }
    let mut report = MigrationReport::default();
    // Source file → target file, for hard links; they are made once every file exists.
    let mut copied: HashMap<Id, Id> = HashMap::new();
    let mut hard_links = Vec::new();
    let mut attrs: Vec<Attrs> = Vec::new();
    let mut queue: VecDeque<(Id, Id)> = VecDeque::from([(Id::ROOT, Id::ROOT)]);
    while let Some((from, to)) = queue.pop_front() {
        let items = source.list(from)?;
        let existing: HashMap<String, Listing> =
            target.list(to)?.into_iter().map(|item| (item.name.clone(), item)).collect();
        let mut files: Vec<&Listing> = Vec::new();
        for item in &items {
            let there = existing.get(&item.name);
            if there.is_some_and(|there| there.kind != item.kind) {
                return Err(Error::AlreadyExists(item.name.clone()));
            }
            match item.kind {
                Kind::Dir => {
                    let id = match there {
                        Some(there) => {
                            report.already_there += 1;
                            there.id
                        }
                        None => {
                            report.directories += 1;
                            target.mkdir(to, &item.name)?
                        }
                    };
                    attrs.push(attrs_of(id, item));
                    queue.push_back((item.id, id));
                }
                Kind::File if item.incomplete => report.incomplete += 1,
                Kind::File if item.alias_of.is_some() => {
                    hard_links.push((
                        item.alias_of.expect("a hard link"),
                        to,
                        item.name.clone(),
                        there.map(|item| item.alias_of),
                    ));
                }
                Kind::File => match there {
                    Some(there) if same_file(there, item) => {
                        report.already_there += 1;
                        copied.insert(item.id, there.id);
                        if options.verify {
                            verify(source, item.id, target, there.id)?;
                            report.verified += 1;
                        }
                    }
                    Some(there) if !there.incomplete => return Err(Error::AlreadyExists(item.name.clone())),
                    there => {
                        // What an interrupted run left unfinished under the name goes first:
                        // an upload over it would be listed beside it.
                        if let Some(there) = there.filter(|there| there.incomplete) {
                            target.remove(there.id)?;
                        }
                        files.push(item);
                    }
                },
                Kind::Symlink | Kind::Fifo | Kind::Socket | Kind::Block | Kind::Char => {
                    let id = match there {
                        Some(there) => {
                            if there.rdev != item.rdev
                                || (item.kind == Kind::Symlink
                                    && target.read_link(there.id)? != source.read_link(item.id)?)
                            {
                                return Err(Error::AlreadyExists(item.name.clone()));
                            }
                            report.already_there += 1;
                            there.id
                        }
                        None if item.kind == Kind::Symlink => {
                            report.links += 1;
                            target.symlink(to, &item.name, &source.read_link(item.id)?)?
                        }
                        None => {
                            report.links += 1;
                            target.mknod(to, &item.name, item.kind, item.rdev)?
                        }
                    };
                    attrs.push(attrs_of(id, item));
                }
            }
        }
        // Files of one directory go up together, a batch at a time.
        let mut start = 0;
        while start < files.len() {
            let mut end = start;
            let mut bytes = 0u64;
            while end < files.len()
                && end - start < BATCH_FILES
                && (end == start || files[end].size <= BATCH_BYTES.saturating_sub(bytes))
            {
                bytes += files[end].size;
                end += 1;
            }
            let batch = &files[start..end];
            let mut uploads = Vec::with_capacity(batch.len());
            for item in batch {
                uploads.push(Upload {
                    name: item.name.clone(),
                    size: item.size,
                    reader: Box::new(source.open_file(item.id)?),
                    attrs: UploadAttrs {
                        mode: item.mode,
                        mtime_ns: Some(item.mtime_ns),
                        atime_ns: Some(item.atime_ns),
                        owner: item.owner,
                    },
                    thumbnail: source.thumbnail(item.id)?.map(|(_, bytes)| bytes),
                });
            }
            let ids = target.put_files(to, uploads)?;
            for (item, id) in batch.iter().zip(ids) {
                copied.insert(item.id, id);
                if options.verify {
                    verify(source, item.id, target, id)?;
                    report.verified += 1;
                }
            }
            report.files += batch.len() as u64;
            report.bytes += bytes;
            start = end;
            progress(&report);
        }
        progress(&report);
    }
    for (file, parent, name, there) in hard_links {
        // A link to a file that is not there to copy (its upload never finished) is left out.
        let Some(existing) = copied.get(&file) else {
            report.incomplete += 1;
            continue;
        };
        if let Some(holder) = there {
            if holder != Some(*existing) {
                return Err(Error::AlreadyExists(name));
            }
            report.already_there += 1;
            continue;
        }
        target.link(*existing, parent, &name)?;
        report.hard_links += 1;
    }
    // Directories last: creating their children would move their times.
    for batch in attrs.chunks(BATCH_ATTRS) {
        target.set_attrs(batch)?;
    }
    progress(&report);
    Ok(report)
}

fn attrs_of(node: Id, item: &Listing) -> Attrs {
    Attrs { node, mode: item.mode, mtime_ns: Some(item.mtime_ns), atime_ns: Some(item.atime_ns), owner: item.owner }
}

/// Whether the target's file is the copy an earlier run made of `item`.
fn same_file(there: &Listing, item: &Listing) -> bool {
    !there.incomplete && there.alias_of.is_none() && there.size == item.size && there.mtime_ns == item.mtime_ns
}

fn verify(source: &Vault, from: Id, target: &Vault, to: Id) -> Result<()> {
    if sha256_reader(source.open_file(from)?)? != sha256_reader(target.open_file(to)?)? {
        return Err(Error::ContentMismatch);
    }
    Ok(())
}
