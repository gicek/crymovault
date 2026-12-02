use super::*;

/// What [`Vault::delete_entry`] removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deletion {
    Whole,
    ShownVersion,
}

/// The record a change to `target` replaces once `changes` (from settling) apply: the one
/// settling made for `target`, taken out of `changes` so the change carries it, or `record` as
/// it stands.
pub(super) fn take_old(changes: &mut Vec<view::Change>, target: Id, record: &Record) -> Option<Record> {
    changes
        .iter()
        .position(|(_, new)| new.entry.id == target)
        .map(|i| changes.remove(i).0)
        .unwrap_or_else(|| Some(record.clone()))
}

impl Vault {
    /// Resolves a conflict before changing a file that has one: the entry keeps its
    /// current version under a vector covering all of them, and every other version becomes an
    /// entry of its own, named as its copy was listed. Returns the changes and the entry that
    /// now stands for `node`.
    pub(super) fn settle(&self, view: &mut View, node: Id) -> Result<(Vec<view::Change>, Id)> {
        let (record, version) = self.locate(view, node)?;
        let entry = &record.entry;
        if entry.contents.len() <= 1 {
            return Ok((Vec::new(), entry.id));
        }
        let parent = record.shown.unwrap_or(Id::ROOT);
        let index = self.index();
        let mut changes = Vec::new();
        let mut target = entry.id;
        // Every version's segments, read before any layout record is replaced.
        let segments =
            entry.contents.iter().map(|content| self.segments(view, entry.id, content)).collect::<Result<Vec<_>>>()?;
        let mut segments = segments.into_iter();
        let current = &entry.contents[0];
        let settled_content = self.new_content(
            &entry.seen_versions(),
            current.size,
            current.mtime_ns,
            segments.next().expect("current"),
        )?;
        for content in &entry.contents {
            view::unstage_layout(&index, view, entry.id, content)?;
        }
        view::stage_layout(&index, view, entry.id, &settled_content)?;
        let mut settled = record.clone();
        settled.entry.contents = vec![settled_content];
        for ((i, content), segments) in entry.contents.iter().enumerate().skip(1).zip(segments) {
            let (id, created) = self.new_entry()?;
            let place =
                Place { parent, name: entry::copy_name(&entry.place.name, content.stamp.device), stamp: created };
            let copy_content = self.new_content(&Versions::new(), content.size, content.mtime_ns, segments)?;
            view::stage_layout(&index, view, id, &copy_content)?;
            let copy = Entry {
                // A conflict copy is the same file under another name: it keeps the creation time.
                contents: vec![copy_content],
                mode: entry.mode,
                owner: entry.owner,
                ..Entry::new(id, Kind::File, place, entry.created_ns)
            };
            if i == version {
                target = id;
            }
            changes.push((None, Record::new(copy)));
        }
        changes.insert(0, (Some(record.clone()), settled));
        Ok((changes, target))
    }

    /// Settles `node` before a change to it ([`Vault::settle`]) and finds the entry to change:
    /// the changes settling made, the entry that now stands for `node`, and its record once
    /// they apply.
    pub(super) fn settle_for_change(&self, view: &mut View, node: Id) -> Result<(Vec<view::Change>, Id, Record)> {
        let (changes, target) = self.settle(view, node)?;
        let record = self.locate_after(view, &changes, target)?;
        Ok((changes, target, record))
    }

    /// The file a node's content lives in: the holder of a hard link, else the node itself. A
    /// hard link whose holder is gone (deleted elsewhere, or its removal did not finish) acts
    /// as an empty file of its own, and becomes one when written.
    pub(super) fn holder(&self, view: &View, node: Id) -> Result<Id> {
        let (record, version) = self.locate(view, node)?;
        let Some(target) = record.entry.alias_of.filter(|_| version == 0) else {
            return Ok(node);
        };
        match view::record(&self.index(), view, target)? {
            Some(holder) if holder.shown.is_some() && holder.entry.kind == Kind::File && !holder.entry.is_deleted() => {
                Ok(target)
            }
            _ => Ok(node),
        }
    }

    /// Another name for the file at `existing`: a hard link, an entry of its own in `parent`
    /// whose content and attributes are the holder's. Only files can be linked; linking a hard
    /// link links its holder.
    pub fn link(&mut self, existing: Id, parent: Id, name: &str) -> Result<Id> {
        self.link_inner(existing, parent, name).map_err(stale)
    }

    fn link_inner(&mut self, existing: Id, parent: Id, name: &str) -> Result<Id> {
        self.begin_write()?;
        let mut view = self.view.clone();
        self.require_dir(&view, parent)?;
        let name = entry::validate_name(name)?;
        let holder = self.holder(&view, existing)?;
        let (record, version) = self.locate(&view, holder)?;
        if record.entry.kind != Kind::File || version > 0 || record.is_incomplete() {
            return Err(Error::InvalidName("only a file can be hard-linked".into()));
        }
        if !self.named(&view, parent, &name)?.is_empty() {
            return Err(Error::AlreadyExists(name));
        }
        let (id, created) = self.new_entry()?;
        let entry = Entry {
            alias_of: Some(holder),
            ..Entry::new(id, Kind::File, Place { parent, name, stamp: created }, self.now_ns())
        };
        view::apply_local(&self.index(), &mut view, vec![(None, Record::new(entry))])?;
        self.commit(view)?;
        Ok(id)
    }

    /// A special file: a fifo, a socket, or a block or character device with its device number
    /// (`rdev`; ignored for the other two). No content; attributes as for files.
    pub fn mknod(&mut self, parent: Id, name: &str, kind: Kind, rdev: u64) -> Result<Id> {
        self.mknod_inner(parent, name, kind, rdev).map_err(stale)
    }

    fn mknod_inner(&mut self, parent: Id, name: &str, kind: Kind, rdev: u64) -> Result<Id> {
        if !matches!(kind, Kind::Fifo | Kind::Socket | Kind::Block | Kind::Char) {
            return Err(Error::InvalidName("not a special file kind".into()));
        }
        self.begin_write()?;
        let mut view = self.view.clone();
        self.require_dir(&view, parent)?;
        let name = entry::validate_name(name)?;
        if !self.named(&view, parent, &name)?.is_empty() {
            return Err(Error::AlreadyExists(name));
        }
        let (id, created) = self.new_entry()?;
        let entry = Entry {
            rdev: kind.is_device().then_some(rdev),
            ..Entry::new(id, kind, Place { parent, name, stamp: created }, self.now_ns())
        };
        view::apply_local(&self.index(), &mut view, vec![(None, Record::new(entry))])?;
        self.commit(view)?;
        Ok(id)
    }

    /// Creates one directory under `parent` and returns its ID: [`Vault::mkdirs`] of one.
    /// A taken name is [`Error::AlreadyExists`], an invalid one [`Error::InvalidName`], and a
    /// `parent` that is not a directory [`Error::NotFound`].
    pub fn mkdir(&mut self, parent: Id, name: &str) -> Result<Id> {
        self.mkdir_inner(parent, name).map_err(stale)
    }

    fn mkdir_inner(&mut self, parent: Id, name: &str) -> Result<Id> {
        Ok(self.mkdirs_inner(vec![(DirParent::Existing(parent), name.to_string())])?[0])
    }

    /// Creates directories, in order, in as few commits as the budget allows (one commit per
    /// directory would hold a mount's session for minutes on a copied tree). A directory may
    /// be created under one made earlier in the same call.
    /// Any name taken fails the whole call with [`Error::AlreadyExists`] and nothing of it is
    /// published. Returns the new directories' IDs in order.
    pub fn mkdirs(&mut self, dirs: Vec<(DirParent, String)>) -> Result<Vec<Id>> {
        self.mkdirs_inner(dirs).map_err(stale)
    }

    fn mkdirs_inner(&mut self, dirs: Vec<(DirParent, String)>) -> Result<Vec<Id>> {
        self.begin_write()?;
        // Every name is checked before anything is published: the call is made whole or not
        // at all, even when it takes several commits (a name taken late in a large call must
        // not leave the earlier commits published).
        let mut names: HashSet<(DirParent, String)> = HashSet::with_capacity(dirs.len());
        for (index, (parent, name)) in dirs.iter().enumerate() {
            let name = entry::validate_name(name)?;
            match *parent {
                DirParent::Existing(parent) => {
                    self.require_dir(&self.view, parent)?;
                    if !self.named(&self.view, parent, &name)?.is_empty() {
                        return Err(Error::AlreadyExists(name));
                    }
                }
                DirParent::Made(made) if made >= index => {
                    return Err(Error::NotFound(format!("directory {made} of this call")));
                }
                DirParent::Made(_) => {}
            }
            if !names.insert((*parent, name.clone())) {
                return Err(Error::AlreadyExists(name));
            }
        }
        let mut view = self.view.clone();
        let mut ids: Vec<Id> = Vec::with_capacity(dirs.len());
        let mut made: HashSet<Id> = HashSet::new();
        for (parent, name) in dirs {
            self.commit_if_full(&mut view)?;
            let parent = match parent {
                DirParent::Existing(id) => id,
                DirParent::Made(index) => {
                    *ids.get(index).ok_or_else(|| Error::NotFound(format!("directory {index} of this call")))?
                }
            };
            if !made.contains(&parent) {
                self.require_dir(&view, parent)?;
            }
            let name = entry::validate_name(&name)?;
            if !self.named(&view, parent, &name)?.is_empty() {
                return Err(Error::AlreadyExists(name));
            }
            let (id, created) = self.new_entry()?;
            let entry = Entry::new(id, Kind::Dir, Place { parent, name, stamp: created }, self.now_ns());
            view::apply_local(&self.index(), &mut view, vec![(None, Record::new(entry))])?;
            made.insert(id);
            ids.push(id);
        }
        self.commit(view)?;
        Ok(ids)
    }

    /// Creates a symbolic link to `target` (stored as given, never followed by the vault).
    pub fn symlink(&mut self, parent: Id, name: &str, target: &str) -> Result<Id> {
        self.symlink_inner(parent, name, target).map_err(stale)
    }

    fn symlink_inner(&mut self, parent: Id, name: &str, target: &str) -> Result<Id> {
        entry::validate_link(target)?;
        self.begin_write()?;
        let mut view = self.view.clone();
        self.require_dir(&view, parent)?;
        let name = entry::validate_name(name)?;
        if !self.named(&view, parent, &name)?.is_empty() {
            return Err(Error::AlreadyExists(name));
        }
        let (id, created) = self.new_entry()?;
        let entry = Entry {
            link: Some(target.to_owned()),
            ..Entry::new(id, Kind::Symlink, Place { parent, name, stamp: created }, self.now_ns())
        };
        view::apply_local(&self.index(), &mut view, vec![(None, Record::new(entry))])?;
        self.commit(view)?;
        Ok(id)
    }

    /// The target of a symbolic link.
    pub fn read_link(&self, node: Id) -> Result<String> {
        let (record, _) = self.locate(&self.view, node).map_err(stale)?;
        record.entry.link.ok_or_else(|| Error::InvalidName("not a symbolic link".into()))
    }

    /// Sets permission bits (at most `0o7777`), modification and access times (ns) and owners
    /// of many entries in as few commits as the budget allows: the one way attributes are set
    /// (an import sets them on every file). Each attribute is merged by newest stamp.
    pub fn set_attrs(&mut self, changes: &[Attrs]) -> Result<()> {
        self.set_attrs_inner(changes).map_err(stale)
    }

    fn set_attrs_inner(&mut self, attrs: &[Attrs]) -> Result<()> {
        if attrs.iter().any(|attrs| attrs.mode.is_some_and(|mode| mode > entry::MAX_MODE)) {
            return Err(Error::InvalidRange("mode".into()));
        }
        self.begin_write()?;
        let mut view = self.view.clone();
        for attrs in attrs {
            self.commit_if_full(&mut view)?;
            // Attributes of a hard link are its holder's.
            let node = self.holder(&view, attrs.node)?;
            let (mut changes, target, mut record) = self.settle_for_change(&mut view, node)?;
            let old = take_old(&mut changes, target, &record);
            let stamp = self.stamp()?;
            if record.entry.alias_of.is_some() {
                // A link whose holder is gone: it becomes a file of its own.
                record.entry.alias_of = None;
            }
            if let Some(mode) = attrs.mode {
                record.entry.mode = Some(meta::Set { value: mode, stamp });
            }
            if let Some(mtime_ns) = attrs.mtime_ns {
                record.entry.mtime = Some(meta::Set { value: mtime_ns, stamp });
            }
            if let Some(atime_ns) = attrs.atime_ns {
                record.entry.atime = Some(meta::Set { value: atime_ns, stamp });
            }
            if let Some(owner) = attrs.owner {
                record.entry.owner = Some(meta::Set { value: owner, stamp });
            }
            changes.push((old, record));
            view::apply_local(&self.index(), &mut view, changes)?;
        }
        self.commit(view)
    }

    /// The record `target` will have once `changes` (from settling) apply.
    pub(super) fn locate_after(&self, view: &View, changes: &[view::Change], target: Id) -> Result<Record> {
        if let Some((_, record)) = changes.iter().find(|(_, new)| new.entry.id == target) {
            return Ok(record.clone());
        }
        Ok(self.locate(view, target)?.0)
    }

    /// Moves and/or renames an entry or a conflict copy. Content is never touched.
    pub fn rename(&mut self, node: Id, new_parent: Id, new_name: &str) -> Result<()> {
        self.rename_inner(node, new_parent, new_name, false).map_err(stale)
    }

    /// Like [`Vault::rename`], but what holds the name is deleted in the same commit, as POSIX
    /// `rename` does: no view shows the name missing in between. A file or symlink replaces a
    /// file or symlink; a directory replaces an empty directory. Conflict versions of the
    /// replaced file stay as copies.
    pub fn replace(&mut self, node: Id, new_parent: Id, new_name: &str) -> Result<()> {
        self.rename_inner(node, new_parent, new_name, true).map_err(stale)
    }

    fn rename_inner(&mut self, node: Id, new_parent: Id, new_name: &str, replace: bool) -> Result<()> {
        self.begin_write()?;
        let mut view = self.view.clone();
        self.require_dir(&view, new_parent)?;
        let name = entry::validate_name(new_name)?;
        let (located, _) = self.locate(&view, node)?;
        if located.entry.kind == Kind::Dir && self.is_within(&view, new_parent, located.entry.id)? {
            return Err(Error::InvalidName("cannot move a directory into itself".into()));
        }
        let group = self.named(&view, new_parent, &name)?;
        if group.iter().any(|(id, _)| *id != node) {
            if !replace {
                return Err(Error::AlreadyExists(name));
            }
            if let Some(dest) = Self::winner(&group).filter(|id| *id != node) {
                let (held, _) = self.locate(&view, dest)?;
                match (located.entry.kind == Kind::Dir, held.entry.kind == Kind::Dir) {
                    (true, false) => return Err(Error::InvalidName("not a directory".into())),
                    (false, true) => return Err(Error::InvalidName("is a directory".into())),
                    (true, true) => {
                        let (start, end) = entry::children_range(dest);
                        let children =
                            view::scan_all(&self.index(), view.roots.children, &view.batch, &start, end.as_deref())?;
                        if !children.is_empty() {
                            return Err(Error::InvalidName("directory not empty".into()));
                        }
                    }
                    (false, false) => {}
                }
                self.delete_entry(&mut view, dest, &HashSet::new(), Deletion::ShownVersion)?;
            }
        }
        let (mut changes, target, mut record) = self.settle_for_change(&mut view, node)?;
        let old = take_old(&mut changes, target, &record);
        record.prior = Some((record.entry.place.parent, record.entry.place.name.clone()));
        record.entry.place = Place { parent: new_parent, name, stamp: self.stamp()? };
        changes.push((old, record));
        view::apply_local(&self.index(), &mut view, changes)?;
        self.commit(view)
    }

    /// Deletes an entry or a conflict copy and, for a directory, everything shown below it.
    /// The subtree is removed deepest first, in as many commits as its size needs, the
    /// directory itself last: an interrupted delete leaves part of the subtree,
    /// never an entry without its parent. Content written concurrently on another device
    /// survives (its directory reappears). Blocks stay until maintenance reclaims them.
    pub fn remove(&mut self, node: Id) -> Result<()> {
        self.remove_inner(node).map_err(stale)
    }

    fn remove_inner(&mut self, node: Id) -> Result<()> {
        // The one removal path: a missing entry is an error here, skipped in a batch; the
        // root is refused the same way in both.
        if node != Id::ROOT {
            self.locate(&self.view, node)?;
        }
        self.remove_many_inner(&[node])
    }

    /// Removes many entries (each with everything it contains) in as few commits as the
    /// budget allows (one commit per entry would make deleting a large tree through a mount
    /// take minutes). An entry already gone is skipped. Each commit is visible whole; what one
    /// shows removed stays removed.
    pub fn remove_many(&mut self, nodes: &[Id]) -> Result<()> {
        self.remove_many_inner(nodes).map_err(stale)
    }

    fn remove_many_inner(&mut self, nodes: &[Id]) -> Result<()> {
        self.begin_write()?;
        if nodes.contains(&Id::ROOT) {
            return Err(Error::InvalidName("the root cannot be removed".into()));
        }
        // What each node names: an entry, or one shown version of a conflicted file.
        let mut whole: Vec<(Id, Kind)> = Vec::new();
        let mut versions: HashMap<Id, (usize, Vec<Id>)> = HashMap::new();
        for &node in nodes {
            let (located, version) = match self.locate(&self.view, node) {
                Ok(found) => found,
                Err(Error::NotFound(_)) => continue,
                Err(error) => return Err(error),
            };
            let entry = &located.entry;
            if entry.contents.len() > 1 || version > 0 {
                let picked = versions.entry(entry.id).or_insert_with(|| (entry.contents.len(), Vec::new()));
                if !picked.1.contains(&node) {
                    picked.1.push(node);
                }
            } else {
                whole.push((entry.id, entry.kind));
            }
        }
        // Every shown version of a file chosen: the entry goes whole.
        let mut partial = Vec::new();
        for (entry, (count, nodes)) in versions {
            if nodes.len() >= count {
                whole.push((entry, Kind::File));
            } else {
                partial.extend(nodes);
            }
        }
        // Entries inside a directory that goes are part of its subtree, every version of
        // them included: settling a conflicted file first would leave its other versions as
        // new entries under the deleted directory, which would show it again.
        let mut seen = HashSet::new();
        let mut doomed = Vec::new();
        for (id, kind) in whole {
            if !seen.contains(&id) {
                doomed.extend(self.subtree(id, kind, &mut seen)?);
            }
        }
        for node in partial {
            let entry = self.locate(&self.view, node).map(|(record, _)| record.entry.id);
            if entry.as_ref().is_ok_and(|entry| seen.contains(entry)) {
                continue;
            }
            // One version of a conflicted file: its versions are settled into entries of
            // their own first, so each delete is a commit of its own.
            let mut view = self.view.clone();
            match self.delete_entry(&mut view, node, &HashSet::new(), Deletion::ShownVersion) {
                Ok(()) => self.commit(view)?,
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        if doomed.is_empty() {
            return Ok(());
        }
        self.remove_doomed(doomed)
    }

    /// `root` and everything below it, each entry after what it contains (directories breadth
    /// first, then reversed); conflict copies are part of their entry. `seen` is shared by the
    /// roots of one removal.
    fn subtree(&self, root: Id, kind: Kind, seen: &mut HashSet<Id>) -> Result<Vec<Id>> {
        let mut doomed = vec![root];
        seen.insert(root);
        let mut directories: VecDeque<Id> = VecDeque::new();
        if kind == Kind::Dir {
            directories.push_back(root);
        }
        while let Some(dir) = directories.pop_front() {
            let (start, end) = entry::children_range(dir);
            for (key, value) in
                view::scan_all(&self.index(), self.view.roots.children, &self.view.batch, &start, end.as_deref())?
            {
                let (_, _, id) = entry::split_child_key(&key)?;
                let id = match view::stored(&self.index(), &self.view, id)? {
                    Some(Stored::Alias(entry)) => entry,
                    _ => id,
                };
                if !seen.insert(id) {
                    continue;
                }
                if ChildValue::decode(&value)?.kind == Kind::Dir {
                    directories.push_back(id);
                }
                doomed.push(id);
            }
        }
        doomed.reverse();
        Ok(doomed)
    }

    /// Tombstones `doomed` (in this order) in budgeted commits.
    fn remove_doomed(&mut self, doomed: Vec<Id>) -> Result<()> {
        let doomed_set: HashSet<Id> = doomed.iter().copied().collect();
        let mut view = self.view.clone();
        for id in doomed {
            self.commit_if_full(&mut view)?;
            match self.delete_entry(&mut view, id, &doomed_set, Deletion::Whole) {
                Ok(()) | Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        self.commit(view)
    }

    /// Before `holder` (a file) is removed: if hard links to it survive (not in `doomed`), the
    /// one with the smallest ID becomes the holder of its content and attributes (its layouts
    /// are staged under the heir's ID, referencing the same blocks) and the others point to
    /// the heir. `true` when that happened. Two devices removing the holder concurrently may
    /// choose different heirs: both then hold the content (a known issue, docs/DESIGN.md).
    fn bequeath(&self, view: &mut View, holder: &Record, doomed: &HashSet<Id>) -> Result<bool> {
        if holder.entry.kind != Kind::File || holder.entry.alias_of.is_some() || holder.entry.contents.is_empty() {
            return Ok(false);
        }
        let mut aliases: Vec<Id> =
            self.aliases_of(view, holder.entry.id)?.into_iter().filter(|id| !doomed.contains(id)).collect();
        aliases.sort();
        let Some(&heir_id) = aliases.first() else {
            return Ok(false);
        };
        let index = self.index();
        let mut changes = Vec::with_capacity(aliases.len());
        for alias_id in &aliases {
            let Some(old) = view::record(&index, view, *alias_id)? else { continue };
            let mut record = old.clone();
            if *alias_id == heir_id {
                record.entry.alias_of = None;
                record.entry.mode = holder.entry.mode;
                record.entry.mtime = holder.entry.mtime;
                record.entry.atime = holder.entry.atime;
                record.entry.owner = holder.entry.owner;
                let mut contents = Vec::with_capacity(holder.entry.contents.len());
                for content in &holder.entry.contents {
                    let segments = self.segments(view, holder.entry.id, content)?;
                    let moved = Content { segments, ..content.clone() };
                    view::stage_layout(&index, view, heir_id, &moved)?;
                    contents.push(moved);
                }
                record.entry.contents = contents;
            } else {
                record.entry.alias_of = Some(heir_id);
            }
            changes.push((Some(old), record));
        }
        view::apply_local(&index, view, changes)?;
        Ok(true)
    }

    /// Tombstones one entry or conflict copy in `view` (not a directory's contents): the only
    /// way an entry is deleted. `Whole` takes every
    /// version the entry has (a removal, a directory's subtree); `ShownVersion` settles a
    /// conflicted file's versions into entries of their own first and deletes the one `node`
    /// names (deleting one conflict copy, a rename replacing the file shown under a name). A
    /// file whose hard links survive (not in `doomed`) hands its content to one of them
    /// (`bequeath`): its blocks stay referenced and are not retired.
    fn delete_entry(&self, view: &mut View, node: Id, doomed: &HashSet<Id>, how: Deletion) -> Result<()> {
        let index = self.index();
        let (mut changes, target, mut record) = match how {
            Deletion::Whole => {
                let record = view::record(&index, view, node)?.ok_or_else(|| Error::NotFound(format!("{node:?}")))?;
                (Vec::new(), node, record)
            }
            Deletion::ShownVersion => self.settle_for_change(view, node)?,
        };
        let old = take_old(&mut changes, target, &record);
        // After `settle` the record holds one content, whose layout is staged; otherwise its
        // own contents, staged as they are.
        let dropping = record.entry.contents.clone();
        let inherited = self.bequeath(view, &record, doomed)?;
        self.tombstone(&mut record)?;
        for content in &dropping {
            if record.entry.contents.iter().any(|kept| kept.versions == content.versions) {
                continue;
            }
            if !inherited {
                self.note_retired(view, record.entry.id, content)?;
            }
            view::unstage_layout(&index, view, record.entry.id, content)?;
        }
        changes.push((old, record));
        view::apply_local(&index, view, changes)
    }

    /// Marks `record` deleted as of now: the tombstone saw every version it has.
    pub(super) fn tombstone(&self, record: &mut Record) -> Result<()> {
        let stamp = self.stamp()?;
        let entry = &mut record.entry;
        let earlier = entry.tombstone.take().map(|t| t.seen).unwrap_or_default();
        entry.tombstone = Some(Tombstone { stamp, seen: meta::versions_join(&earlier, &entry.seen_versions()) });
        entry.prune();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::{KdfParams, ManualClock, MemStore};

    const PW: &str = "pw";

    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(1_700_000_000_000))
    }
    fn vault() -> (Vault, Arc<MemStore>) {
        let store = Arc::new(MemStore::new(clock()));
        let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
        let (vault, _) = Vault::prepare_create(store.clone(), PW, config)
            .unwrap()
            .publish(clock(), MemoryState::new(), DeviceState::new())
            .unwrap();
        (vault, store)
    }
    fn names(vault: &Vault, dir: Id) -> Vec<String> {
        vault.list(dir).unwrap().into_iter().map(|item| item.name).collect()
    }
    fn read_all(vault: &Vault, id: Id) -> Vec<u8> {
        let mut out = Vec::new();
        vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
        out
    }
    fn head(vault: &Vault) -> u64 {
        vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
    }

    #[test]
    fn take_old_prefers_the_record_settling_made_over_the_one_given() {
        let id = Id([1; 16]);
        let place =
            |name: &str| Place { parent: Id::ROOT, name: name.into(), stamp: Stamp { hlc: 0, device: Id::ROOT } };
        let before = Record::new(Entry::new(id, Kind::File, place("before"), 1));
        let settled = Record::new(Entry::new(id, Kind::File, place("settled"), 1));
        let other = Record::new(Entry::new(Id([2; 16]), Kind::File, place("other"), 1));
        let mut changes = vec![(None, other.clone()), (Some(before.clone()), settled.clone())];
        let old = take_old(&mut changes, id, &before).unwrap();
        assert_eq!(old.entry.place.name, "before");
        assert_eq!(changes.len(), 1, "the settling change is taken out so the caller's change carries it");
        assert_eq!(changes[0].1.entry.id, other.entry.id);
        let mut untouched = vec![(None, other)];
        let old = take_old(&mut untouched, id, &settled).unwrap();
        assert_eq!(old.entry.place.name, "settled");
        assert_eq!(untouched.len(), 1);
    }

    #[test]
    fn invalid_names_are_refused_by_every_creating_call() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        let long = "n".repeat(entry::MAX_NAME + 1);
        for bad in ["", "/", "a/b", "a\0b", ".", "..", long.as_str()] {
            assert!(matches!(vault.mkdir(Id::ROOT, bad), Err(Error::InvalidName(_))), "mkdir {bad:?}");
            assert!(matches!(vault.symlink(Id::ROOT, bad, "t"), Err(Error::InvalidName(_))), "symlink {bad:?}");
            assert!(matches!(vault.mknod(Id::ROOT, bad, Kind::Fifo, 0), Err(Error::InvalidName(_))), "mknod {bad:?}");
            assert!(matches!(vault.link(file, Id::ROOT, bad), Err(Error::InvalidName(_))), "link {bad:?}");
            assert!(matches!(vault.rename(file, Id::ROOT, bad), Err(Error::InvalidName(_))), "rename {bad:?}");
            assert!(matches!(vault.replace(file, Id::ROOT, bad), Err(Error::InvalidName(_))), "replace {bad:?}");
        }
        let longest = "n".repeat(entry::MAX_NAME);
        vault.mkdir(Id::ROOT, &longest).unwrap();
        assert_eq!(names(&vault, Id::ROOT), ["f", longest.as_str()]);
    }

    #[test]
    fn names_are_stored_in_nfc_and_resolve_in_any_form() {
        let (mut vault, _) = vault();
        let decomposed = "e\u{301}";
        let dir = vault.mkdir(Id::ROOT, decomposed).unwrap();
        assert_eq!(names(&vault, Id::ROOT), ["\u{e9}"]);
        assert_eq!(vault.resolve(decomposed).unwrap(), dir);
        assert_eq!(vault.resolve("\u{e9}").unwrap(), dir);
        assert!(matches!(vault.mkdir(Id::ROOT, "\u{e9}"), Err(Error::AlreadyExists(_))));
    }

    #[test]
    fn a_taken_name_is_already_exists_whatever_kind_holds_it() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        vault.mkdir(Id::ROOT, "d").unwrap();
        vault.symlink(Id::ROOT, "s", "f").unwrap();
        for taken in ["f", "d", "s"] {
            assert!(matches!(vault.mkdir(Id::ROOT, taken), Err(Error::AlreadyExists(_))));
            assert!(matches!(vault.symlink(Id::ROOT, taken, "x"), Err(Error::AlreadyExists(_))));
            assert!(matches!(vault.mknod(Id::ROOT, taken, Kind::Socket, 0), Err(Error::AlreadyExists(_))));
            assert!(matches!(vault.link(file, Id::ROOT, taken), Err(Error::AlreadyExists(_))));
        }
        assert_eq!(names(&vault, Id::ROOT), ["d", "f", "s"]);
    }

    #[test]
    fn a_parent_that_is_not_a_directory_is_not_found() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        let link = vault.symlink(Id::ROOT, "s", "f").unwrap();
        let missing = Id([9; 16]);
        for parent in [file, link, missing] {
            assert!(matches!(vault.mkdir(parent, "x"), Err(Error::NotFound(_))));
            assert!(matches!(vault.symlink(parent, "x", "t"), Err(Error::NotFound(_))));
            assert!(matches!(vault.mknod(parent, "x", Kind::Fifo, 0), Err(Error::NotFound(_))));
            assert!(matches!(vault.link(file, parent, "x"), Err(Error::NotFound(_))));
            assert!(matches!(vault.rename(file, parent, "x"), Err(Error::NotFound(_))));
        }
    }

    #[test]
    fn mkdirs_builds_a_tree_under_directories_made_in_the_same_call() {
        let (mut vault, _) = vault();
        let ids = vault
            .mkdirs(vec![
                (DirParent::Existing(Id::ROOT), "a".into()),
                (DirParent::Made(0), "b".into()),
                (DirParent::Made(1), "c".into()),
                (DirParent::Made(0), "d".into()),
            ])
            .unwrap();
        assert_eq!(ids.len(), 4);
        assert_eq!(vault.resolve("a/b/c").unwrap(), ids[2]);
        assert_eq!(vault.resolve("a/d").unwrap(), ids[3]);
        assert_eq!(names(&vault, ids[0]), ["b", "d"]);
        assert!(vault.mkdirs(Vec::new()).unwrap().is_empty());
        assert!(matches!(
            vault.mkdirs(vec![(DirParent::Existing(Id::ROOT), "x".into()), (DirParent::Made(1), "y".into())]),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            vault.mkdirs(vec![(DirParent::Existing(Id::ROOT), "x".into()), (DirParent::Made(0), "".into())]),
            Err(Error::InvalidName(_))
        ));
        assert_eq!(names(&vault, Id::ROOT), ["a"], "a refused call makes nothing");
    }

    #[test]
    fn a_directory_cannot_move_into_itself_or_below_itself() {
        let (mut vault, _) = vault();
        let a = vault.mkdir(Id::ROOT, "a").unwrap();
        let b = vault.mkdir(a, "b").unwrap();
        let c = vault.mkdir(b, "c").unwrap();
        assert!(matches!(vault.rename(a, a, "x"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.rename(a, c, "x"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.replace(a, b, "x"), Err(Error::InvalidName(_))));
        vault.rename(c, Id::ROOT, "c").unwrap();
        vault.rename(a, c, "a").unwrap();
        assert_eq!(vault.resolve("c/a/b").unwrap(), b);
    }

    #[test]
    fn rename_keeps_the_entry_and_changes_only_its_place() {
        let (mut vault, _) = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        vault
            .set_attrs(&[Attrs { node: file, mode: Some(0o640), mtime_ns: None, atime_ns: None, owner: None }])
            .unwrap();
        vault.rename(file, dir, "g").unwrap();
        assert!(names(&vault, Id::ROOT) == ["d"]);
        let shown = vault.stat(file).unwrap();
        assert_eq!((shown.name.as_str(), shown.mode, shown.size), ("g", Some(0o640), 3));
        assert_eq!(read_all(&vault, file), b"abc");
        vault.rename(file, dir, "g").unwrap();
        assert_eq!(vault.resolve("d/g").unwrap(), file, "a rename onto its own name is allowed");
        assert!(matches!(vault.rename(Id([7; 16]), dir, "x"), Err(Error::NotFound(_))));
    }

    #[test]
    fn replace_pairs_files_with_files_and_directories_with_empty_directories() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "file", 1, &b"x"[..]).unwrap();
        let other = vault.put_file(Id::ROOT, "other", 1, &b"y"[..]).unwrap();
        let link = vault.symlink(Id::ROOT, "link", "t").unwrap();
        let empty = vault.mkdir(Id::ROOT, "empty").unwrap();
        let full = vault.mkdir(Id::ROOT, "full").unwrap();
        vault.mkdir(full, "inside").unwrap();
        let spare = vault.mkdir(Id::ROOT, "spare").unwrap();
        assert!(matches!(vault.replace(file, Id::ROOT, "empty"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.replace(empty, Id::ROOT, "file"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.replace(spare, Id::ROOT, "full"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.rename(file, Id::ROOT, "other"), Err(Error::AlreadyExists(_))));
        let before = head(&vault);
        vault.replace(file, Id::ROOT, "other").unwrap();
        assert_eq!(head(&vault), before + 1, "the delete and the move are one commit");
        assert!(matches!(vault.stat(other), Err(Error::NotFound(_))));
        assert_eq!(vault.resolve("other").unwrap(), file);
        vault.replace(link, Id::ROOT, "other").unwrap();
        assert_eq!(vault.resolve("other").unwrap(), link);
        assert!(matches!(vault.stat(file), Err(Error::NotFound(_))));
        vault.replace(spare, Id::ROOT, "empty").unwrap();
        assert_eq!(vault.resolve("empty").unwrap(), spare);
        assert!(matches!(vault.stat(empty), Err(Error::NotFound(_))));
        vault.replace(spare, Id::ROOT, "fresh").unwrap();
        assert_eq!(names(&vault, Id::ROOT), ["fresh", "full", "other"]);
    }

    #[test]
    fn remove_takes_a_directory_with_everything_below_it() {
        let (mut vault, _) = vault();
        let top = vault.mkdir(Id::ROOT, "top").unwrap();
        let sub = vault.mkdir(top, "sub").unwrap();
        let deep = vault.put_file(sub, "deep", 1, &b"x"[..]).unwrap();
        let link = vault.symlink(top, "link", "sub").unwrap();
        let kept = vault.mkdir(Id::ROOT, "kept").unwrap();
        vault.remove(top).unwrap();
        for gone in [top, sub, deep, link] {
            assert!(matches!(vault.stat(gone), Err(Error::NotFound(_))));
        }
        assert_eq!(names(&vault, Id::ROOT), ["kept"]);
        assert!(matches!(vault.remove(top), Err(Error::NotFound(_))));
        assert!(matches!(vault.remove(Id::ROOT), Err(Error::InvalidName(_))), "the root cannot be removed");
        assert!(matches!(vault.remove_many(&[kept, Id::ROOT]), Err(Error::InvalidName(_))));
        assert_eq!(names(&vault, Id::ROOT), ["kept"]);
    }

    #[test]
    fn remove_many_skips_what_is_gone_and_publishes_nothing_for_an_empty_batch() {
        let (mut vault, _) = vault();
        let a = vault.put_file(Id::ROOT, "a", 1, &b"x"[..]).unwrap();
        let b = vault.put_file(Id::ROOT, "b", 1, &b"x"[..]).unwrap();
        let before = head(&vault);
        vault.remove_many(&[]).unwrap();
        vault.remove_many(&[Id([5; 16])]).unwrap();
        assert_eq!(head(&vault), before, "nothing to delete, nothing published");
        vault.remove_many(&[a, Id([5; 16]), b, a]).unwrap();
        assert_eq!(head(&vault), before + 1, "one commit for both");
        assert!(names(&vault, Id::ROOT).is_empty());
    }

    #[test]
    fn attributes_round_trip_and_an_out_of_range_mode_writes_nothing() {
        let (mut vault, store) = vault();
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let before = store.snapshot();
        let too_large =
            Attrs { node: file, mode: Some(entry::MAX_MODE + 1), mtime_ns: None, atime_ns: None, owner: None };
        assert!(matches!(vault.set_attrs(&[too_large]), Err(Error::InvalidRange(_))));
        assert_eq!(store.snapshot(), before);
        vault
            .set_attrs(&[
                Attrs {
                    node: file,
                    mode: Some(0o600),
                    mtime_ns: Some(5_000),
                    atime_ns: Some(7_000),
                    owner: Some((1, 2)),
                },
                Attrs { node: dir, mode: Some(entry::MAX_MODE), mtime_ns: None, atime_ns: None, owner: None },
            ])
            .unwrap();
        let shown = vault.stat(file).unwrap();
        assert_eq!(
            (shown.mode, shown.mtime_ns, shown.atime_ns, shown.owner),
            (Some(0o600), 5_000, 7_000, Some((1, 2)))
        );
        assert_eq!(vault.stat(dir).unwrap().mode, Some(entry::MAX_MODE));
        vault
            .set_attrs(&[Attrs { node: file, mode: None, mtime_ns: Some(9_000), atime_ns: None, owner: None }])
            .unwrap();
        let shown = vault.stat(file).unwrap();
        assert_eq!((shown.mode, shown.mtime_ns, shown.atime_ns), (Some(0o600), 9_000, 7_000), "`None` leaves a field");
        assert!(matches!(
            vault.set_attrs(&[Attrs { node: Id([3; 16]), mode: Some(1), mtime_ns: None, atime_ns: None, owner: None }]),
            Err(Error::NotFound(_))
        ));
        let before = head(&vault);
        vault.set_attrs(&[]).unwrap();
        assert_eq!(head(&vault), before + 1, "an empty batch is still one (empty) commit");
    }

    #[test]
    fn symlink_targets_are_kept_as_given_within_their_limits() {
        let (mut vault, _) = vault();
        let longest = "t".repeat(entry::MAX_LINK);
        for bad in ["", "a\0b", &format!("{longest}t")] {
            assert!(matches!(vault.symlink(Id::ROOT, "s", bad), Err(Error::InvalidName(_))));
        }
        assert!(names(&vault, Id::ROOT).is_empty());
        let relative = vault.symlink(Id::ROOT, "rel", "../up/e\u{301}").unwrap();
        let absolute = vault.symlink(Id::ROOT, "abs", "/").unwrap();
        let long = vault.symlink(Id::ROOT, "long", &longest).unwrap();
        assert_eq!(vault.read_link(relative).unwrap(), "../up/e\u{301}", "not normalized");
        assert_eq!(vault.read_link(absolute).unwrap(), "/");
        assert_eq!(vault.read_link(long).unwrap(), longest);
        let shown = vault.stat(relative).unwrap();
        assert_eq!((shown.kind, shown.size), (Kind::Symlink, "../up/e\u{301}".len() as u64));
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        assert!(matches!(vault.read_link(file), Err(Error::InvalidName(_))));
        assert!(matches!(vault.read_link(Id([4; 16])), Err(Error::NotFound(_))));
        assert!(matches!(vault.open_file(relative), Err(Error::NotFound(_))));
    }

    #[test]
    fn mknod_makes_special_files_and_keeps_a_device_number_only_for_devices() {
        let (mut vault, _) = vault();
        for not_special in [Kind::File, Kind::Dir, Kind::Symlink] {
            assert!(matches!(vault.mknod(Id::ROOT, "x", not_special, 0), Err(Error::InvalidName(_))));
        }
        let fifo = vault.mknod(Id::ROOT, "fifo", Kind::Fifo, 77).unwrap();
        let socket = vault.mknod(Id::ROOT, "sock", Kind::Socket, 77).unwrap();
        let block = vault.mknod(Id::ROOT, "blk", Kind::Block, 0x0801).unwrap();
        let char = vault.mknod(Id::ROOT, "chr", Kind::Char, 0x0103).unwrap();
        let shown = |id| {
            let item = vault.stat(id).unwrap();
            (item.kind, item.rdev, item.size, item.nlink)
        };
        assert_eq!(shown(fifo), (Kind::Fifo, 0, 0, 1));
        assert_eq!(shown(socket), (Kind::Socket, 0, 0, 1));
        assert_eq!(shown(block), (Kind::Block, 0x0801, 0, 1));
        assert_eq!(shown(char), (Kind::Char, 0x0103, 0, 1));
        assert!(matches!(vault.open_file(fifo), Err(Error::NotFound(_))));
        assert!(matches!(vault.link(fifo, Id::ROOT, "l"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.mkdir(fifo, "under"), Err(Error::NotFound(_))));
    }

    #[test]
    fn a_hard_link_shares_content_and_attributes_with_its_holder() {
        let (mut vault, _) = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        assert!(matches!(vault.link(dir, Id::ROOT, "l"), Err(Error::InvalidName(_))));
        let link = vault.link(file, dir, "l").unwrap();
        let again = vault.link(link, Id::ROOT, "m").unwrap();
        assert_ne!(link, file);
        assert_eq!(read_all(&vault, link), b"abc");
        assert_eq!(read_all(&vault, again), b"abc");
        assert_eq!(vault.stat(file).unwrap().nlink, 3);
        assert_eq!(vault.stat(again).unwrap().alias_of, Some(file), "linking a link links its holder");
        vault
            .set_attrs(&[Attrs { node: link, mode: Some(0o444), mtime_ns: None, atime_ns: None, owner: None }])
            .unwrap();
        assert_eq!(vault.stat(file).unwrap().mode, Some(0o444), "attributes of a link are its holder's");
        assert_eq!(vault.stat(again).unwrap().mode, Some(0o444));
        vault.remove(again).unwrap();
        assert_eq!(vault.stat(file).unwrap().nlink, 2);
        assert_eq!(read_all(&vault, file), b"abc", "removing a link leaves the holder");
    }

    #[test]
    fn removing_a_holder_hands_its_content_to_the_smallest_surviving_link() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let first = vault.link(file, Id::ROOT, "first").unwrap();
        let second = vault.link(file, Id::ROOT, "second").unwrap();
        let heir = first.min(second);
        let other = first.max(second);
        vault.remove(file).unwrap();
        assert!(matches!(vault.stat(file), Err(Error::NotFound(_))));
        assert_eq!(read_all(&vault, heir), b"abc");
        assert_eq!(read_all(&vault, other), b"abc");
        assert_eq!(vault.stat(heir).unwrap().alias_of, None, "the heir holds the content now");
        assert_eq!(vault.stat(other).unwrap().alias_of, Some(heir));
        assert_eq!(vault.stat(heir).unwrap().nlink, 2);
        assert_eq!(vault.holder(&vault.view, other).unwrap(), heir);
        assert_eq!(vault.holder(&vault.view, heir).unwrap(), heir);
    }

    #[test]
    fn a_link_whose_holder_went_with_its_directory_reads_as_an_empty_file() {
        let (mut vault, _) = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let file = vault.put_file(dir, "f", 3, &b"abc"[..]).unwrap();
        let link = vault.link(file, Id::ROOT, "l").unwrap();
        vault.remove_many(&[dir, link]).unwrap();
        assert!(names(&vault, Id::ROOT).is_empty(), "a link in the batch is not an heir");
        let file = vault.put_file(Id::ROOT, "g", 3, &b"abc"[..]).unwrap();
        let link = vault.link(file, Id::ROOT, "l").unwrap();
        let mut view = vault.view.clone();
        let record = view::record(&vault.index(), &view, file).unwrap().unwrap();
        let mut gone = record.clone();
        vault.tombstone(&mut gone).unwrap();
        view::apply_local(&vault.index(), &mut view, vec![(Some(record), gone)]).unwrap();
        vault.commit(view).unwrap();
        assert_eq!(vault.holder(&vault.view, link).unwrap(), link, "a link whose holder is gone stands alone");
        let shown = vault.stat(link).unwrap();
        assert_eq!((shown.size, shown.kind), (0, Kind::File));
    }

    #[test]
    fn a_tombstone_covers_every_version_the_entry_had() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        let mut record = view::record(&vault.index(), &vault.view, file).unwrap().unwrap();
        let seen = record.entry.seen_versions();
        assert!(!seen.is_empty());
        vault.tombstone(&mut record).unwrap();
        let tombstone = record.entry.tombstone.clone().unwrap();
        assert_eq!(tombstone.seen, seen);
        assert!(record.entry.is_deleted());
        let stamp = tombstone.stamp;
        vault.tombstone(&mut record).unwrap();
        let again = record.entry.tombstone.clone().unwrap();
        assert_eq!(again.seen, seen, "a second tombstone keeps what the first saw");
        assert!(again.stamp > stamp);
    }
}
