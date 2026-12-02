use super::*;

impl Vault {
    /// A shown entry by ID, or a conflict copy: the record and which content version it is.
    pub(super) fn locate(&self, view: &View, node: Id) -> Result<(Record, usize)> {
        let index = self.index();
        let found = match view::stored(&index, view, node)? {
            Some(Stored::Record(record)) => Some((record, 0)),
            Some(Stored::Alias(entry)) => view::record(&index, view, entry)?.and_then(|record| {
                let version = record.entry.contents.iter().position(|c| meta::version_node(entry, c) == node)?;
                Some((record, version))
            }),
            None => None,
        };
        found.filter(|(record, _)| record.shown.is_some()).ok_or_else(|| Error::NotFound(node.encode()))
    }

    pub(super) fn require_dir(&self, view: &View, id: Id) -> Result<()> {
        if id == Id::ROOT {
            return Ok(());
        }
        match self.locate(view, id)? {
            (record, 0) if record.entry.kind == Kind::Dir => Ok(()),
            _ => Err(Error::NotFound(format!("{} is not a directory", id.encode()))),
        }
    }

    /// Everything listed under `parent` named `name` (entries and conflict copies), with the
    /// listing values: one, unless writers raced.
    pub(super) fn named(&self, view: &View, parent: Id, name: &str) -> Result<Vec<(Id, ChildValue)>> {
        let (start, end) = entry::name_range(parent, name);
        view::scan_all(&self.index(), view.roots.children, &view.batch, &start, Some(&end))?
            .into_iter()
            .map(|(key, value)| Ok((entry::split_child_key(&key)?.2, ChildValue::decode(&value)?)))
            .collect()
    }

    /// The one of same-named items that keeps the name: a finished file or directory before an
    /// upload in progress, then the newest place, then the smallest ID.
    pub(super) fn winner(group: &[(Id, ChildValue)]) -> Option<Id> {
        group
            .iter()
            .max_by_key(|(id, value)| (!value.incomplete, value.stamp, std::cmp::Reverse(*id)))
            .map(|(id, _)| *id)
    }

    /// How a same-named group is listed: the winner keeps the name, the others are tagged with
    /// the device that placed them, or with their own ID where two share that device. A
    /// function of the group alone, so every device and every page shows the same names.
    pub(super) fn display_names(name: &str, group: &[(Id, ChildValue)]) -> Vec<(Id, String)> {
        let winner = Self::winner(group);
        group
            .iter()
            .map(|(id, value)| {
                let device = value.stamp.device;
                let shared =
                    group.iter().any(|(other, v)| other != id && Some(*other) != winner && v.stamp.device == device);
                let shown = if Some(*id) == winner {
                    name.to_owned()
                } else if shared {
                    entry::copy_name(name, *id)
                } else {
                    entry::copy_name(name, device)
                };
                (*id, shown)
            })
            .collect()
    }

    /// The name `id` is listed under in `parent`, where its key name is `name`.
    fn display_name(&self, view: &View, parent: Id, name: &str, id: Id) -> Result<String> {
        let group = self.named(view, parent, name)?;
        Ok(Self::display_names(name, &group)
            .into_iter()
            .find(|(other, _)| *other == id)
            .map_or_else(|| name.to_owned(), |(_, shown)| shown))
    }

    /// A listing from a child value; a hard link's size, times, mode and owner are its
    /// holder's (looked up here), `nlink` counts the links to the holder.
    fn listing(
        &self,
        view: &View,
        id: Id,
        name: String,
        value: ChildValue,
        links: &HashMap<Id, u32>,
    ) -> Result<Listing> {
        let mut value = value;
        let mut holder = id;
        if let Some(target) = value.alias_of {
            holder = target;
            match view::record(&self.index(), view, target)? {
                Some(record) if !record.entry.is_deleted() && record.entry.kind == Kind::File => {
                    let shown = ChildValue::of(&record);
                    value =
                        ChildValue { kind: Kind::File, incomplete: shown.incomplete, alias_of: Some(target), ..shown };
                }
                // The holder is gone (deleted elsewhere, or its removal did not finish): an
                // empty file until this device writes it.
                _ => value = ChildValue { size: 0, ..value },
            }
        }
        let nlink = match value.kind {
            Kind::Dir => 2,
            Kind::File => 1 + links.get(&holder).copied().unwrap_or(0),
            _ => 1,
        };
        Ok(Listing {
            id,
            name,
            kind: value.kind,
            size: value.size,
            mtime_ms: value.mtime_ns / 1_000_000,
            created_ms: (value.created_ns != 0).then_some(value.created_ns / 1_000_000),
            incomplete: value.incomplete,
            mode: value.mode,
            mtime_ns: value.mtime_ns,
            atime_ns: value.atime_ns.unwrap_or(value.mtime_ns),
            ctime_ns: value.stamp.physical_ms().saturating_mul(1_000_000).max(value.mtime_ns.min(value.created_ns)),
            created_ns: (value.created_ns != 0).then_some(value.created_ns),
            owner: value.owner,
            rdev: value.rdev,
            alias_of: value.alias_of,
            nlink,
        })
    }

    /// How many hard links point at each holder: one scan of the alias index for a whole page
    /// (links are rare; a scan per listed item would make listing a big directory slow).
    fn link_counts(&self, view: &View) -> Result<HashMap<Id, u32>> {
        let (start, end) = entry::children_range(view::ALIASES);
        let mut counts = HashMap::new();
        for (key, _) in view::scan_all(&self.index(), view.roots.children, &view.batch, &start, end.as_deref())? {
            let (_, holder, _) = entry::split_child_key(&key)?;
            if let Some(holder) = Id::decode(&holder) {
                *counts.entry(holder).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }

    /// The hard links pointing at `holder`, by ID.
    pub(super) fn aliases_of(&self, view: &View, holder: Id) -> Result<Vec<Id>> {
        let (start, end) = entry::name_range(view::ALIASES, &holder.encode());
        view::scan_all(&self.index(), view.roots.children, &view.batch, &start, Some(&end))?
            .into_iter()
            .map(|(key, _)| Ok(entry::split_child_key(&key)?.2))
            .collect()
    }

    /// Every entry listed under the root, directly or below, with its place: what listing every
    /// directory from the root gives, in one walk of the children index whose leaves are
    /// decoded on the workers that read them, instead of one listing per directory (for an
    /// integrator that needs the places of a whole tree at once, as a mount does). Parents
    /// first.
    pub fn places(&self) -> Result<Vec<EntryPlace>> {
        // Through the view's batch: a merge not published yet keeps drafts there.
        let (_, leaves) = self.index().walk_map_in(self.view.roots.children, &self.view.batch, |records| {
            let mut rows = Vec::with_capacity(records.len());
            for (key, value) in records {
                let (parent, name, id) = entry::split_child_key(&key)?;
                // The hard-link register shares the index under a parent no entry has.
                if parent == view::ALIASES {
                    continue;
                }
                rows.push((parent, name, id, ChildValue::decode(&value)?));
            }
            Ok(rows)
        })?;
        // Children by parent, in key order (by name, then ID).
        let mut children: HashMap<Id, Vec<(String, Id, ChildValue)>> = HashMap::new();
        for (parent, name, id, value) in leaves.into_iter().flatten() {
            children.entry(parent).or_default().push((name, id, value));
        }
        let mut out = Vec::new();
        let mut queue = std::collections::VecDeque::from([(Id::ROOT, String::new())]);
        while let Some((parent, path)) = queue.pop_front() {
            let Some(rows) = children.remove(&parent) else { continue };
            let mut start = 0;
            while start < rows.len() {
                let mut end = start + 1;
                while end < rows.len() && rows[end].0 == rows[start].0 {
                    end += 1;
                }
                let name = &rows[start].0;
                let group: Vec<(Id, ChildValue)> = rows[start..end].iter().map(|(_, id, v)| (*id, *v)).collect();
                let shown =
                    if group.len() > 1 { Self::display_names(name, &group) } else { vec![(group[0].0, name.clone())] };
                for (id, shown) in shown {
                    let value = group.iter().find(|(other, _)| *other == id).map(|(_, v)| *v).expect("in its group");
                    let child = if path.is_empty() { shown.clone() } else { format!("{path}/{shown}") };
                    // A hard link lists as a file ([`Vault::listing`]).
                    let kind = if value.alias_of.is_some() { Kind::File } else { value.kind };
                    if kind == Kind::Dir {
                        queue.push_back((id, child.clone()));
                    }
                    out.push(EntryPlace { id, parent, name: shown, path: child, kind });
                }
                start = end;
            }
        }
        Ok(out)
    }

    /// One page of `dir`'s children, sorted by name, at most `limit` (1–1,000). Of same-named
    /// items (writers raced), the newest keeps the name and the others are tagged with the
    /// device that named them, as conflict copies are.
    pub fn list_page(&self, dir: Id, cursor: Option<&ListCursor>, limit: usize) -> Result<ListPage> {
        self.list_page_inner(dir, cursor, limit).map_err(stale)
    }

    fn list_page_inner(&self, dir: Id, cursor: Option<&ListCursor>, limit: usize) -> Result<ListPage> {
        if cursor.is_some_and(|cursor| cursor.dir != dir) {
            return Err(Error::StaleVersion);
        }
        self.require_dir(&self.view, dir)?;
        let (start, end) = entry::children_range(dir);
        let page = self.index().scan_staged(
            self.view.roots.children,
            &start,
            end.as_deref(),
            cursor.map(|c| &c.cursor),
            limit,
            &self.view.batch,
        )?;
        let mut rows = Vec::with_capacity(page.records.len());
        for (key, value) in &page.records {
            let (_, name, id) = entry::split_child_key(key)?;
            rows.push((id, name, ChildValue::decode(value)?));
        }
        let links = self.link_counts(&self.view)?;
        let mut items = Vec::with_capacity(rows.len());
        for (i, (id, name, value)) in rows.iter().enumerate() {
            // A group can continue past either end of the page: those are looked up whole.
            let grouped = rows.get(i.wrapping_sub(1)).is_some_and(|r| r.1 == *name)
                || rows.get(i + 1).is_some_and(|r| r.1 == *name)
                || i == 0
                || i + 1 == rows.len();
            let shown = if grouped { self.display_name(&self.view, dir, name, *id)? } else { name.clone() };
            items.push(self.listing(&self.view, *id, shown, *value, &links)?);
        }
        Ok(ListPage { items, next: page.next.map(|cursor| ListCursor { dir, cursor }) })
    }

    /// Every child of `dir`, sorted by name.
    pub fn list(&self, dir: Id) -> Result<Vec<Listing>> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.list_page(dir, cursor.as_ref(), 1000)?;
            out.extend(page.items);
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(out),
            }
        }
    }

    /// One entry as [`Vault::list`] of its directory shows it (the root: an empty name, a
    /// directory, times 0). An ID that no shown entry or conflict copy has (never existed, or
    /// deleted) is [`Error::NotFound`]. Reads only the pages that hold the entry.
    pub fn stat(&self, node: Id) -> Result<Listing> {
        self.stat_inner(node).map_err(stale)
    }

    fn stat_inner(&self, node: Id) -> Result<Listing> {
        if node == Id::ROOT {
            return Ok(Listing {
                id: node,
                name: String::new(),
                kind: Kind::Dir,
                size: 0,
                mtime_ms: 0,
                created_ms: None,
                incomplete: false,
                mode: None,
                mtime_ns: 0,
                atime_ns: 0,
                ctime_ns: 0,
                created_ns: None,
                owner: None,
                rdev: 0,
                alias_of: None,
                nlink: 2,
            });
        }
        let (record, version) = self.locate(&self.view, node)?;
        let entry = &record.entry;
        let links = match (version, entry.kind) {
            (0, Kind::File) => {
                let holder = entry.alias_of.unwrap_or(node);
                HashMap::from([(holder, self.aliases_of(&self.view, holder)?.len() as u32)])
            }
            _ => HashMap::new(),
        };
        Ok(match version {
            0 => {
                let parent = record.shown.unwrap_or(Id::ROOT);
                self.listing(
                    &self.view,
                    node,
                    self.display_name(&self.view, parent, &entry.place.name, node)?,
                    ChildValue::of(&record),
                    &links,
                )?
            }
            v => {
                let content = &entry.contents[v];
                self.listing(
                    &self.view,
                    node,
                    entry::copy_name(&entry.place.name, content.stamp.device),
                    ChildValue::copy(entry, content),
                    &links,
                )?
            }
        })
    }

    /// `/a/b` or `a/b` → node ID; `/` and `` → the root. Each part is a name as listed: a name
    /// several items share resolves to the one that keeps it (the newest), and the others by
    /// the tagged names they are listed under.
    pub fn resolve(&self, path: &str) -> Result<Id> {
        self.resolve_inner(path).map_err(stale)
    }

    fn resolve_inner(&self, path: &str) -> Result<Id> {
        let mut current = Id::ROOT;
        for part in path.split('/').filter(|part| !part.is_empty()) {
            let name = entry::validate_name(part)?;
            let group = self.named(&self.view, current, &name)?;
            current = match Self::winner(&group) {
                Some(id) => id,
                // Not a key name: a tagged duplicate ("name (conflict …)"), found by the names
                // the listing shows. Any other missing name is simply missing: listing the
                // whole directory for every missing name would make copying thousands of files
                // quadratic.
                None if name.contains(" (conflict ") => self
                    .list(current)?
                    .into_iter()
                    .find(|item| item.name == name)
                    .map(|item| item.id)
                    .ok_or_else(|| Error::NotFound(path.into()))?,
                None => return Err(Error::NotFound(path.into())),
            };
        }
        Ok(current)
    }

    /// The segments of one content version of `entry`, from the layout index.
    pub(super) fn segments(&self, view: &View, entry: Id, content: &Content) -> Result<Vec<Segment>> {
        let version = meta::version_node(entry, content);
        let prefix = entry::layout_prefix(entry, version);
        let end = entry::successor(&prefix);
        let records = view::scan_all(&self.index(), view.roots.layout, &view.batch, &prefix, end.as_deref())?;
        let mut segments = Vec::new();
        for (chunk, (key, value)) in records.into_iter().enumerate() {
            if key != entry::layout_key(entry, version, chunk as u32) {
                return Err(Error::Corrupt("content layout".into()));
            }
            segments.extend(entry::decode_segments(&value)?);
        }
        if block::total_len(&segments) != content.size {
            return Err(Error::Corrupt("content layout".into()));
        }
        Ok(segments)
    }

    /// Opens a file's current content, or a conflict copy's.
    pub fn open_file(&self, node: Id) -> Result<FileReader> {
        self.open_file_inner(node).map_err(stale)
    }

    fn open_file_inner(&self, node: Id) -> Result<FileReader> {
        let (record, content) = self.file_content(&self.view, node)?;
        let segments = self.segments(&self.view, record.entry.id, &content)?;
        FileReader::open(self.store.clone(), &self.keys, &segments, content.size)
    }

    /// Opens an immutable read-only file with authenticated metadata, a download plan and the
    /// version's preview.
    pub fn open_read_only_file(&self, node: Id) -> Result<crate::reader::ReadOnlyFile> {
        let listing = self.stat(node)?;
        let preview = self.preview(node)?;
        Ok(crate::reader::ReadOnlyFile::new(
            self.open_file(node)?,
            self.vault_id(),
            node,
            listing.mtime_ms,
            listing.created_ms,
            preview,
        ))
    }

    /// A file's content version (current or a conflict copy's) and its record, as
    /// [`Vault::open_file`] finds it.
    pub(super) fn file_content(&self, view: &View, node: Id) -> Result<(Record, Content)> {
        let node = self.holder(view, node)?;
        let (record, version) = self.locate(view, node)?;
        if record.is_incomplete() {
            return Err(Error::UploadIncomplete);
        }
        let Some(content) = record.entry.contents.get(version).filter(|_| record.entry.kind == Kind::File) else {
            return Err(Error::NotFound(format!("{} is not a file", node.encode())));
        };
        let content = content.clone();
        Ok((record, content))
    }

    /// The bytes of a thumbnail, authenticated.
    pub(super) fn read_thumbnail(&self, thumbnail: &crate::Thumbnail) -> Result<Vec<u8>> {
        let size = u64::from(thumbnail.size);
        let bytes = FileReader::open(self.store.clone(), &self.keys, &thumbnail.segments, size)?.read_at(0, size)?;
        if bytes.len() as u64 != size {
            return Err(Error::ContentMismatch);
        }
        Ok(bytes)
    }

    /// A file's thumbnail (current version or a conflict copy's) with its bytes, authenticated;
    /// `None` when the version has none ([`Vault::set_thumbnails`]). Reads no bytes when it has
    /// none, so asking for every file of a folder costs only metadata for those without.
    pub fn thumbnail(&self, node: Id) -> Result<Option<(crate::Thumbnail, Vec<u8>)>> {
        let (_, content) = self.file_content(&self.view, node).map_err(stale)?;
        match content.thumbnail {
            None => Ok(None),
            Some(thumbnail) => {
                let bytes = self.read_thumbnail(&thumbnail).map_err(stale)?;
                Ok(Some((thumbnail, bytes)))
            }
        }
    }

    /// The preview of a file's content: key byte ranges, duration,
    /// pixel size. `None` when the upload found nothing to tell, or the version was written
    /// by an edit; [`Vault::refresh_preview`] works it out for such a version.
    pub fn preview(&self, node: Id) -> Result<Option<crate::Preview>> {
        Ok(self.file_content(&self.view, node).map_err(stale)?.1.preview)
    }

    /// True if `dir` is `ancestor` or below it, in the shown tree.
    pub(super) fn is_within(&self, view: &View, dir: Id, ancestor: Id) -> Result<bool> {
        let mut current = dir;
        let mut seen = HashSet::new();
        loop {
            if current == ancestor {
                return Ok(true);
            }
            if current == Id::ROOT {
                return Ok(false);
            }
            if !seen.insert(current) {
                return Err(Error::Corrupt("directory cycle".into()));
            }
            current = self.locate(view, current)?.0.shown.unwrap_or(Id::ROOT);
        }
    }

    pub(super) fn path_of(&self, view: &View, dir: Id) -> Result<String> {
        let mut parts = Vec::new();
        let mut current = dir;
        let mut seen = HashSet::new();
        while current != Id::ROOT {
            if !seen.insert(current) {
                return Err(Error::Corrupt("directory cycle".into()));
            }
            let (record, _) = self.locate(view, current)?;
            parts.push(record.entry.place.name);
            current = record.shown.unwrap_or(Id::ROOT);
        }
        parts.reverse();
        Ok(format!("/{}", parts.join("/")))
    }

    /// Calls `f` with every entry record of the current view (full or compact), in key order,
    /// decoding leaf by leaf. A record stored in several parts may cross a leaf boundary, so
    /// the last one of a leaf waits for the next.
    pub(super) fn for_each_record(
        &self,
        index: &crate::index::Index<'_>,
        mut f: impl FnMut(Record) -> Result<()>,
    ) -> Result<()> {
        let mut pending: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut drain = |raw: &mut Vec<(Vec<u8>, Vec<u8>)>, all: bool| -> Result<()> {
            let mut start = 0;
            while start < raw.len() {
                let id = entry::entry_of(&raw[start].0)?;
                let mut end = start + 1;
                while end < raw.len() && entry::entry_of(&raw[end].0)? == id {
                    end += 1;
                }
                if end == raw.len() && !all {
                    break;
                }
                if let Some(Stored::Record(record)) = entry::decode_parts(id, &raw[start..end])? {
                    f(record)?;
                }
                start = end;
            }
            raw.drain(..start);
            Ok(())
        };
        index.walk_in(self.view.roots.entries, &self.view.batch, |records| {
            pending.extend(records);
            drain(&mut pending, false)
        })?;
        drain(&mut pending, true)
    }

    /// What the writers did lately: every writer identity with its latest change still in the
    /// vault, and the `limit` most recent changes, one per entry, newest first. Read off the
    /// stamps entries carry (`activity.rs`); nothing is logged for it. Walks the entries and
    /// children indexes, so it costs about what listing every folder costs. For the user to
    /// judge whether the other devices are done before reclaiming space
    /// ([`Vault::maintain_with_consent`]); take [`Vault::reclaim_consent`] at the same time.
    pub fn activity(&self, limit: usize) -> Result<ActivityReport> {
        self.activity_inner(limit).map_err(stale)
    }

    fn activity_inner(&self, limit: usize) -> Result<ActivityReport> {
        // Where shown entries are listed (conflict-tagged names included), and folder paths.
        let mut shown: HashMap<Id, (String, Id)> = HashMap::new();
        let mut folders: HashMap<Id, String> = HashMap::from([(Id::ROOT, String::new())]);
        for place in self.places()? {
            if place.kind == Kind::Dir {
                folders.insert(place.id, place.path.clone());
            }
            shown.insert(place.id, (place.name, place.parent));
        }
        let mut newest: HashMap<Id, u64> = HashMap::new();
        let mut latest_counts: HashMap<Id, u64> = HashMap::new();
        // With the full clock value, for the order within one millisecond.
        let mut recent: Vec<(u64, Activity)> = Vec::new();
        let keep = limit.max(1);
        let order = |a: &(u64, Activity), b: &(u64, Activity)| (b.0, b.1.entry).cmp(&(a.0, a.1.entry));
        self.for_each_record(&self.index(), |record| {
            for stamp in activity::stamps(&record) {
                let hlc = newest.entry(stamp.device).or_insert(0);
                *hlc = (*hlc).max(stamp.hlc);
            }
            let Some((change, stamp, attributed)) = activity::latest(&record) else {
                return Ok(());
            };
            if attributed {
                *latest_counts.entry(stamp.device).or_insert(0) += 1;
            }
            if limit == 0 {
                return Ok(());
            }
            let entry = &record.entry;
            let (name, folder) = match shown.get(&entry.id) {
                Some((name, parent)) => (Some(name.clone()), folders.get(parent).cloned()),
                None if record.is_compact() => (None, None),
                None => (Some(entry.place.name.clone()), folders.get(&entry.place.parent).cloned()),
            };
            recent.push((
                stamp.hlc,
                Activity {
                    entry: entry.id,
                    kind: entry.kind,
                    change,
                    time_ms: stamp.physical_ms(),
                    writer: attributed.then_some(stamp.device),
                    name,
                    folder,
                },
            ));
            // Bounded memory on a large vault: keep the newest `keep` as it goes.
            if recent.len() >= keep * 2 {
                recent.select_nth_unstable_by(keep - 1, order);
                recent.truncate(keep);
            }
            Ok(())
        })?;
        recent.sort_unstable_by(order);
        recent.truncate(limit);
        let recent = recent.into_iter().map(|(_, activity)| activity).collect();
        let writers = self
            .members()
            .into_iter()
            .map(|member| WriterActivity {
                last_change_ms: newest.get(&member.writer).map(|hlc| hlc >> 16),
                latest_changes: latest_counts.get(&member.writer).copied().unwrap_or(0),
                writer: member.writer,
                label: member.label,
                this_device: member.this_device,
                retired: member.retired,
                seq: member.seq,
            })
            .collect();
        Ok(ActivityReport { writers, recent, complete: self.is_complete() })
    }

    /// The version of a file's content (an entry's current version, or a conflict copy's): pass
    /// it back to [`Vault::edit`] to edit what was read.
    pub fn content_version(&self, node: Id) -> Result<Versions> {
        self.content_version_inner(node).map_err(stale)
    }

    fn content_version_inner(&self, node: Id) -> Result<Versions> {
        let node = self.holder(&self.view, node)?;
        let (record, version) = self.locate(&self.view, node)?;
        if record.is_incomplete() {
            return Err(Error::UploadIncomplete);
        }
        match record.entry.contents.get(version) {
            Some(content) if record.entry.kind == Kind::File => Ok(content.versions.clone()),
            _ => Err(Error::NotFound(format!("{} is not a file", node.encode()))),
        }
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
    fn vault() -> Vault {
        let store = Arc::new(MemStore::new(clock()));
        let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
        Vault::prepare_create(store, PW, config)
            .unwrap()
            .publish(clock(), MemoryState::new(), DeviceState::new())
            .unwrap()
            .0
    }
    fn child(hlc: u64, device: u8, incomplete: bool) -> ChildValue {
        ChildValue {
            kind: Kind::File,
            size: 1,
            mtime_ns: 1,
            created_ns: 1,
            stamp: Stamp { hlc, device: Id([device; 16]) },
            incomplete,
            mode: None,
            atime_ns: None,
            owner: None,
            rdev: 0,
            alias_of: None,
        }
    }
    fn read_all(vault: &Vault, id: Id) -> Vec<u8> {
        let mut out = Vec::new();
        vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn the_winner_is_complete_then_newest_then_smallest_id() {
        assert_eq!(Vault::winner(&[]), None);
        let finished = (Id([9; 16]), child(1, 1, false));
        let uploading = (Id([1; 16]), child(9, 1, true));
        assert_eq!(Vault::winner(&[uploading, finished]), Some(Id([9; 16])), "a finished file before an upload");
        let older = (Id([1; 16]), child(5, 1, false));
        let newer = (Id([2; 16]), child(6, 2, false));
        assert_eq!(Vault::winner(&[older, newer]), Some(Id([2; 16])));
        let by_device = (Id([3; 16]), child(6, 1, false));
        let later_device = (Id([4; 16]), child(6, 2, false));
        assert_eq!(Vault::winner(&[later_device, by_device]), Some(Id([4; 16])), "a stamp orders by device too");
        let tie_low = (Id([3; 16]), child(6, 1, false));
        let tie_high = (Id([4; 16]), child(6, 1, false));
        assert_eq!(Vault::winner(&[tie_high, tie_low]), Some(Id([3; 16])));
    }

    #[test]
    fn display_names_tag_losers_and_a_lone_item_keeps_its_name() {
        let only = [(Id([1; 16]), child(1, 1, false))];
        assert_eq!(Vault::display_names("a", &only), vec![(Id([1; 16]), "a".to_string())]);
        let group = [(Id([1; 16]), child(1, 7, false)), (Id([2; 16]), child(2, 8, false))];
        let names = Vault::display_names("a.txt", &group);
        assert_eq!(names[1].1, "a.txt");
        assert_eq!(names[0].1, entry::copy_name("a.txt", Id([7; 16])));
    }

    #[test]
    fn places_walk_the_tree_parents_first_with_full_paths() {
        let mut vault = vault();
        assert!(vault.places().unwrap().is_empty());
        let docs = vault.mkdir(Id::ROOT, "docs").unwrap();
        let nested = vault.mkdir(docs, "nested").unwrap();
        let file = vault.put_file(nested, "f.txt", 1, &b"x"[..]).unwrap();
        let link = vault.link(file, Id::ROOT, "alias").unwrap();
        let symlink = vault.symlink(docs, "to-f", "nested/f.txt").unwrap();
        let places = vault.places().unwrap();
        let paths: Vec<(&str, Kind)> = places.iter().map(|place| (place.path.as_str(), place.kind)).collect();
        assert_eq!(
            paths,
            [
                ("alias", Kind::File),
                ("docs", Kind::Dir),
                ("docs/nested", Kind::Dir),
                ("docs/to-f", Kind::Symlink),
                ("docs/nested/f.txt", Kind::File),
            ]
        );
        let by_id = |id: Id| places.iter().find(|place| place.id == id).unwrap();
        assert_eq!((by_id(link).parent, by_id(link).name.as_str()), (Id::ROOT, "alias"));
        assert_eq!((by_id(file).parent, by_id(file).name.as_str()), (nested, "f.txt"));
        assert_eq!(by_id(symlink).parent, docs);
        for place in &places {
            assert_eq!(vault.resolve(&place.path).unwrap(), place.id);
        }
    }

    #[test]
    fn list_pages_are_bounded_continue_with_their_cursor_and_cover_everything_once() {
        let mut vault = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let mut dirs = Vec::new();
        for i in 0..7 {
            dirs.push((DirParent::Existing(dir), format!("n{i}")));
        }
        vault.mkdirs(dirs).unwrap();
        let first = vault.list_page(dir, None, 3).unwrap();
        assert_eq!(first.items.len(), 3);
        let mut seen: Vec<String> = first.items.iter().map(|item| item.name.clone()).collect();
        let mut next = first.next;
        let mut pages = 1;
        while let Some(cursor) = next {
            let page = vault.list_page(dir, Some(&cursor), 3).unwrap();
            assert!(page.items.len() <= 3);
            seen.extend(page.items.iter().map(|item| item.name.clone()));
            next = page.next;
            pages += 1;
        }
        assert_eq!(pages, 3);
        assert_eq!(seen, (0..7).map(|i| format!("n{i}")).collect::<Vec<_>>());
        let whole = vault.list_page(dir, None, 1000).unwrap();
        assert_eq!(whole.items.len(), 7);
        assert!(whole.next.is_none());
        assert!(vault.list_page(dir, None, 1).unwrap().next.is_some());
    }

    #[test]
    fn a_cursor_of_another_directory_is_stale() {
        let mut vault = vault();
        let a = vault.mkdir(Id::ROOT, "a").unwrap();
        let b = vault.mkdir(Id::ROOT, "b").unwrap();
        vault.mkdirs(vec![(DirParent::Existing(a), "x".into()), (DirParent::Existing(a), "y".into())]).unwrap();
        let cursor = vault.list_page(a, None, 1).unwrap().next.unwrap();
        assert!(matches!(vault.list_page(b, Some(&cursor), 1), Err(Error::StaleVersion)));
        assert!(matches!(vault.list_page(Id::ROOT, Some(&cursor), 1), Err(Error::StaleVersion)));
        assert_eq!(vault.list_page(a, Some(&cursor), 1).unwrap().items[0].name, "y");
    }

    #[test]
    fn listing_needs_a_directory() {
        let mut vault = vault();
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        let link = vault.symlink(Id::ROOT, "s", "f").unwrap();
        for not_dir in [file, link, Id([8; 16])] {
            assert!(matches!(vault.list(not_dir), Err(Error::NotFound(_))));
            assert!(matches!(vault.list_page(not_dir, None, 10), Err(Error::NotFound(_))));
        }
        let empty = vault.mkdir(Id::ROOT, "e").unwrap();
        assert!(vault.list(empty).unwrap().is_empty());
        assert!(vault.list_page(empty, None, 10).unwrap().next.is_none());
    }

    #[test]
    fn list_sorts_by_name_and_shows_each_kind_as_stat_does() {
        let mut vault = vault();
        vault.put_file(Id::ROOT, "b", 2, &b"xy"[..]).unwrap();
        vault.mkdir(Id::ROOT, "a").unwrap();
        vault.symlink(Id::ROOT, "c", "target").unwrap();
        vault.mknod(Id::ROOT, "B", Kind::Fifo, 0).unwrap();
        let items = vault.list(Id::ROOT).unwrap();
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, ["B", "a", "b", "c"], "byte order");
        let kinds: Vec<Kind> = items.iter().map(|item| item.kind).collect();
        assert_eq!(kinds, [Kind::Fifo, Kind::Dir, Kind::File, Kind::Symlink]);
        for item in &items {
            assert_eq!(vault.stat(item.id).unwrap(), *item);
        }
        let file = &items[2];
        assert_eq!((file.size, file.nlink, file.incomplete), (2, 1, false));
        assert_eq!(file.mtime_ms, file.mtime_ns / 1_000_000);
        assert_eq!(file.created_ms, file.created_ns.map(|ns| ns / 1_000_000));
        assert_eq!(file.atime_ns, file.mtime_ns, "no access time set: the modification time");
        assert!(file.ctime_ns >= file.mtime_ns.min(file.created_ns.unwrap()));
        assert_eq!(items[1].nlink, 2);
    }

    #[test]
    fn stat_of_the_root_and_of_what_is_gone() {
        let mut vault = vault();
        let root = vault.stat(Id::ROOT).unwrap();
        assert_eq!((root.id, root.name.as_str(), root.kind, root.nlink), (Id::ROOT, "", Kind::Dir, 2));
        assert_eq!((root.size, root.mtime_ns, root.created_ns), (0, 0, None));
        let file = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        vault.remove(file).unwrap();
        assert!(matches!(vault.stat(file), Err(Error::NotFound(_))));
        assert!(matches!(vault.stat(Id([6; 16])), Err(Error::NotFound(_))));
    }

    #[test]
    fn resolve_accepts_both_path_forms_and_follows_no_symlink() {
        let mut vault = vault();
        let a = vault.mkdir(Id::ROOT, "a").unwrap();
        let b = vault.mkdir(a, "b").unwrap();
        let file = vault.put_file(b, "f", 1, &b"x"[..]).unwrap();
        vault.symlink(Id::ROOT, "link", "a").unwrap();
        assert_eq!(vault.resolve("").unwrap(), Id::ROOT);
        assert_eq!(vault.resolve("/").unwrap(), Id::ROOT);
        assert_eq!(vault.resolve("///").unwrap(), Id::ROOT);
        assert_eq!(vault.resolve("/a/b/f").unwrap(), file);
        assert_eq!(vault.resolve("a/b/f").unwrap(), file);
        assert_eq!(vault.resolve("a/b/").unwrap(), b);
        assert_eq!(vault.resolve("a//b").unwrap(), b);
        assert!(matches!(vault.resolve("link/b"), Err(Error::NotFound(_))));
        assert!(matches!(vault.resolve("a/b/f/x"), Err(Error::NotFound(_))));
        assert!(matches!(vault.resolve("a/missing"), Err(Error::NotFound(_))));
        assert!(matches!(vault.resolve("a/../b"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.resolve("./a"), Err(Error::InvalidName(_))));
        assert!(matches!(vault.resolve("a/missing (conflict 0000)"), Err(Error::NotFound(_))));
    }

    #[test]
    fn open_file_needs_a_finished_file() {
        let mut vault = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let link = vault.symlink(Id::ROOT, "s", "d").unwrap();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        assert!(matches!(vault.open_file(dir), Err(Error::NotFound(_))));
        assert!(matches!(vault.open_file(link), Err(Error::NotFound(_))));
        assert!(matches!(vault.open_file(Id([2; 16])), Err(Error::NotFound(_))));
        assert_eq!(read_all(&vault, file), b"abc");
        let mut session = vault.begin_upload(Id::ROOT, "partial", 8).unwrap();
        session.write(&mut vault, b"part").unwrap();
        let partial = vault.list(Id::ROOT).unwrap().into_iter().find(|item| item.name == "partial").unwrap();
        assert!(partial.incomplete);
        assert!(matches!(vault.open_file(partial.id), Err(Error::UploadIncomplete)));
        assert!(matches!(vault.open_read_only_file(partial.id), Err(Error::UploadIncomplete)));
        assert!(matches!(vault.content_version(partial.id), Err(Error::UploadIncomplete)));
        assert!(matches!(vault.preview(partial.id), Err(Error::UploadIncomplete)));
        assert!(matches!(vault.thumbnail(partial.id), Err(Error::UploadIncomplete)));
        let done = session.finish(&mut vault).unwrap();
        assert_eq!(done, partial.id);
        assert_eq!(read_all(&vault, done), b"part");
    }

    #[test]
    fn content_version_is_the_shown_versions_vector_and_follows_a_hard_link() {
        let mut vault = vault();
        let writer = vault.writer_id().unwrap();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let first = vault.content_version(file).unwrap();
        assert_eq!(first, Versions::from([(writer, 1)]));
        let link = vault.link(file, Id::ROOT, "l").unwrap();
        assert_eq!(vault.content_version(link).unwrap(), first);
        vault.edit(file, &first, vec![Splice::bytes(3, 3, b"d")]).unwrap();
        let second = vault.content_version(link).unwrap();
        assert_eq!(second, vault.next_version(&first).unwrap());
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        assert!(matches!(vault.content_version(dir), Err(Error::NotFound(_))));
        assert!(matches!(vault.content_version(Id([3; 16])), Err(Error::NotFound(_))));
    }

    #[test]
    fn is_within_and_path_of_follow_the_shown_parents() {
        let mut vault = vault();
        let a = vault.mkdir(Id::ROOT, "a").unwrap();
        let b = vault.mkdir(a, "b").unwrap();
        let c = vault.mkdir(Id::ROOT, "c").unwrap();
        let view = &vault.view;
        assert_eq!(vault.path_of(view, Id::ROOT).unwrap(), "/");
        assert_eq!(vault.path_of(view, b).unwrap(), "/a/b");
        assert!(vault.is_within(view, b, a).unwrap());
        assert!(vault.is_within(view, a, a).unwrap());
        assert!(!vault.is_within(view, a, b).unwrap());
        assert!(!vault.is_within(view, c, a).unwrap());
        assert!(!vault.is_within(view, Id::ROOT, a).unwrap());
        assert!(vault.is_within(view, a, Id::ROOT).unwrap());
        assert!(vault.is_within(view, Id::ROOT, Id::ROOT).unwrap());
        assert!(matches!(vault.is_within(view, Id([5; 16]), a), Err(Error::NotFound(_))));
    }

    #[test]
    fn require_dir_and_locate_tell_entries_from_directories() {
        let mut vault = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let file = vault.put_file(dir, "f", 1, &b"x"[..]).unwrap();
        let view = &vault.view;
        vault.require_dir(view, Id::ROOT).unwrap();
        vault.require_dir(view, dir).unwrap();
        assert!(matches!(vault.require_dir(view, file), Err(Error::NotFound(_))));
        let (record, version) = vault.locate(view, file).unwrap();
        assert_eq!((record.entry.id, version, record.shown), (file, 0, Some(dir)));
        assert!(matches!(vault.locate(view, Id::ROOT), Err(Error::NotFound(_))));
        assert_eq!(vault.named(view, dir, "f").unwrap().len(), 1);
        assert!(vault.named(view, dir, "g").unwrap().is_empty());
        assert_eq!(vault.aliases_of(view, file).unwrap(), Vec::<Id>::new());
        let link = vault.link(file, dir, "l").unwrap();
        assert_eq!(vault.aliases_of(&vault.view, file).unwrap(), vec![link]);
        assert_eq!(vault.link_counts(&vault.view).unwrap(), HashMap::from([(file, 1)]));
    }
}
