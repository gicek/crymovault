use super::*;

/// A file uploaded in pieces over many calls ([`Vault::begin_upload`]): announced once, its
/// blocks written as the bytes arrive, finished once. It borrows nothing between calls, so an
/// interface keeps it beside the vault while the file is being written. Dropped without
/// [`UploadSession::finish`] or [`UploadSession::cancel`], it leaves the incomplete entry
/// listed, like any interrupted upload, for explicit cancellation or removal.
pub struct UploadSession {
    identity: (Id, Id),
    ticket: Option<UploadTicket>,
    /// The file being replaced, if the name had one.
    target: Option<Id>,
    /// The incomplete entry holding the allocation.
    pending: Id,
    allocation: entry::Allocation,
    owner: Owner,
    versions: Versions,
    path: String,
    writer: BlockWriter,
    segments: Vec<Segment>,
    written: u64,
    now: u64,
    /// Works out the preview from the bytes as they are written.
    probe: preview::Stream,
}

impl UploadSession {
    fn check_identity(&self, vault: &Vault) -> Result<()> {
        if self.identity != (vault.vault_id(), vault.writer_id()?) {
            return Err(Error::StaleVersion);
        }
        Ok(())
    }

    /// Bytes written so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Appends `bytes` to the file. Before a write that may need blocks beyond the published
    /// allocation, the allocation is extended (same seed, more blocks) in a commit of its own,
    /// so maintenance keeps them.
    pub fn write(&mut self, vault: &mut Vault, bytes: &[u8]) -> Result<()> {
        self.check_identity(vault)?;
        if bytes.is_empty() {
            return Ok(());
        }
        self.reserve(vault, bytes.len())?;
        // The manifests name the file's size as far as known when each piece is written: a
        // record past the size makes the block unreadable for recovery, so the size must grow
        // past the hint with the bytes.
        if let Owner::File { size, .. } = &mut self.owner {
            *size = (*size).max(self.written + bytes.len() as u64);
        }
        let room = crate::manifest::layout_bound(
            self.owner_entry(),
            &self.path,
            &self.versions,
            self.writer.blocks().len() + bytes.len().div_ceil(block::CAPACITY / 2) + 2,
        );
        self.segments.extend(self.writer.write_reserving(
            bytes,
            bytes.len() as u64,
            &self.owner,
            self.written,
            room,
        )?);
        self.written += bytes.len() as u64;
        self.probe.update(bytes);
        Ok(())
    }

    /// Extends the allocation before a write of `len` bytes that may need blocks beyond it.
    fn reserve(&mut self, vault: &mut Vault, len: usize) -> Result<()> {
        let half = (block::CAPACITY / 2) as u64;
        let needed = self.writer.blocks().len() as u64 + (len as u64).div_ceil(half) + 1;
        if needed > u64::from(self.allocation.blocks) {
            let blocks = needed.max(u64::from(self.allocation.blocks) * 2);
            let extended = entry::Allocation {
                seed: self.allocation.seed,
                blocks: u32::try_from(blocks).map_err(|_| Error::RequestTooLarge)?,
            };
            vault.extend_allocation(self.pending, extended)?;
            self.allocation = extended;
        }
        Ok(())
    }

    fn owner_entry(&self) -> Id {
        match &self.owner {
            Owner::File { entry, .. } | Owner::Thumbnail { entry, .. } => *entry,
        }
    }

    /// Completes the file: its layout goes into the last block's manifest, the blocks are
    /// made durable, and one commit gives the file its content. Returns the file's entry.
    pub fn finish(self, vault: &mut Vault) -> Result<Id> {
        self.finish_with(vault, None)
    }

    /// [`UploadSession::finish`] with a thumbnail of the file the application made
    /// ([`Upload::thumbnail`]); `InvalidRange` before anything is finished when it is not a
    /// small clean image (the session can still finish without one).
    pub fn finish_with_thumbnail(self, vault: &mut Vault, thumbnail: &[u8]) -> Result<Id> {
        let clean = crate::thumbnail::clean(thumbnail)?;
        self.finish_with(vault, Some(clean))
    }

    fn finish_with(mut self, vault: &mut Vault, thumbnail: Option<crate::thumbnail::Clean>) -> Result<Id> {
        vault.begin_write()?;
        self.check_identity(vault)?;
        if let Some(id) = self.target {
            let seen = vault.locate(&vault.view, id)?.0.entry.seen_versions();
            if seen.get(&self.identity.1) >= self.versions.get(&self.identity.1) {
                return Err(Error::StaleVersion);
            }
        }
        if let Some(ticket) = &self.ticket {
            vault.uploaded(ticket)?;
        }
        let found = std::mem::take(&mut self.probe).finish();
        let thumbnail = thumbnail.or_else(|| carried(&found));
        if let Some(clean) = &thumbnail {
            self.reserve(vault, clean.bytes.len())?;
        }
        let mut segments = block::join(std::mem::take(&mut self.segments));
        if self.written > 0 {
            self.writer.attach_layout(block::Layout {
                entry: self.owner_entry(),
                path: self.path.clone(),
                versions: self.versions.clone(),
                size: self.written,
                segments: segments.iter().map(|s| (s.block.id, s.offset, s.len)).collect(),
                written_ms: self.now,
            })?;
        }
        let entry = self.owner_entry();
        let mut thumbnail = match &thumbnail {
            Some(clean) => Some(write_thumbnail(&mut self.writer, clean, entry, &self.versions)?),
            None => None,
        };
        let writer = std::mem::replace(
            &mut self.writer,
            BlockWriter::new(vault.store.clone(), &vault.keys, vault.config.alg, self.now),
        );
        let closed = writer.finish()?;
        closed.place(&mut segments)?;
        if let Some(thumbnail) = &mut thumbnail {
            closed.place(&mut thumbnail.segments)?;
        }
        vault.note_closed(&closed);
        let content = Content {
            versions: self.versions.clone(),
            stamp: match &self.ticket {
                Some(ticket) => Stamp { device: ticket.writer, hlc: ticket.stamp },
                None => vault.stamp()?,
            },
            size: self.written,
            mtime_ns: self.now.saturating_mul(1_000_000),
            origin: None,
            preview: found.preview,
            thumbnail,
            segments,
        };
        let ids = vault.finish_upload(vec![(self.target, self.pending, content, UploadAttrs::default())])?;
        if let Some(ticket) = &self.ticket
            && vault.uploaded(ticket)? != Some(ticket.owner())
        {
            return Err(Error::StaleVersion);
        }
        let id = ids.first().copied().ok_or_else(|| Error::Corrupt("upload finished no entry".into()))?;
        if id != self.owner_entry() {
            return Err(Error::Cancelled);
        }
        match vault.stat(id) {
            Ok(_) => Ok(id),
            Err(Error::NotFound(_)) => Err(Error::Cancelled),
            Err(error) => Err(error),
        }
    }

    /// Gives the upload up: the incomplete entry is deleted, its blocks go with the next
    /// maintenance.
    pub fn cancel(self, vault: &mut Vault) -> Result<()> {
        vault.begin_write()?;
        self.check_identity(vault)?;
        drop(self.writer);
        vault.withdraw(&[self.pending])
    }
}

/// A write's result whose segments learn their blocks' lengths once the writer has finished
/// ([`block::Closed::place`]).
pub(super) trait Placed {
    fn place(&mut self, closed: &block::Closed) -> Result<()>;
}

impl Placed for Content {
    fn place(&mut self, closed: &block::Closed) -> Result<()> {
        closed.place(&mut self.segments)?;
        match &mut self.thumbnail {
            Some(thumbnail) => closed.place(&mut thumbnail.segments),
            None => Ok(()),
        }
    }
}

impl Placed for Vec<crate::Thumbnail> {
    fn place(&mut self, closed: &block::Closed) -> Result<()> {
        self.iter_mut().try_for_each(|thumbnail| closed.place(&mut thumbnail.segments))
    }
}

impl Placed for Vec<(Option<Id>, Id, Content, UploadAttrs)> {
    fn place(&mut self, closed: &block::Closed) -> Result<()> {
        self.iter_mut().try_for_each(|(_, _, content, _)| content.place(closed))
    }
}

/// The preview of `entry`'s content version `versions` as `view` holds it.
fn target_preview(view: &View, index: &Index<'_>, entry: Id, versions: &Versions) -> Result<Option<crate::Preview>> {
    Ok(view::record(index, view, entry)?
        .and_then(|record| record.entry.contents.into_iter().find(|c| c.versions == *versions))
        .and_then(|content| content.preview))
}

/// The first thumbnail a file carries that is a small clean image once cleaned; the others
/// are left.
fn carried(found: &preview::Found) -> Option<crate::thumbnail::Clean> {
    found.thumbnails.iter().find_map(|image| crate::thumbnail::clean(image).ok())
}

/// Writes a cleaned thumbnail of `entry`'s content version `versions`; its segments learn
/// their blocks' lengths with the version's ([`Placed`]).
fn write_thumbnail(
    writer: &mut BlockWriter,
    clean: &crate::thumbnail::Clean,
    entry: Id,
    versions: &Versions,
) -> Result<crate::Thumbnail> {
    let owner = Owner::Thumbnail { entry, versions: versions.clone(), size: clean.bytes.len() as u64 };
    let segments = writer.write(&clean.bytes[..], clean.bytes.len() as u64, &owner, 0)?;
    Ok(clean.placed(block::join(segments)))
}

// An opaque comparison token for the exact layout and image seen by the caller.
fn thumbnail_revision(entry: Id, content: &Content) -> Option<[u8; 32]> {
    let mut bytes = meta::version_node(entry, content).0.to_vec();
    bytes.extend(content.thumbnail.as_ref()?.order_key());
    Some(crate::crypto::sha256(&bytes))
}

struct ThumbnailJob {
    item: usize,
    entry: Id,
    base: Versions,
    written: Versions,
    expected: Option<[u8; 32]>,
    image: crate::thumbnail::Clean,
}

impl Vault {
    /// Returns the comparison token for the current thumbnail, without reading its block.
    /// Capture it alongside [`Self::thumbnail`] before generating a replacement.
    pub fn thumbnail_revision(&self, node: Id) -> Result<Option<[u8; 32]>> {
        let (record, content) = self.file_content(&self.view, node).map_err(stale)?;
        Ok(thumbnail_revision(record.entry.id, &content))
    }

    /// Replaces existing thumbnails in a batch of (node, expected [`Self::thumbnail_revision`],
    /// JPEG or PNG). Missing, changed or conflicted files and duplicate requests return false.
    /// A replacement advances the layout version like compaction, sharing all file blocks.
    /// As with [`Self::set_thumbnails`], invalid images reject the batch before writing.
    pub fn replace_thumbnails(&mut self, items: Vec<(Id, [u8; 32], Vec<u8>)>) -> Result<Vec<bool>> {
        self.update_thumbnails(items.into_iter().map(|(id, token, image)| (id, Some(token), image))).map_err(stale)
    }

    /// Gives files' content versions the thumbnails an application made: each item is a file
    /// (its current version, or a conflict copy) and a JPEG or PNG, cleaned of its metadata and
    /// packed into blocks together. For each item, whether it was set: a version that has a
    /// thumbnail keeps it, and one replaced or deleted meanwhile gets none. Any image that is
    /// not a small clean one is `InvalidRange` before anything is written.
    ///
    /// Written through the upload protocol, like compaction: hidden incomplete entries hold
    /// the blocks' allocation until the commit that refers to them.
    pub fn set_thumbnails(&mut self, items: Vec<(Id, Vec<u8>)>) -> Result<Vec<bool>> {
        self.update_thumbnails(items.into_iter().map(|(id, image)| (id, None, image))).map_err(stale)
    }

    fn update_thumbnails(&mut self, items: impl Iterator<Item = (Id, Option<[u8; 32]>, Vec<u8>)>) -> Result<Vec<bool>> {
        let mut cleaned = Vec::new();
        for (node, expected, bytes) in items {
            cleaned.push((node, expected, crate::thumbnail::clean(&bytes)?));
        }
        let mut done = vec![false; cleaned.len()];
        self.begin_write()?;
        self.withdraw_hidden()?;
        let mut jobs = Vec::new();
        let mut seen = HashSet::new();
        for (item, (node, expected, image)) in cleaned.into_iter().enumerate() {
            let (record, content) = match self.file_content(&self.view, node) {
                Err(Error::NotFound(_) | Error::UploadIncomplete) if expected.is_some() => continue,
                other => other?,
            };
            let entry = record.entry.id;
            if expected != thumbnail_revision(entry, &content)
                || (expected.is_some() && record.entry.contents.len() != 1)
                || !seen.insert(meta::version_node(entry, &content))
            {
                continue;
            }
            let base = content.versions;
            let written = if expected.is_some() { self.next_version(&base)? } else { base.clone() };
            jobs.push(ThumbnailJob { item, entry, base, written, expected, image });
        }
        while !jobs.is_empty() {
            let rest = jobs.split_off(jobs.len().min(ENTRIES_PER_COMMIT));
            let total = jobs.iter().map(|job| job.image.bytes.len() as u64).sum();
            let allocation = entry::Allocation::for_upload(jobs.len(), total)?;
            let files: Vec<(Id, String)> = jobs.iter().map(|_| (COMPACTION_PARENT, "thumbnail".to_string())).collect();
            // Remembered before they are announced, like compaction's (see `compact`).
            let ids = (0..files.len()).map(|_| self.new_entry_id()).collect::<Result<Vec<Id>>>()?;
            self.save_device(|device| device.compacting = ids.clone())?;
            let view = self.view.clone();
            let incomplete = self.announce(view, Vec::new(), &files, Some(&ids), allocation)?;
            let now = self.clock.now_ms();
            let written: Vec<crate::Thumbnail> = self.write_blocks(allocation, &incomplete, now, |_, writer| {
                jobs.iter().map(|job| write_thumbnail(writer, &job.image, job.entry, &job.written)).collect()
            })?;
            let mut view = self.view.clone();
            for (job, (thumbnail, pending)) in jobs.iter().zip(written.into_iter().zip(&incomplete)) {
                self.commit_if_full(&mut view)?;
                let index = self.index();
                let announced =
                    view::record(&index, &view, *pending)?.ok_or_else(|| Error::Corrupt("incomplete entry".into()))?;
                let mut finished = announced.clone();
                self.tombstone(&mut finished)?;
                let mut changes = vec![(Some(announced), finished)];
                if let Some(old) = view::record(&index, &view, job.entry)?
                    && (job.expected.is_none() || old.entry.contents.len() == 1)
                    && let Some(i) = old.entry.contents.iter().position(|c| c.versions == job.base)
                    && thumbnail_revision(job.entry, &old.entry.contents[i]) == job.expected
                {
                    let mut new = old.clone();
                    let content = &mut new.entry.contents[i];
                    if job.expected.is_some() {
                        // A same-version merge could restore the old picture. Use the existing
                        // layout-only merge rule so concurrent edits and deletions still win.
                        content.segments = self.segments(&view, job.entry, content)?;
                        self.note_retired(&mut view, job.entry, content)?;
                        view::unstage_layout(&index, &mut view, job.entry, content)?;
                        content.origin.get_or_insert_with(|| job.base.clone());
                        content.versions = job.written.clone();
                        content.stamp.device = self.writer_id()?;
                        view::stage_layout(&index, &mut view, job.entry, content)?;
                    }
                    content.thumbnail = Some(thumbnail);
                    changes.push((Some(old), new));
                    done[job.item] = true;
                }
                for (_, record) in &changes {
                    view.local.completes(record.entry.id, *pending);
                }
                view::apply_local(&index, &mut view, changes)?;
            }
            self.commit(view)?;
            self.save_device(|device| device.compacting.clear())?;
            jobs = rest;
        }
        Ok(done)
    }

    /// Works out the preview of a file's content version that has none (written by an edit,
    /// or through an interface that streams without one) by reading what the probe asks for,
    /// and publishes it on that version; a thumbnail the file carries is set too when the
    /// version has none. Returns the version's preview; publishes nothing when there is
    /// nothing new.
    pub fn refresh_preview(&mut self, node: Id) -> Result<Option<crate::Preview>> {
        self.refresh_preview_inner(node).map_err(stale)
    }

    fn refresh_preview_inner(&mut self, node: Id) -> Result<Option<crate::Preview>> {
        let (record, content) = self.file_content(&self.view, node)?;
        if content.preview.is_some() && content.thumbnail.is_some() {
            return Ok(content.preview);
        }
        let segments = self.segments(&self.view, record.entry.id, &content)?;
        let mut reader = FileReader::open(self.store.clone(), &self.keys, &segments, content.size)?;
        let found = preview::probe_reader(content.size, |offset, len| reader.read_at(offset, len))?;
        let mut preview = content.preview.clone();
        if let (None, Some(found)) = (&content.preview, &found.preview) {
            self.begin_write()?;
            let mut view = self.view.clone();
            let index = self.index();
            let Some(old) = view::record(&index, &view, record.entry.id)? else { return Ok(None) };
            let mut new = old.clone();
            // Replaced or deleted meanwhile: the preview went with the version.
            let Some(target) = new.entry.contents.iter_mut().find(|c| c.versions == content.versions) else {
                return Ok(None);
            };
            if target.preview.is_none() {
                target.preview = Some(found.clone());
                view::apply_local(&index, &mut view, vec![(Some(old), new)])?;
                self.commit(view)?;
            }
            preview = target_preview(&self.view, &self.index(), record.entry.id, &content.versions)?;
        }
        if content.thumbnail.is_none()
            && let Some(clean) = carried(&found)
        {
            self.set_thumbnails(vec![(node, clean.bytes)])?;
        }
        Ok(preview)
    }

    /// Uploads one file of `size` bytes from `reader` into `parent` and returns its ID:
    /// [`Vault::put_files`] of one [`Upload`] with default attributes and no thumbnail.
    pub fn put_file(&mut self, parent: Id, name: &str, size: u64, reader: impl std::io::Read + Send) -> Result<Id> {
        let upload = Upload {
            thumbnail: None,
            attrs: UploadAttrs::default(),
            name: name.to_string(),
            size,
            reader: Box::new(reader),
        };
        Ok(self.put_files(parent, vec![upload])?[0])
    }

    /// Uploads files into `parent`, packed into shared blocks, in commits of at most
    /// `ENTRIES_PER_COMMIT` files: each commit becomes visible whole. A file with an existing
    /// name gets a new content version that replaces the old one (a conflict is settled first,
    /// its copies kept as files of their own).
    pub fn put_files(&mut self, parent: Id, uploads: Vec<Upload>) -> Result<Vec<Id>> {
        self.put_files_at(uploads.into_iter().map(|upload| (parent, upload)).collect())
    }

    /// [`Vault::put_files`] for files in several directories at once: one packer for all of
    /// them, so small files across a tree share blocks. Each commit still holds at most
    /// `ENTRIES_PER_COMMIT` files.
    pub fn put_files_at(&mut self, uploads: Vec<(Id, Upload)>) -> Result<Vec<Id>> {
        self.put_files_inner(uploads, None).map_err(stale)
    }

    /// Prepares a new file or a replacement of this exact entry and version. No storage writes.
    pub fn plan_upload(&self, parent: Id, name: &str, target: Option<(Id, &Versions)>) -> Result<UploadTicket> {
        let addressed = target.map(|(id, _)| id);
        let (target, base) = match target {
            Some((id, expected)) => {
                let holder = self.holder(&self.view, id)?;
                let (record, _) = self.locate(&self.view, holder)?;
                if record.entry.contents.len() != 1 || self.content_version(holder)? != *expected {
                    return Err(Error::StaleVersion);
                }
                (Some(holder), expected.clone())
            }
            None => (None, Versions::new()),
        };
        Ok(UploadTicket {
            vault: self.vault_id(),
            writer: self.writer_id()?,
            pending: self.new_entry_id()?,
            previous: None,
            parent,
            name: entry::validate_name(name)?,
            target,
            base,
            directory: self.path_of(&self.view, parent)?,
            addressed,
            stamp: self.stamp()?.hlc,
        })
    }

    /// Returns the result only if this exact operation completed. An ambiguous result
    /// (including a cancelled registration, changed writer, or competing replacement) stops recovery.
    pub fn uploaded(&self, ticket: &UploadTicket) -> Result<Option<Id>> {
        if self.vault_id() != ticket.vault || self.writer_id()? != ticket.writer || !self.is_complete() {
            return Err(Error::StaleVersion);
        }
        if self.path_of(&self.view, ticket.parent)? != ticket.directory {
            return Err(Error::StaleVersion);
        }
        if let Some(addressed) = ticket.addressed {
            let path = format!("{}/{}", ticket.directory.trim_end_matches('/'), ticket.name);
            if self.resolve(&path)? != addressed || Some(self.holder(&self.view, addressed)?) != ticket.target {
                return Err(Error::StaleVersion);
            }
        }
        let index = self.index();
        let pending = view::record(&index, &self.view, ticket.pending)?;
        let owner = ticket.target.unwrap_or(ticket.pending);
        let target = if ticket.target.is_some() { view::record(&index, &self.view, owner)? } else { pending.clone() };
        if let Some(record) = &target
            && !record.entry.is_deleted()
            && pending.as_ref().is_some_and(|registration| {
                if ticket.target.is_some() {
                    registration.entry.is_deleted()
                } else {
                    registration.entry.place.parent == ticket.parent && registration.entry.place.name == ticket.name
                }
            })
            && record.entry.contents.len() == 1
            && record.entry.contents[0].stamp == (Stamp { device: ticket.writer, hlc: ticket.stamp })
        {
            return Ok(Some(owner));
        }
        if let Some(record) = pending
            && !ticket.owns_registration(&record)
        {
            return Err(Error::StaleVersion);
        }
        if ticket.target.is_some()
            && target.as_ref().is_none_or(|record| {
                record.entry.is_deleted()
                    || record.entry.contents.len() != 1
                    || record.entry.contents[0].versions != ticket.base
            })
        {
            return Err(Error::StaleVersion);
        }
        Ok(None)
    }

    /// Selects a fresh registration if a previous attempt published its allocation. Persist
    /// the updated ticket before submitting it. No block seed ever changes on a registration.
    pub fn retry_upload(&self, ticket: &UploadTicket) -> Result<UploadTicket> {
        let mut next = ticket.clone();
        if self.uploaded(ticket)?.is_none() && view::record(&self.index(), &self.view, ticket.pending)?.is_some() {
            next.previous = Some(ticket.pending);
            next.pending = self.new_entry_id()?;
        }
        Ok(next)
    }

    /// Withdraws only the named registration when an interrupted stream is restarted from cache.
    /// A previously withdrawn registration is a successful retry of this cancellation.
    pub fn cancel_upload(&mut self, ticket: &UploadTicket) -> Result<()> {
        self.begin_write()?;
        if !self.is_complete() || ticket.vault != self.vault_id() || ticket.writer != self.writer_id()? {
            return Err(Error::StaleVersion);
        }
        let mut pending = Vec::new();
        for id in ticket.registrations() {
            if let Some(record) = view::record(&self.index(), &self.view, id)?
                && !record.entry.is_deleted()
            {
                if !ticket.owns_registration(&record) {
                    return Err(Error::StaleVersion);
                }
                pending.push(id);
            }
        }
        self.withdraw(&pending)
    }

    /// Publishes prepared uploads in order. On an uncertain result, refresh, persist the ticket
    /// returned by `retry_upload`, then submit the same payload. Completed items are skipped.
    pub fn put_planned(&mut self, files: Vec<(UploadTicket, Upload)>) -> Result<Vec<Id>> {
        self.begin_write()?;
        let mut ids = Vec::with_capacity(files.len());
        let mut uploads = Vec::new();
        let mut tickets = Vec::new();
        let mut owners = HashSet::new();
        let mut places = HashSet::new();
        for (ticket, upload) in files {
            if !owners.insert(ticket.owner())
                || !places.insert((ticket.parent, ticket.name.clone()))
                || upload.name != ticket.name
            {
                return Err(Error::InvalidRange("duplicate or mismatched upload ticket".into()));
            }
            ids.push(ticket.owner());
            if self.uploaded(&ticket)?.is_none() {
                uploads.push((ticket.parent, upload));
                tickets.push(ticket);
            }
        }
        self.put_files_inner(uploads, Some(&tickets)).map_err(stale)?;
        Ok(ids)
    }

    fn put_files_inner(&mut self, mut uploads: Vec<(Id, Upload)>, tickets: Option<&[UploadTicket]>) -> Result<Vec<Id>> {
        // One name once per call: a later upload under the same name would replace the
        // earlier one silently when they fell into different groups.
        let mut names = HashSet::with_capacity(uploads.len());
        for (parent, upload) in &uploads {
            if !names.insert((*parent, entry::validate_name(&upload.name)?)) {
                return Err(Error::AlreadyExists(upload.name.clone()));
            }
        }
        let mut ids = Vec::with_capacity(uploads.len());
        while !uploads.is_empty() {
            let mut parents = HashSet::new();
            let mut end = 0;
            while end < uploads.len() && end < ENTRIES_PER_COMMIT {
                if !parents.contains(&uploads[end].0) && parents.len() == PARENTS_PER_COMMIT {
                    break;
                }
                parents.insert(uploads[end].0);
                end += 1;
            }
            let rest = uploads.split_off(end);
            let group = tickets.map(|all| &all[ids.len()..ids.len() + end]);
            ids.extend(self.put_files_commit(uploads, group)?);
            uploads = rest;
        }
        Ok(ids)
    }

    /// One group of [`Vault::put_files`], in three steps ([`Vault::announce`], the blocks,
    /// [`Vault::finish_upload`]): every file is announced as an incomplete entry holding the
    /// group's block allocation before any block is written, so other devices list the upload
    /// and maintenance keeps its blocks.
    fn put_files_commit(&mut self, uploads: Vec<(Id, Upload)>, tickets: Option<&[UploadTicket]>) -> Result<Vec<Id>> {
        self.begin_write()?;
        let mut view = self.view.clone();
        // Each file's directory, checked and resolved once.
        let mut directories: HashMap<Id, String> = HashMap::new();
        let mut names = HashSet::new();
        let mut changes = Vec::new();
        let mut planned = Vec::with_capacity(uploads.len());
        for (parent, mut upload) in uploads {
            if upload.attrs.mode.is_some_and(|mode| mode > entry::MAX_MODE) {
                return Err(Error::InvalidRange("mode".into()));
            }
            let thumbnail = upload.thumbnail.take().map(|bytes| crate::thumbnail::clean(&bytes)).transpose()?;
            if let std::collections::hash_map::Entry::Vacant(slot) = directories.entry(parent) {
                self.require_dir(&view, parent)?;
                slot.insert(self.path_of(&view, parent)?);
            }
            let name = entry::validate_name(&upload.name)?;
            if !names.insert((parent, name.clone())) {
                return Err(Error::AlreadyExists(name));
            }
            let target = match tickets {
                Some(tickets) => tickets[planned.len()].target,
                None => self.claim_name(&mut view, parent, &name, &mut changes)?,
            };
            planned.push((parent, name, target, upload, thumbnail));
        }
        // Thumbnails are written like files of their own, after their file: one handed in, or
        // one the file turns out to carry (known only once it has passed), so every file may
        // have one.
        let total =
            planned.iter().map(|(.., upload, _)| upload.size + crate::thumbnail::MAX_THUMBNAIL as u64).sum::<u64>();
        let allocation = entry::Allocation::for_upload(planned.len() * 2, total)?;
        let files: Vec<(Id, String)> = planned.iter().map(|(parent, name, ..)| (*parent, name.clone())).collect();
        let incomplete = if let Some(tickets) = tickets {
            self.announce_tickets(tickets, allocation)?
        } else {
            self.announce(view, changes, &files, None, allocation)?
        };
        let now = self.clock.now_ms();
        let written = self.write_blocks(allocation, &incomplete, now, |vault, writer| {
            let mut written = Vec::with_capacity(planned.len());
            for ((parent, name, target, upload, thumbnail), pending) in planned.into_iter().zip(&incomplete) {
                let directory = directories.get(&parent).map(String::as_str).unwrap_or("/");
                let owner_entry = target.unwrap_or(*pending);
                let seen = match target {
                    Some(target) => vault.locate(&vault.view, target)?.0.entry.seen_versions(),
                    None => Versions::new(),
                };
                let mut versions = seen;
                *versions.entry(vault.writer_id()?).or_insert(0) += 1;
                let owner = Owner::File {
                    entry: owner_entry,
                    path: format!("{}/{name}", directory.trim_end_matches('/')),
                    versions: versions.clone(),
                    size: upload.size,
                };
                let mut probe = preview::Stream::new();
                let source = preview::Tee { inner: upload.reader, stream: &mut probe };
                let segments = writer.write(source, upload.size, &owner, 0)?;
                let found = probe.finish();
                let thumbnail = match thumbnail.or_else(|| carried(&found)) {
                    Some(clean) => Some(write_thumbnail(writer, &clean, owner_entry, &versions)?),
                    None => None,
                };
                let content = Content {
                    versions,
                    stamp: match tickets {
                        Some(t) => Stamp { device: t[written.len()].writer, hlc: t[written.len()].stamp },
                        None => vault.stamp()?,
                    },
                    size: upload.size,
                    mtime_ns: now.saturating_mul(1_000_000),
                    origin: None,
                    preview: found.preview,
                    thumbnail,
                    segments,
                };
                written.push((target, *pending, content, upload.attrs));
            }
            Ok(written)
        })?;
        let ids = self.finish_upload(written)?;
        if let Some(tickets) = tickets {
            for (id, ticket) in ids.iter().zip(tickets) {
                if self.uploaded(ticket)? != Some(*id) {
                    return Err(Error::StaleVersion);
                }
            }
        }
        Ok(ids)
    }

    /// Starts uploading one file in pieces: the file is announced
    /// now, as an incomplete entry under `name` holding a block allocation sized for
    /// `size_hint` bytes (extended as needed), and the bytes follow through
    /// [`UploadSession::write`], packed into blocks as they come; [`UploadSession::finish`]
    /// gives the file its content in one commit. A file with that name is replaced like by
    /// [`Vault::put_files`]. For an interface that receives a large file piece by piece and
    /// would otherwise commit once per block.
    pub fn begin_upload(&mut self, parent: Id, name: &str, size_hint: u64) -> Result<UploadSession> {
        self.begin_upload_inner(parent, name, size_hint, None).map_err(stale)
    }

    /// Starts a streaming attempt whose registration and completion can be identified after a crash.
    pub fn begin_planned_stream(&mut self, ticket: &UploadTicket, size_hint: u64) -> Result<UploadSession> {
        self.begin_upload_inner(ticket.parent, &ticket.name, size_hint, Some(ticket)).map_err(stale)
    }

    /// What an upload under `name` in `parent` writes, for every way of uploading
    /// (`put_files`, `begin_upload`): the file shown under the name (its holder, for a hard
    /// link; settled first if conflicted), or `None` for a new entry. Independent uploads
    /// stay listed. A directory, symlink or special file keeps its name (`AlreadyExists`).
    fn claim_name(
        &self,
        view: &mut View,
        parent: Id,
        name: &str,
        changes: &mut Vec<view::Change>,
    ) -> Result<Option<Id>> {
        let named = self.named(view, parent, name)?;
        let group: Vec<(Id, ChildValue)> = named.into_iter().filter(|(_, value)| !value.incomplete).collect();
        let Some(node) = Self::winner(&group) else { return Ok(None) };
        let node = self.holder(view, node)?;
        let (record, _) = self.locate(view, node)?;
        if record.entry.kind != Kind::File {
            return Err(Error::AlreadyExists(name.to_string()));
        }
        let (settled, target) = self.settle(view, node)?;
        changes.extend(settled);
        Ok(Some(target))
    }

    fn begin_upload_inner(
        &mut self,
        parent: Id,
        name: &str,
        size_hint: u64,
        ticket: Option<&UploadTicket>,
    ) -> Result<UploadSession> {
        self.begin_write()?;
        let mut view = self.view.clone();
        self.require_dir(&view, parent)?;
        let directory = self.path_of(&view, parent)?;
        let name = entry::validate_name(name)?;
        let mut changes = Vec::new();
        let target = match ticket {
            Some(ticket) => ticket.target,
            None => self.claim_name(&mut view, parent, &name, &mut changes)?,
        };
        let seen = match target {
            Some(target) => self.locate_after(&view, &changes, target)?.entry.seen_versions(),
            None => Versions::new(),
        };
        let mut versions = seen;
        *versions.entry(self.writer_id()?).or_insert(0) += 1;
        let allocation = entry::Allocation::for_upload(1, size_hint)?;
        let incomplete = match ticket {
            Some(ticket) => self.announce_tickets(std::slice::from_ref(ticket), allocation)?,
            None => self.announce(view, changes, &[(parent, name.clone())], None, allocation)?,
        };
        let pending = incomplete[0];
        let now = self.clock.now_ms();
        let path = format!("{}/{name}", directory.trim_end_matches('/'));
        let owner = Owner::File {
            entry: target.unwrap_or(pending),
            path: path.clone(),
            versions: versions.clone(),
            size: size_hint,
        };
        let writer = BlockWriter::new(self.store.clone(), &self.keys, self.config.alg, now)
            .with_uploaders(self.config.upload_parallelism)
            .with_block_ids(allocation.blocks_with_salts_unbounded());
        Ok(UploadSession {
            identity: (self.vault_id(), self.writer_id()?),
            ticket: ticket.cloned(),
            target,
            pending,
            allocation,
            owner,
            versions,
            path,
            writer,
            segments: Vec::new(),
            written: 0,
            now,
            probe: preview::Stream::new(),
        })
    }

    /// Publishes a larger allocation (same seed) on an incomplete entry of this writer, before
    /// the blocks beyond the old one are written. The entry deleted meanwhile (the upload
    /// cancelled elsewhere) is an error: nothing keeps those blocks.
    fn extend_allocation(&mut self, pending: Id, allocation: entry::Allocation) -> Result<()> {
        self.begin_write()?;
        let mut view = self.view.clone();
        let index = self.index();
        let old = view::record(&index, &view, pending)?.ok_or_else(|| Error::Corrupt("incomplete entry".into()))?;
        if !old.is_incomplete() || old.entry.is_deleted() {
            return Err(Error::UploadIncomplete);
        }
        let mut extended = old.clone();
        extended.upload = Some(allocation);
        view::apply_local(&index, &mut view, vec![(Some(old), extended)])?;
        self.commit_confirmed(view)?;
        Ok(())
    }

    /// Step two: `write` packs the bytes into blocks whose IDs come from the allocation, all
    /// uploaded before anything refers to them. Cancelled by the caller, the upload is
    /// withdrawn: nothing of it stays listed (its blocks go with the next maintenance). Stopped
    /// any other way (the source failed, the connection dropped), it stays listed as incomplete.
    pub(super) fn write_blocks<T: Placed>(
        &mut self,
        allocation: entry::Allocation,
        incomplete: &[Id],
        now: u64,
        write: impl FnOnce(&Self, &mut BlockWriter) -> Result<T>,
    ) -> Result<T> {
        let result = (|| {
            let mut writer = BlockWriter::new(self.store.clone(), &self.keys, self.config.alg, now)
                .with_uploaders(self.config.upload_parallelism)
                .with_block_ids(allocation.blocks_with_salts());
            let mut out = write(self, &mut writer)?;
            let closed = writer.finish()?;
            out.place(&closed)?;
            self.note_closed(&closed);
            Ok(out)
        })();
        if let Err(Error::Cancelled) = result {
            self.withdraw(incomplete)?;
        }
        result
    }

    /// Counts the blocks a finished write left holding one file alone, toward maintenance
    /// (in memory; the commit that finishes the write saves the device state).
    fn note_closed(&self, closed: &block::Closed) {
        let mut device = self.device.lock().expect("device state");
        device.maintain.solo_blocks += closed.solo_blocks;
        device.maintain.solo_bytes += closed.solo_bytes;
    }

    /// Step three: each file gets its content, a new file in its incomplete entry, a replaced
    /// (or edited) file in its own entry with the incomplete entry deleted. The new content
    /// replaces only the versions it saw; a version written meanwhile on another device that
    /// it did not see stays, as a conflict copy. An incomplete entry deleted meanwhile (the
    /// upload cancelled on another device) gets nothing. Returns each file's entry.
    pub(super) fn finish_upload(&mut self, written: Vec<(Option<Id>, Id, Content, UploadAttrs)>) -> Result<Vec<Id>> {
        let mut view = self.view.clone();
        let mut ids = Vec::with_capacity(written.len());
        for (target, pending, content, attrs) in written {
            self.commit_if_full(&mut view)?;
            let index = self.index();
            let announced =
                view::record(&index, &view, pending)?.ok_or_else(|| Error::Corrupt("incomplete entry".into()))?;
            if announced.entry.is_deleted() {
                // Cancelled on another device: the blocks go with the next maintenance.
                ids.push(pending);
                continue;
            }
            let mut finished = Vec::new();
            let owner = match target {
                None => {
                    let mut record = announced.clone();
                    record.entry.contents = vec![content.clone()];
                    record.upload = None;
                    attrs.apply(&mut record.entry, self.stamp()?);
                    finished.push((Some(announced), record));
                    pending
                }
                Some(target) => {
                    let old = match view::record(&index, &view, target)? {
                        Some(old) => old,
                        // Compaction's target deleted meanwhile: its bytes were the old
                        // version's, nothing is lost; the announced entry is withdrawn.
                        None if content.origin.is_some() => {
                            let mut done = announced.clone();
                            self.tombstone(&mut done)?;
                            view.local.completes(done.entry.id, pending);
                            view::apply_local(&index, &mut view, vec![(Some(announced), done)])?;
                            ids.push(pending);
                            continue;
                        }
                        None => return Err(Error::Corrupt("replaced file".into())),
                    };
                    let mut record = old.clone();
                    record.entry.alias_of = None;
                    record.entry.contents = meta::merge_contents(old.entry.contents.iter().chain([&content]));
                    record.entry.prune();
                    attrs.apply(&mut record.entry, self.stamp()?);
                    for replaced in &old.entry.contents {
                        if !record.entry.contents.iter().any(|kept| kept.versions == replaced.versions) {
                            self.note_retired(&mut view, target, replaced)?;
                            view::unstage_layout(&index, &mut view, target, replaced)?;
                        }
                    }
                    let mut done = announced.clone();
                    self.tombstone(&mut done)?;
                    finished.push((Some(old), record));
                    finished.push((Some(announced), done));
                    target
                }
            };
            view::stage_layout(&index, &mut view, owner, &content)?;
            for (_, record) in &finished {
                view.local.completes(record.entry.id, pending);
            }
            view::apply_local(&index, &mut view, finished)?;
            ids.push(owner);
        }
        self.commit(view)?;
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, ManualClock, MemStore};
    use std::io::Read;

    const PW: &str = "pw";

    fn config() -> VaultConfig {
        VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
    }
    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(1_700_000_000_000))
    }
    fn create() -> (Arc<MemStore>, Arc<MemoryState>, Vault) {
        let store = Arc::new(MemStore::new(clock()));
        let state = MemoryState::new();
        let (vault, _) = Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock(), state.clone(), DeviceState::new())
            .unwrap();
        (store, state, vault)
    }
    fn reader(store: &Arc<MemStore>) -> Vault {
        Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap()
    }
    fn head(vault: &Vault) -> u64 {
        vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
    }
    fn blocks(store: &MemStore) -> usize {
        store.list("b/").unwrap().len()
    }
    /// (name, incomplete) of every item in the root.
    fn root(vault: &Vault) -> Vec<(String, bool)> {
        vault.list(Id::ROOT).unwrap().into_iter().map(|item| (item.name, item.incomplete)).collect()
    }
    fn read(vault: &Vault, id: Id) -> Vec<u8> {
        let mut out = Vec::new();
        vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
        out
    }
    fn upload(name: &str, bytes: &'static [u8]) -> Upload<'static> {
        Upload {
            name: name.into(),
            size: bytes.len() as u64,
            reader: Box::new(bytes),
            attrs: UploadAttrs::default(),
            thumbnail: None,
        }
    }
    /// A source that stops with the given error after `good` bytes.
    struct Failing {
        good: usize,
        error: fn() -> std::io::Error,
    }
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.good == 0 {
                return Err((self.error)());
            }
            let n = buf.len().min(self.good);
            buf[..n].fill(7);
            self.good -= n;
            Ok(n)
        }
    }
    fn cancelling(good: usize) -> Failing {
        Failing { good, error: || std::io::Error::other(crate::Cancelled) }
    }
    fn lost(good: usize) -> Failing {
        Failing { good, error: || std::io::Error::other("source lost") }
    }
    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    /// A small JPEG with metadata before the image.
    fn jpeg() -> Vec<u8> {
        let mut frame = vec![8];
        frame.extend_from_slice(&16u16.to_be_bytes());
        frame.extend_from_slice(&16u16.to_be_bytes());
        frame.extend_from_slice(&[1, 1, 0x11, 0]);
        [
            vec![0xFF, 0xD8],
            segment(0xE1, b"Exif\0\0somewhere"),
            segment(0xC0, &frame),
            segment(0xDA, &[1, 1, 0, 0, 63, 0]),
            vec![3; 500],
            vec![0xFF, 0xD9],
        ]
        .concat()
    }

    #[test]
    fn an_upload_reads_exactly_the_declared_size() {
        let (_, _, mut vault) = create();
        let id = vault.put_file(Id::ROOT, "f", 3, &b"hello"[..]).unwrap();
        assert_eq!(read(&vault, id), b"hel");
        assert_eq!(vault.stat(id).unwrap().size, 3);
    }

    #[test]
    fn a_source_ending_short_is_a_store_error_and_the_upload_stays_listed_incomplete() {
        let (_, _, mut vault) = create();
        assert!(matches!(vault.put_file(Id::ROOT, "f", 10, lost(3)), Err(Error::Store(_))));
        assert_eq!(root(&vault), [("f".to_string(), true)]);
        let id = vault.list(Id::ROOT).unwrap()[0].id;
        assert!(matches!(vault.open_file(id), Err(Error::UploadIncomplete)));
        assert!(matches!(vault.put_file(Id::ROOT, "g", 10, &b"short"[..]), Err(Error::Store(_))));
    }

    #[test]
    fn a_cancelling_source_leaves_nothing_listed() {
        let (store, _, mut vault) = create();
        let before = head(&vault);
        assert!(matches!(vault.put_file(Id::ROOT, "f", 10, cancelling(3)), Err(Error::Cancelled)));
        assert!(root(&vault).is_empty());
        assert_eq!(head(&vault), before + 2, "announced, then withdrawn");
        assert_eq!(blocks(&store), 0);
        assert!(matches!(vault.put_file(Id::ROOT, "g", 10, cancelling(0)), Err(Error::Cancelled)));
        assert!(root(&vault).is_empty());
    }

    #[test]
    fn a_zero_size_upload_makes_an_empty_file_and_writes_no_block() {
        let (store, _, mut vault) = create();
        let whole = vault.put_file(Id::ROOT, "whole", 0, &b""[..]).unwrap();
        let session = vault.begin_upload(Id::ROOT, "streamed", 0).unwrap();
        assert_eq!(session.written(), 0);
        let streamed = session.finish(&mut vault).unwrap();
        for id in [whole, streamed] {
            let item = vault.stat(id).unwrap();
            assert_eq!((item.size, item.incomplete), (0, false));
            assert!(read(&vault, id).is_empty());
        }
        assert_eq!(blocks(&store), 0);
    }

    #[test]
    fn a_session_counts_what_it_wrote_and_grows_its_allocation_before_writing_past_it() {
        let (_, _, mut vault) = create();
        let mut session = vault.begin_upload(Id::ROOT, "s", 0).unwrap();
        let seed = session.allocation.seed;
        assert_eq!(session.allocation.blocks, 2);
        session.write(&mut vault, b"").unwrap();
        session.write(&mut vault, b"abc").unwrap();
        assert_eq!(session.written(), 3);
        assert_eq!(session.allocation.blocks, 2, "a small write fits the allocation");
        let before = head(&vault);
        let big = vec![9u8; block::CAPACITY / 2 + 1];
        session.write(&mut vault, &big).unwrap();
        assert_eq!(session.written(), 3 + big.len() as u64);
        assert_eq!(session.allocation.blocks, 4, "at least what is needed, at least double");
        assert_eq!(session.allocation.seed, seed);
        assert_eq!(head(&vault), before + 1, "extended in a commit of its own");
        let published = view::record(&vault.index(), &vault.view, session.pending).unwrap().unwrap();
        assert_eq!(published.upload, Some(session.allocation));
        let id = session.finish(&mut vault).unwrap();
        let content = read(&vault, id);
        assert_eq!(content.len(), 3 + big.len());
        assert_eq!(&content[..3], b"abc");
        assert!(content[3..].iter().all(|byte| *byte == 9));
        assert_eq!(root(&vault), [("s".to_string(), false)]);
    }

    #[test]
    fn a_cancelled_session_leaves_nothing_listed_and_keeps_the_replaced_file() {
        let (_, _, mut vault) = create();
        let old = vault.put_file(Id::ROOT, "f", 3, &b"old"[..]).unwrap();
        let mut session = vault.begin_upload(Id::ROOT, "f", 3).unwrap();
        session.write(&mut vault, b"new").unwrap();
        assert_eq!(session.target, Some(old));
        assert_eq!(root(&vault).len(), 2);
        assert_eq!(root(&vault).iter().filter(|(_, incomplete)| *incomplete).count(), 1);
        session.cancel(&mut vault).unwrap();
        assert_eq!(root(&vault), [("f".to_string(), false)]);
        assert_eq!(read(&vault, old), b"old");
    }

    #[test]
    fn a_session_whose_target_was_replaced_meanwhile_finishes_stale() {
        let (_, _, mut vault) = create();
        let id = vault.put_file(Id::ROOT, "f", 3, &b"old"[..]).unwrap();
        let mut session = vault.begin_upload(Id::ROOT, "f", 3).unwrap();
        session.write(&mut vault, b"new").unwrap();
        vault.put_file(Id::ROOT, "f", 5, &b"newer"[..]).unwrap();
        assert!(matches!(session.finish(&mut vault), Err(Error::StaleVersion)));
        assert_eq!(read(&vault, id), b"newer");
    }

    #[test]
    fn a_session_is_bound_to_the_identity_that_began_it() {
        let (_, _, mut vault) = create();
        let mut session = vault.begin_upload(Id::ROOT, "f", 3).unwrap();
        vault.replace_identity().unwrap();
        assert!(matches!(session.write(&mut vault, b"abc"), Err(Error::StaleVersion)));
        assert!(matches!(session.cancel(&mut vault), Err(Error::StaleVersion)));
    }

    #[test]
    fn a_name_is_taken_once_per_directory_and_call() {
        let (store, _, mut vault) = create();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let before = head(&vault);
        assert!(matches!(vault.put_file(Id::ROOT, "d", 1, &b"x"[..]), Err(Error::AlreadyExists(_))));
        assert!(matches!(
            vault.put_files(Id::ROOT, vec![upload("x", b"1"), upload("x", b"2")]),
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(vault.put_file(Id::ROOT, "a/b", 1, &b"x"[..]), Err(Error::InvalidName(_))));
        assert!(matches!(vault.put_file(Id::ROOT, "", 1, &b"x"[..]), Err(Error::InvalidName(_))));
        let bad_mode = Upload { attrs: UploadAttrs { mode: Some(0o10000), ..Default::default() }, ..upload("m", b"x") };
        assert!(matches!(vault.put_files(Id::ROOT, vec![bad_mode]), Err(Error::InvalidRange(_))));
        assert_eq!(head(&vault), before, "nothing published");
        assert_eq!(blocks(&store), 0);
        let ids = vault.put_files_at(vec![(Id::ROOT, upload("x", b"1")), (dir, upload("x", b"2"))]).unwrap();
        assert_eq!(read(&vault, ids[0]), b"1");
        assert_eq!(read(&vault, ids[1]), b"2");
        assert_eq!(vault.stat(ids[1]).unwrap().name, "x");
    }

    #[test]
    fn a_ticket_for_a_new_file_goes_from_planned_to_uploaded_once() {
        let (_, _, mut vault) = create();
        let ticket = vault.plan_upload(Id::ROOT, "f", None).unwrap();
        assert_eq!(ticket.name(), "f");
        assert_eq!(ticket.owner(), ticket.pending);
        assert_eq!(ticket.registrations().count(), 1);
        assert_eq!(vault.uploaded(&ticket).unwrap(), None);
        let same = vault.retry_upload(&ticket).unwrap();
        assert_eq!((same.pending, same.previous), (ticket.pending, None), "nothing registered yet");
        let ids = vault.put_planned(vec![(ticket.clone(), upload("f", b"new"))]).unwrap();
        assert_eq!(ids, [ticket.owner()]);
        assert_eq!(read(&vault, ids[0]), b"new");
        assert_eq!(vault.uploaded(&ticket).unwrap(), Some(ticket.owner()));
        let done = head(&vault);
        assert_eq!(vault.put_planned(vec![(ticket.clone(), upload("f", b"again"))]).unwrap(), ids);
        assert_eq!(head(&vault), done, "a finished ticket is skipped");
        assert_eq!(read(&vault, ids[0]), b"new");
        let after = vault.retry_upload(&ticket).unwrap();
        assert_eq!((after.pending, after.previous), (ticket.pending, None));
    }

    #[test]
    fn a_retried_ticket_takes_a_fresh_registration_and_withdraws_the_old_one() {
        let (_, _, mut vault) = create();
        let ticket = vault.plan_upload(Id::ROOT, "f", None).unwrap();
        let mut stream = vault.begin_planned_stream(&ticket, 3).unwrap();
        stream.write(&mut vault, b"ab").unwrap();
        drop(stream);
        assert_eq!(root(&vault), [("f".to_string(), true)]);
        let next = vault.retry_upload(&ticket).unwrap();
        assert_ne!(next.pending, ticket.pending);
        assert_eq!(next.previous, Some(ticket.pending));
        assert_eq!(next.registrations().collect::<Vec<_>>(), [next.pending, ticket.pending]);
        assert_eq!(next.owner(), next.pending);
        let ids = vault.put_planned(vec![(next.clone(), upload("f", b"new"))]).unwrap();
        assert_eq!(ids, [next.pending]);
        assert_eq!(root(&vault), [("f".to_string(), false)]);
        assert_eq!(vault.uploaded(&next).unwrap(), Some(next.pending));
        assert!(matches!(vault.uploaded(&ticket), Err(Error::StaleVersion)), "its registration was withdrawn");
    }

    #[test]
    fn cancelling_a_ticket_withdraws_only_its_registrations() {
        let (_, _, mut vault) = create();
        let first = vault.plan_upload(Id::ROOT, "a", None).unwrap();
        let second = vault.plan_upload(Id::ROOT, "b", None).unwrap();
        drop(vault.begin_planned_stream(&first, 3).unwrap());
        drop(vault.begin_planned_stream(&second, 3).unwrap());
        assert_eq!(root(&vault).len(), 2);
        vault.cancel_upload(&first).unwrap();
        assert_eq!(root(&vault), [("b".to_string(), true)]);
        let before = head(&vault);
        vault.cancel_upload(&first).unwrap();
        assert_eq!(head(&vault), before, "nothing left to withdraw");
        let fresh = vault.retry_upload(&second).unwrap();
        vault.cancel_upload(&fresh).unwrap();
        assert!(root(&vault).is_empty());
    }

    #[test]
    fn put_planned_refuses_duplicate_or_mismatched_tickets_before_writing() {
        let (store, _, mut vault) = create();
        let ticket = vault.plan_upload(Id::ROOT, "f", None).unwrap();
        let twin = vault.plan_upload(Id::ROOT, "f", None).unwrap();
        let before = head(&vault);
        assert!(matches!(
            vault.put_planned(vec![(ticket.clone(), upload("f", b"1")), (ticket.clone(), upload("f", b"2"))]),
            Err(Error::InvalidRange(_))
        ));
        assert!(matches!(
            vault.put_planned(vec![(ticket.clone(), upload("f", b"1")), (twin, upload("f", b"2"))]),
            Err(Error::InvalidRange(_))
        ));
        assert!(matches!(vault.put_planned(vec![(ticket, upload("g", b"1"))]), Err(Error::InvalidRange(_))));
        assert_eq!(head(&vault), before);
        assert_eq!(blocks(&store), 0);
    }

    #[test]
    fn a_replacement_ticket_binds_the_exact_version() {
        let (_, _, mut vault) = create();
        let id = vault.put_file(Id::ROOT, "f", 3, &b"old"[..]).unwrap();
        assert!(matches!(vault.plan_upload(Id::ROOT, "f", Some((id, &Versions::new()))), Err(Error::StaleVersion)));
        let version = vault.content_version(id).unwrap();
        let ticket = vault.plan_upload(Id::ROOT, "f", Some((id, &version))).unwrap();
        assert_eq!(ticket.owner(), id);
        assert_eq!(ticket.base, version);
        assert_eq!(vault.put_planned(vec![(ticket.clone(), upload("f", b"new"))]).unwrap(), [id]);
        assert_eq!(read(&vault, id), b"new");
        assert_eq!(vault.uploaded(&ticket).unwrap(), Some(id));
        assert_eq!(root(&vault), [("f".to_string(), false)]);
        assert!(matches!(vault.plan_upload(Id::ROOT, "f", Some((id, &version))), Err(Error::StaleVersion)));
    }

    #[test]
    fn tickets_need_a_writer() {
        let (store, _, vault) = create();
        let ticket = vault.plan_upload(Id::ROOT, "f", None).unwrap();
        let mut reader = reader(&store);
        assert!(matches!(reader.plan_upload(Id::ROOT, "f", None), Err(Error::ReadOnly)));
        assert!(matches!(reader.uploaded(&ticket), Err(Error::ReadOnly)));
        assert!(matches!(reader.retry_upload(&ticket), Err(Error::ReadOnly)));
        assert!(matches!(reader.cancel_upload(&ticket), Err(Error::ReadOnly)));
        assert!(matches!(reader.put_planned(vec![(ticket.clone(), upload("f", b"x"))]), Err(Error::ReadOnly)));
        assert!(matches!(reader.begin_planned_stream(&ticket, 1), Err(Error::ReadOnly)));
        assert!(matches!(reader.begin_upload(Id::ROOT, "f", 1), Err(Error::ReadOnly)));
        assert!(matches!(reader.set_thumbnails(vec![(Id::ROOT, jpeg())]), Err(Error::ReadOnly)));
    }

    fn narrower_jpeg(width: u8) -> Vec<u8> {
        let mut bytes = jpeg();
        let at = bytes.windows(4).position(|w| w == [0, 16, 0, 16]).unwrap();
        bytes[at + 3] = width;
        bytes
    }

    #[test]
    fn replacing_a_thumbnail_checks_the_old_picture_and_shares_the_layout() {
        let (store, _, mut vault) = create();
        let id = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        vault.set_thumbnails(vec![(id, jpeg())]).unwrap();
        let old = vault.thumbnail_revision(id).unwrap().unwrap();
        let before = vault.stat(id).unwrap();
        let plan = vault.open_read_only_file(id).unwrap().info().version;
        let request = (id, old, narrower_jpeg(8));
        let seq = head(&vault);
        assert!(matches!(vault.replace_thumbnails(vec![(id, old, vec![])]), Err(Error::InvalidRange(_))));
        assert_eq!(seq, head(&vault));
        assert_eq!(vault.replace_thumbnails(vec![request.clone(), request.clone()]).unwrap(), [true, false]);
        let seq = head(&vault);
        assert_eq!(vault.replace_thumbnails(vec![request]).unwrap(), [false]);
        assert_eq!(seq, head(&vault));
        // Maintenance can independently compact the file into another block.
        assert_eq!(reader(&store).open_read_only_file(id).unwrap().info().version, plan);
        vault.maintain(true).unwrap();
        let reopened = reader(&store);
        assert_eq!(reopened.stat(id).unwrap(), before);
        assert_eq!(reopened.thumbnail(id).unwrap().unwrap().0.width, 8);
        assert_eq!(read(&reopened, id), b"abc");
    }

    #[test]
    fn simultaneous_thumbnail_replacements_converge_without_conflict_copies() {
        let (store, _, mut first) = create();
        let id = first.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        first.set_thumbnails(vec![(id, jpeg())]).unwrap();
        let mut second = Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Write,
        )
        .unwrap();
        let token = first.thumbnail_revision(id).unwrap().unwrap();
        assert_eq!(second.thumbnail_revision(id).unwrap(), Some(token));
        assert_eq!(first.replace_thumbnails(vec![(id, token, narrower_jpeg(8))]).unwrap(), [true]);
        assert_eq!(second.replace_thumbnails(vec![(id, token, narrower_jpeg(12))]).unwrap(), [true]);
        let winner = reader(&store).thumbnail(id).unwrap().unwrap();
        assert!(matches!(winner.0.width, 8 | 12));
        for mut device in [first, second] {
            device.refresh().unwrap();
            assert_eq!(device.thumbnail(id).unwrap().unwrap(), winner);
            assert_eq!(root(&device), [("f".to_owned(), false)]);
            assert_eq!(read(&device, id), b"abc");
        }
    }

    #[test]
    fn stale_devices_cannot_restore_the_thumbnail_or_lose_edits_and_deletions() {
        let (store, _, mut vault) = create();
        let ids = ["keep", "edit", "delete"].map(|name| vault.put_file(Id::ROOT, name, 3, &b"abc"[..]).unwrap());
        vault.set_thumbnails(ids.map(|id| (id, jpeg())).to_vec()).unwrap();
        let mut other = Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Write,
        )
        .unwrap();
        let requests = ids.map(|id| (id, vault.thumbnail_revision(id).unwrap().unwrap(), narrower_jpeg(8)));
        assert_eq!(vault.replace_thumbnails(requests.to_vec()).unwrap(), [true; 3]);
        other.rename(ids[0], Id::ROOT, "renamed").unwrap();
        other.put_file(Id::ROOT, "edit", 3, &b"new"[..]).unwrap();
        other.remove(ids[2]).unwrap();
        for mut device in [vault, other, reader(&store)] {
            device.refresh().unwrap();
            assert_eq!(device.thumbnail(ids[0]).unwrap().unwrap().0.width, 8);
            assert_eq!(device.stat(ids[0]).unwrap().name, "renamed");
            assert_eq!(read(&device, ids[1]), b"new");
            assert!(device.thumbnail(ids[1]).unwrap().is_none());
            assert_eq!(root(&device).len(), 2);
        }
    }

    #[test]
    fn thumbnails_are_set_once_per_version_and_leave_nothing_hidden() {
        let (_, state, mut vault) = create();
        let id = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        assert!(vault.thumbnail(id).unwrap().is_none());
        let before = head(&vault);
        assert!(matches!(vault.set_thumbnails(vec![(id, jpeg()), (id, vec![1, 2, 3])]), Err(Error::InvalidRange(_))));
        assert_eq!(head(&vault), before, "checked before anything is written");
        assert!(matches!(vault.set_thumbnails(vec![(dir, jpeg())]), Err(Error::NotFound(_))));
        assert_eq!(vault.set_thumbnails(vec![(id, jpeg()), (id, jpeg())]).unwrap(), [true, false]);
        assert!(vault.thumbnail(id).unwrap().is_some());
        assert_eq!(vault.set_thumbnails(vec![(id, jpeg())]).unwrap(), [false], "a version keeps its thumbnail");
        assert_eq!(vault.set_thumbnails(Vec::new()).unwrap(), Vec::<bool>::new());
        assert_eq!(root(&vault).len(), 2, "the hidden entries are listed nowhere");
        assert!(state.saved().unwrap().compacting.is_empty());
        let (record, content) = vault.file_content(&vault.view, id).unwrap();
        assert_eq!(target_preview(&vault.view, &vault.index(), record.entry.id, &content.versions).unwrap(), None);
    }

    #[test]
    fn a_preview_refresh_needs_a_finished_file_and_publishes_nothing_when_there_is_nothing() {
        let (_, _, mut vault) = create();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        assert!(matches!(vault.refresh_preview(dir), Err(Error::NotFound(_))));
        assert!(matches!(vault.put_file(Id::ROOT, "stuck", 10, lost(3)), Err(Error::Store(_))));
        let stuck = vault.resolve("stuck").unwrap();
        assert!(matches!(vault.refresh_preview(stuck), Err(Error::UploadIncomplete)));
        let text = vault.put_file(Id::ROOT, "notes", 5, &b"plain"[..]).unwrap();
        let before = head(&vault);
        assert_eq!(vault.refresh_preview(text).unwrap(), None);
        assert_eq!(head(&vault), before);
        let (record, content) = vault.file_content(&vault.view, text).unwrap();
        assert_eq!(target_preview(&vault.view, &vault.index(), record.entry.id, &content.versions).unwrap(), None);
        assert_eq!(target_preview(&vault.view, &vault.index(), Id([3; 16]), &content.versions).unwrap(), None);
    }
}
