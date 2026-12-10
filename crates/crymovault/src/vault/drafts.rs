use super::*;

/// A content version this device made and could not publish ([`Vault::drafts`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// Addresses the draft in [`Vault::open_draft`] and [`Vault::discard_drafts`].
    pub id: Id,
    /// The entry the version was made for; it may be gone from the vault, or hold other
    /// content now.
    pub entry: Id,
    /// The name the entry had when the version was made.
    pub name: String,
    /// Bytes of the version.
    pub size: u64,
    /// The version's modification time, milliseconds.
    pub mtime_ms: u64,
}

/// Whether what this device wrote is in the vault for every device to read
/// ([`Vault::save_status`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaveStatus {
    /// A commit is saved on this device and not on storage: its publication was interrupted.
    /// The next refresh or write finishes it.
    pub pending: bool,
    /// Changes of this device are not confirmed: their commit is not on storage, or a
    /// maintenance generation that started meanwhile may have set it aside. They are saved
    /// on this device and published again on the next refresh; until then other devices may
    /// not see them.
    pub unconfirmed: bool,
    /// Content versions kept as drafts ([`Vault::drafts`]): never published, the user's to
    /// save or discard.
    pub drafts: u64,
}

impl SaveStatus {
    /// Everything this device wrote is in the vault; nothing waits on this device.
    pub fn is_saved(&self) -> bool {
        !self.pending && !self.unconfirmed && self.drafts == 0
    }
}

impl Vault {
    /// What an application shows as "saved" or "waiting to sync": read from the device state,
    /// without touching storage.
    pub fn save_status(&self) -> Result<SaveStatus> {
        let pending = self.writer.as_ref().is_some_and(|slot| slot.state.has_pending());
        let unconfirmed = self.device.lock().expect("device state").changes.is_some();
        Ok(SaveStatus { pending, unconfirmed, drafts: self.saved_drafts()?.versions().count() as u64 })
    }

    /// The content versions this device made and did not publish: uploads and edits that were
    /// still unpublished when the device fell more than one maintenance generation behind (a
    /// write cut off, and the vault reclaimed more than once before this device opened it
    /// again). Nothing can tell then whether their blocks are still in storage, so they are
    /// left out of the vault and kept here, in the device state, until the caller reads what
    /// can still be read ([`Vault::open_draft`]) and discards them
    /// ([`Vault::discard_drafts`]). Usually empty.
    pub fn drafts(&self) -> Result<Vec<Draft>> {
        let drafts = self.saved_drafts()?;
        Ok(drafts
            .versions()
            .map(|(record, content)| Draft {
                id: meta::version_node(record.entry.id, content),
                entry: record.entry.id,
                name: record.entry.place.name.clone(),
                size: content.size,
                mtime_ms: content.mtime_ns / 1_000_000,
            })
            .collect())
    }

    /// Opens a draft's bytes for reading. Reading authenticates every block it touches; a block
    /// maintenance has reclaimed fails the read with [`Error::StaleVersion`], and the draft cannot
    /// be read whole any more. To put the bytes back in the vault, upload them as a new file.
    pub fn open_draft(&self, draft: Id) -> Result<FileReader> {
        let drafts = self.saved_drafts()?;
        let (_, content) = drafts
            .versions()
            .find(|(record, content)| meta::version_node(record.entry.id, content) == draft)
            .ok_or_else(|| Error::NotFound("draft".into()))?;
        FileReader::open(self.store.clone(), &self.keys, &content.segments, content.size)
    }

    /// Forgets the drafts named; unknown IDs are ignored. Their blocks, if still in storage,
    /// go with the next maintenance.
    pub fn discard_drafts(&mut self, drafts: &[Id]) -> Result<()> {
        let mut kept = self.saved_drafts()?;
        if kept.is_empty() {
            return Ok(());
        }
        kept.forget_versions(&drafts.iter().copied().collect());
        self.store_drafts(&kept)
    }

    /// Adds `drafts` to the ones kept. Drafts that do not fit the device state with the rest
    /// of it are not kept: the state must stay loadable, and the changes they came from are
    /// about to be replaced.
    pub(super) fn keep_drafts(&self, drafts: &view::ChangeSet) -> Result<()> {
        if drafts.is_empty() {
            return Ok(());
        }
        let mut kept = self.saved_drafts()?;
        kept.absorb_drafts(drafts);
        match self.store_drafts(&kept) {
            Err(Error::RequestTooLarge) => Ok(()),
            result => result,
        }
    }

    fn saved_drafts(&self) -> Result<view::ChangeSet> {
        let sealed = self.device.lock().expect("device state").drafts.clone();
        if sealed.is_empty() {
            return Ok(view::ChangeSet::default());
        }
        view::ChangeSet::decode(&self.context.open_drafts(&sealed)?)
    }

    fn store_drafts(&self, drafts: &view::ChangeSet) -> Result<()> {
        let sealed =
            if drafts.is_empty() { Vec::new() } else { self.context.seal_drafts(&Zeroizing::new(drafts.encode()?)) };
        self.save_device(|device| device.drafts = sealed)
    }
}
