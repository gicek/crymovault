//! Content versions this device removed, and the blocks to consider reclaiming afterwards.
//!
//! A record is written before the commit that drops the version. Whether its blocks may be
//! deleted is not stored: it is true only once the published view no longer lists that version.
//! Local state only; nothing here is a cloud object (manual reclamation in a synced folder,
//! docs/FORMAT.md).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::meta::Versions;
use crate::object::Context;
use crate::{Error, Id, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Progress {
    Pending,
    DeleteStarted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Block {
    pub id: Id,
    pub progress: Progress,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub entry: Id,
    pub versions: Versions,
    pub blocks: Vec<Block>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plain {
    schema: u32,
    unrecorded: u64,
    records: Vec<Record>,
}

/// A content version an operation is about to drop, with its blocks. Kept on the view being
/// committed and saved together with that commit's change set, before it is published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Note {
    pub entry: Id,
    pub versions: Versions,
    pub blocks: Vec<Id>,
}

/// What this device has noted. `unrecorded` counts versions that did not fit in the state budget.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Set {
    pub unrecorded: u64,
    pub records: Vec<Record>,
}

impl Set {
    pub(crate) fn open(context: &Context, sealed: &[u8]) -> Result<Set> {
        if sealed.is_empty() {
            return Ok(Set::default());
        }
        let plain = context.open_retired(sealed)?;
        let plain: Plain = crate::cbor::decode(&plain)?;
        if plain.schema != 1 {
            return Err(Error::Corrupt("retired content".into()));
        }
        let mut seen = HashSet::new();
        for record in &plain.records {
            if !seen.insert((record.entry, record.versions.clone())) {
                return Err(Error::Corrupt("retired content".into()));
            }
            let mut blocks = HashSet::new();
            if record.blocks.is_empty() || record.blocks.iter().any(|block| !blocks.insert(block.id)) {
                return Err(Error::Corrupt("retired content".into()));
            }
        }
        Ok(Set { unrecorded: plain.unrecorded, records: plain.records })
    }

    pub(crate) fn seal(&self, context: &Context) -> Result<Vec<u8>> {
        let plain = Plain { schema: 1, unrecorded: self.unrecorded, records: self.records.clone() };
        let mut bytes = Vec::new();
        ciborium::into_writer(&plain, &mut bytes).map_err(|_| Error::Corrupt("retired content".into()))?;
        Ok(context.seal_retired(&bytes))
    }

    /// Adds `blocks` to the record for this version. Returns whether the set grew.
    pub(crate) fn upsert(&mut self, entry: Id, versions: Versions, blocks: Vec<Id>) -> bool {
        let blocks: Vec<Id> = blocks.into_iter().filter(|id| *id != Id::ROOT).collect();
        let mut unique = Vec::new();
        for id in blocks {
            if !unique.contains(&id) {
                unique.push(id);
            }
        }
        if unique.is_empty() {
            return false;
        }
        if let Some(record) =
            self.records.iter_mut().find(|record| record.entry == entry && record.versions == versions)
        {
            let mut grew = false;
            for id in unique {
                if record.blocks.iter().all(|block| block.id != id) {
                    record.blocks.push(Block { id, progress: Progress::Pending });
                    grew = true;
                }
            }
            return grew;
        }
        self.records.push(Record {
            entry,
            versions,
            blocks: unique.into_iter().map(|id| Block { id, progress: Progress::Pending }).collect(),
        });
        true
    }

    pub(crate) fn drop_empty(&mut self) {
        self.records.retain(|record| !record.blocks.is_empty());
    }
}

/// Which form of the device state is saved, given the state's encoded size with the new
/// records (`with_records`) and with only the counter raised (`counted`, computed only if needed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The records fit.
    Records,
    /// The records do not fit; the counter does.
    CountOnly,
    /// Neither fits: the change set is saved without them.
    Neither,
}

pub(crate) fn admit(with_records: usize, counted: impl FnOnce() -> Result<usize>, limit: usize) -> Result<Admission> {
    if with_records <= limit {
        return Ok(Admission::Records);
    }
    Ok(if counted()? <= limit { Admission::CountOnly } else { Admission::Neither })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn context() -> Context {
        Context::new(Id([9; 16]), Zeroizing::new([3; 32]))
    }

    #[test]
    fn round_trip_rejects_a_foreign_vault_and_duplicates() {
        let context = context();
        let mut set = Set::default();
        let versions = Versions::from([(Id([1; 16]), 1)]);
        assert!(set.upsert(Id([2; 16]), versions.clone(), vec![Id([4; 16]), Id([4; 16])]));
        let sealed = set.seal(&context).unwrap();
        let opened = Set::open(&context, &sealed).unwrap();
        assert_eq!(opened.records[0].blocks.len(), 1);
        let other = Context::new(Id([8; 16]), Zeroizing::new([3; 32]));
        assert!(matches!(Set::open(&other, &sealed), Err(Error::Unauthentic)));
        assert!(matches!(Set::open(&context, &[]), Ok(empty) if empty.records.is_empty()));
    }

    #[test]
    fn admission_never_keeps_part_of_the_records() {
        assert_eq!(admit(100, || unreachable!(), 100).unwrap(), Admission::Records);
        assert_eq!(admit(100, || Ok(40), 40).unwrap(), Admission::CountOnly);
        assert_eq!(admit(100, || Ok(40), 39).unwrap(), Admission::Neither);
    }
}
