use super::tree::take_old;
use super::*;

/// What an edit writes, in order: a range of the old version (rewriting a file whole) or the new
/// bytes of a splice.
enum EditPiece<'a> {
    Old { start: u64, len: u64 },
    New(Splice<'a>),
}

/// `[from, to)` of the old version, in pieces of at most one read.
fn old_ranges<'a>(from: u64, to: u64) -> impl Iterator<Item = EditPiece<'a>> {
    (from..to)
        .step_by(REWRITE_READ as usize)
        .map(move |start| EditPiece::Old { start, len: (to - start).min(REWRITE_READ) })
}

impl Vault {
    /// The version an edit by this writer of content at `base` produces: `base` with this
    /// writer's count raised by one. A caller that records it before [`Vault::edit`] can tell,
    /// after a crash, whether that edit landed. A compaction by this writer of the same base
    /// produces the same vector (with an `origin`); the mount compacts only when it has no
    /// change pending, so the two do not meet there.
    pub fn next_version(&self, base: &Versions) -> Result<Versions> {
        let mut versions = base.clone();
        *versions.entry(self.writer_id()?).or_insert(0) += 1;
        Ok(versions)
    }

    /// Replaces parts of a file (partial writes in docs/FORMAT.md): every splice's range is in
    /// the file as it was before this edit; splices are in order and do not overlap. Only the
    /// new bytes are encrypted and uploaded; the rest of the file keeps pointing at its blocks.
    /// The edit becomes visible whole, as a new content version, or not at all.
    ///
    /// `base` is the version the splices were computed against ([`Vault::content_version`] when
    /// the file was read). If the file has changed since, the offsets would land in the wrong
    /// places: the edit is refused with [`Error::StaleVersion`] and nothing is written.
    ///
    /// New bytes are written like an upload replacing the file: announced first (an incomplete
    /// entry under the file's name holds their block allocation, so maintenance keeps them),
    /// then written, then the file gets its new version. An edit that stops halfway leaves that
    /// incomplete entry listed, to delete; a cancelled one leaves nothing. A file cut into many
    /// small pieces by earlier edits is rewritten whole instead.
    pub fn edit(&mut self, node: Id, base: &Versions, splices: Vec<Splice>) -> Result<()> {
        self.edit_inner(node, base, splices).map_err(stale)
    }

    fn edit_inner(&mut self, node: Id, base: &Versions, splices: Vec<Splice>) -> Result<()> {
        self.begin_write()?;
        let mut view = self.view.clone();
        let node = self.holder(&view, node)?;
        let (record, version) = self.locate(&view, node)?;
        if record.is_incomplete() {
            return Err(Error::UploadIncomplete);
        }
        let Some(content) = record.entry.contents.get(version).filter(|_| record.entry.kind == Kind::File) else {
            return Err(Error::NotFound(format!("{} is not a file", node.encode())));
        };
        if content.versions != *base {
            return Err(Error::StaleVersion);
        }
        let old_size = content.size;
        let mut previous_end = 0;
        for splice in &splices {
            if splice.start > splice.end || splice.end > old_size || splice.start < previous_end {
                return Err(Error::InvalidRange(format!(
                    "splice [{}, {}) of a {old_size}-byte file after one ending at {previous_end}",
                    splice.start, splice.end
                )));
            }
            previous_end = splice.end;
        }
        let splices: Vec<Splice> = splices.into_iter().filter(|s| s.start < s.end || s.len > 0).collect();
        if splices.is_empty() {
            return Ok(());
        }
        let removed: u64 = splices.iter().map(|s| s.end - s.start).sum();
        let added: u64 = splices.iter().map(|s| s.len).sum();
        let new_size = old_size - removed + added;

        let parent = record.shown.unwrap_or(Id::ROOT);
        let (mut changes, target, edited) = self.settle_for_change(&mut view, node)?;
        let current = edited.entry.contents[0].clone();
        let old_segments = self.segments(&view, target, &current)?;
        let seen = edited.entry.seen_versions();
        let mut versions = seen.clone();
        *versions.entry(self.writer_id()?).or_insert(0) += 1;
        let name = edited.entry.place.name.clone();
        let path = format!("{}/{name}", self.path_of(&view, parent)?.trim_end_matches('/'));
        let owner = Owner::File { entry: target, path: path.clone(), versions: versions.clone(), size: new_size };

        // Room for the new version's layout in every block the new bytes go to: at most the old
        // segments, two cut pieces per splice, and the runs of the new bytes (each block takes at
        // least half a block of them, because the room kept is at most a quarter).
        let runs: usize = splices.iter().map(|s| s.len.div_ceil((block::CAPACITY / 2) as u64) as usize + 1).sum();
        let pieces = old_segments.len() + 2 * splices.len() + runs;
        let layout_room = crate::manifest::layout_bound(target, &path, &versions, pieces);
        // A file cut into many small pieces (or one whose layout would not fit a block's
        // manifest) is rewritten whole: reads stay sequential and recovery stays possible.
        let rewrite = layout_room > block::CAPACITY / 4
            || (pieces > FRAGMENTED_PIECES && new_size / pieces as u64 <= FRAGMENTED_MEAN_PIECE);
        let now = self.clock.now_ms();

        if added == 0 && !rewrite {
            // A pure deletion writes no block: the file's new version is the old one cut.
            let mut segments = old_segments;
            for splice in splices.iter().rev() {
                segments = block::splice(&segments, splice.start, splice.end, &[])?;
            }
            let content = self.new_content(&seen, new_size, now.saturating_mul(1_000_000), segments)?;
            let old = take_old(&mut changes, target, &edited);
            let mut record = edited;
            self.note_retired(&mut view, target, &current)?;
            view::unstage_layout(&self.index(), &mut view, target, &current)?;
            view::stage_layout(&self.index(), &mut view, target, &content)?;
            record.entry.contents = vec![content];
            changes.push((old, record));
            view::apply_local(&self.index(), &mut view, changes)?;
            return self.commit(view);
        }

        let (allocation, plan) = if rewrite {
            // Unchanged ranges are copied in pieces of at most one read each.
            let mut plan = Vec::new();
            let mut position = 0;
            for splice in splices {
                plan.extend(old_ranges(position, splice.start));
                position = splice.end;
                plan.push(EditPiece::New(splice));
            }
            plan.extend(old_ranges(position, old_size));
            let writes = plan.len();
            (entry::Allocation::for_upload(writes, new_size)?, plan)
        } else {
            let writes = splices.iter().filter(|s| s.len > 0).count();
            (entry::Allocation::for_upload(writes, added)?, splices.into_iter().map(EditPiece::New).collect())
        };
        let incomplete = self.announce(view, changes, &[(parent, name)], None, allocation)?;
        // Announcing may have refreshed the view (a maintenance generation it did not know):
        // the version edited and the segments spliced are taken from the view the new version
        // is committed on. On the old view they could name blocks maintenance has reclaimed
        // since, and the new version would be unreadable.
        // The version edited, or a relayout of it (compaction moved its bytes; the edit from
        // the origin wins over the relayout, as one made elsewhere does).
        let same = |content: &Content| {
            (content.versions == current.versions && content.stamp == current.stamp)
                || content.origin.as_ref() == Some(current.origin.as_ref().unwrap_or(&current.versions))
        };
        let old_segments = match self.locate(&self.view, target) {
            Ok((record, _)) => match record.entry.contents.iter().find(|content| same(content)) {
                Some(content) => self.segments(&self.view, target, content),
                None => Err(Error::StaleVersion),
            },
            Err(error) => Err(error),
        };
        let old_segments = match old_segments {
            Ok(segments) => segments,
            Err(error) => {
                self.withdraw(&incomplete)?;
                return Err(error);
            }
        };
        let mut old_file = FileReader::open(self.store.clone(), &self.keys, &old_segments, old_size)?;
        let content = self.write_blocks(allocation, &incomplete, now, |vault, writer| {
            let segments = if rewrite {
                let mut segments = Vec::new();
                let mut at = 0u64;
                for piece in plan {
                    match piece {
                        EditPiece::Old { start, len } => {
                            let bytes = old_file.read_at(start, len)?;
                            if bytes.len() as u64 != len {
                                return Err(Error::ContentMismatch);
                            }
                            segments.extend(writer.write_bytes(&bytes, &owner, at)?);
                            at += len;
                        }
                        EditPiece::New(splice) => {
                            segments.extend(writer.write(splice.data, splice.len, &owner, at)?);
                            at += splice.len;
                        }
                    }
                }
                block::join(segments)
            } else {
                let mut inserted = Vec::new();
                let mut shift: i128 = 0;
                for piece in plan {
                    let EditPiece::New(splice) = piece else { unreachable!("splices only") };
                    // Where these bytes sit in the new version: earlier splices moved them.
                    let at = (splice.start as i128 + shift) as u64;
                    shift += splice.len as i128 - (splice.end - splice.start) as i128;
                    let new = writer.write_reserving(splice.data, splice.len, &owner, at, layout_room)?;
                    inserted.push((splice.start, splice.end, new));
                }
                // From the last splice to the first, every position still refers to the old file.
                let mut segments = old_segments;
                for (start, end, new) in inserted.iter().rev() {
                    segments = block::splice(&segments, *start, *end, new)?;
                }
                // The new version's complete layout goes into the block with its last new
                // bytes: their runs alone cannot rebuild a version whose other parts sit in
                // older blocks (block manifest in docs/FORMAT.md).
                writer.attach_layout(block::Layout {
                    entry: target,
                    path: path.clone(),
                    versions: versions.clone(),
                    size: new_size,
                    segments: segments.iter().map(|s| (s.block.id, s.offset, s.len)).collect(),
                    written_ms: now,
                })?;
                segments
            };
            if block::total_len(&segments) != new_size {
                return Err(Error::Corrupt("edited layout does not add up".into()));
            }
            vault.new_content(&seen, new_size, now.saturating_mul(1_000_000), segments)
        })?;
        debug_assert_eq!(content.versions, versions);
        self.finish_upload(vec![(Some(target), incomplete[0], content, UploadAttrs::default())])?;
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
    fn read_all(vault: &Vault, id: Id) -> Vec<u8> {
        let mut out = Vec::new();
        vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
        out
    }
    fn edit_now(vault: &mut Vault, node: Id, splices: Vec<Splice>) -> Result<()> {
        let base = vault.content_version(node)?;
        vault.edit(node, &base, splices)
    }
    fn blocks(store: &MemStore) -> usize {
        store.snapshot().keys().filter(|key| key.starts_with("b/")).count()
    }
    fn head(vault: &Vault) -> u64 {
        vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
    }
    /// `[start, end)` replaced by `bytes`, applied from the last splice to the first so every
    /// position still refers to the file before the edit.
    fn model(before: &[u8], splices: &[(u64, u64, &[u8])]) -> Vec<u8> {
        let mut out = before.to_vec();
        for (start, end, bytes) in splices.iter().rev() {
            out.splice(*start as usize..*end as usize, bytes.iter().copied());
        }
        out
    }
    fn splices<'a>(edit: &[(u64, u64, &'a [u8])]) -> Vec<Splice<'a>> {
        edit.iter().map(|(start, end, bytes)| Splice::bytes(*start, *end, bytes)).collect()
    }

    #[test]
    fn next_version_raises_this_writers_count_and_keeps_the_others() {
        let (vault, _) = vault();
        let own = vault.writer_id().unwrap();
        let other = Id([7; 16]);
        assert_eq!(vault.next_version(&Versions::new()).unwrap(), Versions::from([(own, 1)]));
        let base = Versions::from([(own, 2), (other, 5)]);
        let next = vault.next_version(&base).unwrap();
        assert_eq!(next, Versions::from([(own, 3), (other, 5)]));
        assert_eq!(vault.next_version(&next).unwrap(), Versions::from([(own, 4), (other, 5)]));
        assert_eq!(base, Versions::from([(own, 2), (other, 5)]), "the base is not changed");
    }

    #[test]
    fn old_ranges_cut_a_range_into_reads_of_at_most_one_rewrite_read() {
        let pieces = |from: u64, to: u64| -> Vec<(u64, u64)> {
            old_ranges(from, to)
                .map(|piece| match piece {
                    EditPiece::Old { start, len } => (start, len),
                    EditPiece::New(_) => unreachable!("old pieces only"),
                })
                .collect()
        };
        assert!(pieces(5, 5).is_empty());
        assert_eq!(pieces(3, 10), [(3, 7)]);
        assert_eq!(pieces(0, REWRITE_READ), [(0, REWRITE_READ)]);
        assert_eq!(
            pieces(1, 2 * REWRITE_READ + 6),
            [(1, REWRITE_READ), (1 + REWRITE_READ, REWRITE_READ), (1 + 2 * REWRITE_READ, 5)]
        );
    }

    #[test]
    fn splices_must_be_in_order_within_the_file_and_not_overlap() {
        let (mut vault, store) = vault();
        let file = vault.put_file(Id::ROOT, "f", 10, &b"0123456789"[..]).unwrap();
        let before = (store.snapshot(), head(&vault));
        let invalid: Vec<Vec<Splice>> = vec![
            vec![Splice::bytes(3, 2, b"")],
            vec![Splice::bytes(0, 11, b"")],
            vec![Splice::bytes(11, 11, b"x")],
            vec![Splice::bytes(10, 11, b"")],
            vec![Splice::bytes(2, 5, b""), Splice::bytes(4, 6, b"")],
            vec![Splice::bytes(2, 5, b""), Splice::bytes(1, 1, b"x")],
            vec![Splice::bytes(0, 0, b""), Splice::bytes(5, 6, b"x"), Splice::bytes(20, 20, b"")],
        ];
        for bad in invalid {
            assert!(matches!(edit_now(&mut vault, file, bad), Err(Error::InvalidRange(_))));
        }
        assert_eq!((store.snapshot(), head(&vault)), before, "nothing written for a refused edit");
        edit_now(
            &mut vault,
            file,
            vec![Splice::bytes(2, 4, b"AB"), Splice::bytes(4, 4, b"C"), Splice::bytes(4, 5, b"")],
        )
        .unwrap();
        assert_eq!(read_all(&vault, file), b"01ABC56789", "touching ranges are allowed");
    }

    #[test]
    fn splices_with_equal_starts_apply_in_the_order_given() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 6, &b"012345"[..]).unwrap();
        let edit: [(u64, u64, &[u8]); 3] = [(2, 2, b"A"), (2, 2, b"B"), (2, 3, b"C")];
        edit_now(&mut vault, file, splices(&edit)).unwrap();
        assert_eq!(read_all(&vault, file), b"01ABC345");
        assert_eq!(read_all(&vault, file), model(b"012345", &edit));
    }

    #[test]
    fn a_stale_base_is_refused_and_nothing_is_written() {
        let (mut vault, store) = vault();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let first = vault.content_version(file).unwrap();
        vault.edit(file, &first, vec![Splice::bytes(3, 3, b"d")]).unwrap();
        let before = (store.snapshot(), head(&vault));
        assert_eq!(vault.edit(file, &first, vec![Splice::bytes(0, 1, b"X")]), Err(Error::StaleVersion));
        assert_eq!(vault.edit(file, &Versions::new(), vec![Splice::bytes(0, 1, b"X")]), Err(Error::StaleVersion));
        assert_eq!((store.snapshot(), head(&vault)), before);
        assert_eq!(read_all(&vault, file), b"abcd");
        let current = vault.content_version(file).unwrap();
        vault.edit(file, &current, vec![Splice::bytes(0, 1, b"X")]).unwrap();
        assert_eq!(read_all(&vault, file), b"Xbcd");
    }

    #[test]
    fn an_edit_without_effect_commits_nothing() {
        let (mut vault, store) = vault();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let base = vault.content_version(file).unwrap();
        let before = (store.snapshot(), head(&vault));
        vault.edit(file, &base, Vec::new()).unwrap();
        vault.edit(file, &base, vec![Splice::bytes(0, 0, b""), Splice::bytes(3, 3, b"")]).unwrap();
        assert_eq!((store.snapshot(), head(&vault)), before);
        assert_eq!(vault.content_version(file).unwrap(), base, "still the same version");
    }

    #[test]
    fn only_a_file_can_be_edited() {
        let (mut vault, _) = vault();
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let link = vault.symlink(Id::ROOT, "s", "d").unwrap();
        for not_file in [dir, link, Id([4; 16])] {
            assert!(matches!(
                vault.edit(not_file, &Versions::new(), vec![Splice::bytes(0, 0, b"x")]),
                Err(Error::NotFound(_))
            ));
        }
    }

    #[test]
    fn a_pure_deletion_shrinks_the_file_without_writing_a_block() {
        let (mut vault, store) = vault();
        let file = vault.put_file(Id::ROOT, "f", 10, &b"0123456789"[..]).unwrap();
        let before = (blocks(&store), head(&vault), vault.content_version(file).unwrap());
        let edit: [(u64, u64, &[u8]); 2] = [(1, 3, b""), (7, 10, b"")];
        edit_now(&mut vault, file, splices(&edit)).unwrap();
        assert_eq!(read_all(&vault, file), b"03456");
        assert_eq!(read_all(&vault, file), model(b"0123456789", &edit));
        assert_eq!(blocks(&store), before.0, "no block for a deletion");
        assert_eq!(head(&vault), before.1 + 1, "one commit");
        assert_eq!(vault.stat(file).unwrap().size, 5);
        assert_eq!(vault.content_version(file).unwrap(), vault.next_version(&before.2).unwrap());
        edit_now(&mut vault, file, vec![Splice::bytes(0, 5, b"")]).unwrap();
        assert_eq!(read_all(&vault, file), b"");
        assert_eq!(vault.stat(file).unwrap().size, 0);
    }

    #[test]
    fn an_edit_with_new_bytes_grows_the_file_and_writes_a_block() {
        let (mut vault, store) = vault();
        let file = vault.put_file(Id::ROOT, "f", 5, &b"abcde"[..]).unwrap();
        let before = (blocks(&store), vault.content_version(file).unwrap());
        let edit: [(u64, u64, &[u8]); 3] = [(0, 0, b"<<"), (2, 3, b"CCC"), (5, 5, b">>")];
        edit_now(&mut vault, file, splices(&edit)).unwrap();
        assert_eq!(read_all(&vault, file), b"<<abCCCde>>");
        assert_eq!(read_all(&vault, file), model(b"abcde", &edit));
        assert!(blocks(&store) > before.0);
        assert_eq!(vault.stat(file).unwrap().size, 11);
        assert_eq!(vault.content_version(file).unwrap(), vault.next_version(&before.1).unwrap());
        let listed: Vec<String> = vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
        assert_eq!(listed, ["f"], "the announced incomplete entry is gone once the edit finished");
    }

    #[test]
    fn a_sequence_of_edits_matches_a_byte_model() {
        let (mut vault, _) = vault();
        let mut expected = b"The quick brown fox jumps over the lazy dog".to_vec();
        let file = vault.put_file(Id::ROOT, "f", expected.len() as u64, &expected[..]).unwrap();
        let edits: [&[(u64, u64, &[u8])]; 4] = [
            &[(4, 9, b"slow"), (16, 19, b"cat")],
            &[(0, 0, b"> "), (10, 10, b"")],
            &[(2, 6, b""), (20, 25, b"")],
            &[(0, 1, b"#"), (1, 2, b"!"), (3, 3, b"\n")],
        ];
        for edit in edits {
            edit_now(&mut vault, file, splices(edit)).unwrap();
            expected = model(&expected, edit);
            assert_eq!(read_all(&vault, file), expected);
            assert_eq!(vault.stat(file).unwrap().size, expected.len() as u64);
        }
    }

    #[test]
    fn editing_a_hard_link_edits_its_holder() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let link = vault.link(file, Id::ROOT, "l").unwrap();
        edit_now(&mut vault, link, vec![Splice::bytes(3, 3, b"d")]).unwrap();
        assert_eq!(read_all(&vault, file), b"abcd");
        assert_eq!(read_all(&vault, link), b"abcd");
        assert_eq!(vault.content_version(link).unwrap(), vault.content_version(file).unwrap());
        assert_eq!(vault.stat(link).unwrap().size, 4);
    }

    #[test]
    fn a_short_source_fails_and_leaves_the_file_as_it_was() {
        let (mut vault, _) = vault();
        let file = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
        let base = vault.content_version(file).unwrap();
        let short = Splice { start: 3, end: 3, len: 10, data: Box::new(&b"xy"[..]) };
        assert!(matches!(vault.edit(file, &base, vec![short]), Err(Error::Store(_))));
        assert_eq!(read_all(&vault, file), b"abc");
        assert_eq!(vault.content_version(file).unwrap(), base);
    }
}
